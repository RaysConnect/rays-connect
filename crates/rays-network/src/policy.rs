//! Verification and bounded retrieval of the control plane's signed client policy.
//!
//! The signed bytes are the canonical `serde_json` serialization of [`ClientPolicy`], matching
//! the control API field order. The signing key is always pinned out of band by the client; a key
//! included in the response is only accepted when it equals that pin.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use reqwest::{redirect::Policy, Client, Response, Url};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr, time::Duration};
use thiserror::Error;

const MAX_POLICY_BYTES: usize = 64 * 1024;
const MAX_POLICY_LIFETIME_SECS: i64 = 600;
const MAX_CLOCK_SKEW_SECS: i64 = 30;
const MAX_ENDPOINTS: usize = 16;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("invalid policy input or schema")]
    Invalid,
    #[error("policy signature or pinned key is invalid")]
    Signature,
    #[error("policy identity does not match the expected server")]
    Identity,
    #[error("policy version or issue time is stale")]
    Stale,
    #[error("policy is not currently valid")]
    Time,
    #[error("policy endpoint is unsafe")]
    Endpoint,
    #[error("policy transport is unsupported")]
    Transport,
    #[error("policy response exceeded 64 KiB")]
    TooLarge,
    #[error("policy request failed")]
    Request,
    #[error("policy endpoint returned HTTP status {0}")]
    HttpStatus(reqwest::StatusCode),
}

/// Matches `rays-control::ClientPolicy`. Field order is part of signed canonical JSON.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientPolicy {
    pub version: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub endpoints: Vec<String>,
    pub server_identity: Option<String>,
    pub transports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_endpoints: Vec<crate::profile::Endpoint>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPolicy {
    policy: ClientPolicy,
    signature: String,
    public_key: String,
}

/// Persist this checkpoint alongside the profile after accepting a policy. This prevents a
/// previously valid signed response from being replayed after restart.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyCheckpoint {
    pub version: u64,
    pub issued_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPolicy {
    pub policy: ClientPolicy,
    pub checkpoint: PolicyCheckpoint,
}

/// Verifies a signed policy using a URL-safe-no-padding encoded 32-byte pinned Ed25519 key.
/// `expected_server_noise_key` is the expected Noise static public key, not a signing key.
pub fn verify_policy_response(
    body: &[u8],
    pinned_signing_key_b64url: &str,
    expected_server_noise_key: &[u8; 32],
    minimum_version: u64,
    checkpoint: PolicyCheckpoint,
    now: i64,
) -> Result<VerifiedPolicy, PolicyError> {
    if body.is_empty() || body.len() > MAX_POLICY_BYTES {
        return Err(if body.len() > MAX_POLICY_BYTES {
            PolicyError::TooLarge
        } else {
            PolicyError::Invalid
        });
    }
    let signed: SignedPolicy = serde_json::from_slice(body).map_err(|_| PolicyError::Invalid)?;
    let pinned = decode_exact::<32>(pinned_signing_key_b64url)?;
    let response_key = decode_exact::<32>(&signed.public_key)?;
    if response_key != pinned {
        return Err(PolicyError::Signature);
    }
    let verifying_key = VerifyingKey::from_bytes(&pinned).map_err(|_| PolicyError::Signature)?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signed.signature.as_bytes())
        .map_err(|_| PolicyError::Signature)?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| PolicyError::Signature)?;
    let canonical = serde_json::to_vec(&signed.policy).map_err(|_| PolicyError::Invalid)?;
    verifying_key
        .verify_strict(&canonical, &signature)
        .map_err(|_| PolicyError::Signature)?;

    let policy = signed.policy;
    if policy.version < minimum_version
        || policy.version < checkpoint.version
        || policy.issued_at < checkpoint.issued_at
    {
        return Err(PolicyError::Stale);
    }
    if policy.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS)
        || policy.expires_at <= now
        || policy.expires_at <= policy.issued_at
        || policy.expires_at.saturating_sub(policy.issued_at) > MAX_POLICY_LIFETIME_SECS
    {
        return Err(PolicyError::Time);
    }
    let expected_identity = hex::encode(expected_server_noise_key);
    if policy.server_identity.as_deref() != Some(expected_identity.as_str()) {
        return Err(PolicyError::Identity);
    }
    validate_endpoints(&policy.endpoints)?;
    let mut direct_ids = HashSet::new();
    if policy.direct_endpoints.len() > 11
        || policy.direct_endpoints.iter().any(|endpoint| {
            endpoint.transport.direct_scheme().is_none() || !direct_ids.insert(&endpoint.id)
        })
    {
        return Err(PolicyError::Endpoint);
    }
    validate_transports(&policy.transports)?;
    Ok(VerifiedPolicy {
        checkpoint: PolicyCheckpoint {
            version: policy.version,
            issued_at: policy.issued_at,
        },
        policy,
    })
}

/// Fetches at most 64 KiB without following redirects. Production URLs must use HTTPS; loopback
/// HTTP is allowed only to support local control-plane development and tests.
pub async fn fetch_policy(
    url: &str,
    tunnel_bearer: &str,
    pinned_signing_key_b64url: &str,
    expected_server_noise_key: &[u8; 32],
    minimum_version: u64,
    checkpoint: PolicyCheckpoint,
    now: i64,
) -> Result<VerifiedPolicy, PolicyError> {
    if tunnel_bearer.is_empty()
        || tunnel_bearer.len() > 4096
        || tunnel_bearer.bytes().any(|b| b.is_ascii_control())
    {
        return Err(PolicyError::Invalid);
    }
    let endpoint = Url::parse(url).map_err(|_| PolicyError::Endpoint)?;
    validate_fetch_url(&endpoint)?;
    use futures_util::{stream::FuturesUnordered, StreamExt};
    let host = endpoint.host_str().ok_or(PolicyError::Endpoint)?;
    let addresses = tokio::time::timeout(
        Duration::from_secs(4),
        crate::ingress_dns::lookup(
            host,
            endpoint
                .port_or_known_default()
                .ok_or(PolicyError::Endpoint)?,
        ),
    )
    .await
    .map_err(|_| PolicyError::Request)?
    .map_err(|_| PolicyError::Request)?;
    let mut attempts = FuturesUnordered::new();
    for address in addresses.into_iter().take(4) {
        let client = crate::ingress_dns::http(Client::builder())
            .resolve(host, address)
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(10))
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|_| PolicyError::Request)?;
        let endpoint = endpoint.clone();
        attempts.push(async move {
            let response = client
                .get(endpoint)
                .bearer_auth(tunnel_bearer)
                .header("x-rays-direct-policy", "1")
                .header("x-rays-h2-connect", "1")
                .header(reqwest::header::ACCEPT, "application/json")
                .send()
                .await
                .map_err(|_| PolicyError::Request)?;
            let status = response.status();
            if !status.is_success() {
                return Err(PolicyError::HttpStatus(status));
            }
            let bytes = read_bounded(response).await?;
            verify_policy_response(
                &bytes,
                pinned_signing_key_b64url,
                expected_server_noise_key,
                minimum_version,
                checkpoint,
                now,
            )
        });
    }
    let mut error = PolicyError::Request;
    while let Some(result) = attempts.next().await {
        match result {
            Ok(policy) => return Ok(policy),
            Err(PolicyError::Request) => {}
            Err(PolicyError::HttpStatus(status))
                if status.is_server_error() || matches!(status.as_u16(), 408 | 429) =>
            {
                error = PolicyError::HttpStatus(status)
            }
            Err(other) => return Err(other),
        }
    }
    Err(error)
}

fn decode_exact<const N: usize>(value: &str) -> Result<[u8; N], PolicyError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .map_err(|_| PolicyError::Signature)?;
    decoded.try_into().map_err(|_| PolicyError::Signature)
}

fn validate_endpoints(endpoints: &[String]) -> Result<(), PolicyError> {
    if endpoints.is_empty() || endpoints.len() > MAX_ENDPOINTS {
        return Err(PolicyError::Endpoint);
    }
    let mut distinct = HashSet::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let parsed = Url::parse(endpoint).map_err(|_| PolicyError::Endpoint)?;
        validate_origin(&parsed)?;
        if parsed.as_str().trim_end_matches('/') != endpoint.trim_end_matches('/')
            || !distinct.insert(parsed.as_str().trim_end_matches('/').to_owned())
        {
            return Err(PolicyError::Endpoint);
        }
    }
    Ok(())
}

fn validate_origin(url: &Url) -> Result<(), PolicyError> {
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err(PolicyError::Endpoint);
    }
    let host = url.host_str().ok_or(PolicyError::Endpoint)?;
    let ip = host.trim_matches(['[', ']']).parse::<IpAddr>().ok();
    let loopback = host.eq_ignore_ascii_case("localhost") || ip.is_some_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" if ip.is_none() || loopback => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(PolicyError::Endpoint),
    }
}

fn validate_transports(transports: &[String]) -> Result<(), PolicyError> {
    if transports.is_empty() || transports.len() > 4 {
        return Err(PolicyError::Transport);
    }
    let mut distinct = HashSet::with_capacity(transports.len());
    for transport in transports {
        if !matches!(
            transport.as_str(),
            "websocket" | "https_polling" | "native_quic" | "native_tls"
        ) || !distinct.insert(transport)
        {
            return Err(PolicyError::Transport);
        }
    }
    Ok(())
}

/// Checks a control-plane policy URL before use. Query strings are forbidden so credentials or
/// other sensitive request state cannot be smuggled into URLs and logs.
pub fn validate_policy_url(value: &str) -> Result<(), PolicyError> {
    let url = Url::parse(value).map_err(|_| PolicyError::Endpoint)?;
    validate_fetch_url(&url)
}

fn validate_fetch_url(url: &Url) -> Result<(), PolicyError> {
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(PolicyError::Endpoint);
    }
    let host = url.host_str().ok_or(PolicyError::Endpoint)?;
    let ip = host.trim_matches(['[', ']']).parse::<IpAddr>().ok();
    let loopback = host.eq_ignore_ascii_case("localhost") || ip.is_some_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" if ip.is_none() || loopback => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(PolicyError::Endpoint),
    }
}

async fn read_bounded(response: Response) -> Result<Vec<u8>, PolicyError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_POLICY_BYTES as u64)
    {
        return Err(PolicyError::TooLarge);
    }
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| PolicyError::Request)? {
        if bytes.len().saturating_add(chunk.len()) > MAX_POLICY_BYTES {
            return Err(PolicyError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
