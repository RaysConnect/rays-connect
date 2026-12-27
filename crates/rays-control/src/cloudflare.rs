//! Narrow Cloudflare Tunnel provisioner for one public hostname.
//!
//! The request shapes follow Cloudflare's remote tunnel API:
//! <https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel-api/>
//! plus the [tunnel create API](https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/methods/create/),
//! [connector token API](https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/subresources/token/methods/get/),
//! and [DNS record create API](https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/create/).
//! This module never creates zones, deletes DNS records, or targets a public origin IP.
//! For a Cloudflare API token, grant only Account / Cloudflare Tunnel / Edit and Zone / DNS /
//! Edit, scoped to the single account and zone. The create-and-publish guide also lists the
//! Cloudflare One Connector write permissions as alternatives for tunnel operations.
//! It does not create Cloudflare Access applications or enforce visitor authentication; the
//! published hostname is public unless an operator configures an Access policy separately.

use reqwest::{redirect::Policy, Client, Method, Response, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{net::IpAddr, time::Duration};
use thiserror::Error;
use zeroize::Zeroizing;

const API_ORIGIN: &str = "https://api.cloudflare.com";
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum CloudflareError {
    #[error("invalid Cloudflare provisioning input")]
    InvalidInput,
    #[error("Cloudflare API base URL must use api.cloudflare.com HTTPS or loopback HTTP")]
    InvalidApiBase,
    #[error("Cloudflare API request failed")]
    Transport,
    #[error("Cloudflare API returned HTTP status {0}")]
    HttpStatus(StatusCode),
    #[error("Cloudflare API rejected the request")]
    ApiRejected,
    #[error("Cloudflare API response was malformed")]
    MalformedResponse,
    #[error("Cloudflare API response exceeded the 1 MiB limit")]
    ResponseTooLarge,
    #[error("zone does not belong to the configured account or hostname")]
    ZoneMismatch,
    #[error("hostname already has one or more DNS records")]
    HostnameInUse,
    #[error("an untracked tunnel with the deterministic tunnel name exists")]
    UntrackedTunnel,
    #[error("Cloudflare resources no longer match this provisioned plan")]
    OwnershipMismatch,
    #[error("Cloudflare returned an ambiguous duplicate resource")]
    AmbiguousResource,
    #[error("failed to persist Cloudflare provisioning checkpoint")]
    Checkpoint,
}

/// Cloudflare API credentials are zeroized on drop and intentionally have no `Debug` impl.
pub struct CloudflareApiToken(Zeroizing<String>);

impl CloudflareApiToken {
    pub fn new(value: impl Into<String>) -> Result<Self, CloudflareError> {
        let value = value.into();
        if value.trim().is_empty()
            || value.len() > 4096
            || value.bytes().any(|b| b.is_ascii_control())
        {
            return Err(CloudflareError::InvalidInput);
        }
        Ok(Self(Zeroizing::new(value)))
    }

    fn expose(&self) -> &str {
        self.0.as_str()
    }
}

/// A tunnel connector token returned by Cloudflare. Keep this in a mode-0600 secret file.
pub struct TunnelToken(Zeroizing<String>);

impl TunnelToken {
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }
}

/// A read-only plan, serializable by the caller before applying so retries use the same intent.
/// Its private fields prevent callers from constructing a plan that bypasses `inspect`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudflarePlan {
    account_id: String,
    zone_id: String,
    zone_name: String,
    hostname: String,
    upstream: String,
    tunnel_name: String,
    #[serde(default)]
    tunnel_id: Option<String>,
    #[serde(default)]
    tunnel_create_attempted: bool,
    #[serde(default)]
    dns_create_attempted: bool,
    #[serde(default)]
    dns_record_id: Option<String>,
}

impl CloudflarePlan {
    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    pub fn upstream(&self) -> &str {
        &self.upstream
    }

    pub fn tunnel_name(&self) -> &str {
        &self.tunnel_name
    }

    pub fn tunnel_id(&self) -> Option<&str> {
        self.tunnel_id.as_deref()
    }
}

pub struct ProvisionedTunnel {
    pub tunnel_id: String,
    pub tunnel_name: String,
    pub hostname: String,
    pub upstream: String,
    pub dns_record_id: String,
    pub dns_target: String,
    pub connector_token: TunnelToken,
}

pub struct CloudflareProvisioner {
    client: Client,
    api_base: Url,
    token: CloudflareApiToken,
    account_id: String,
    zone_id: String,
}

impl CloudflareProvisioner {
    pub fn new(
        token: CloudflareApiToken,
        account_id: impl Into<String>,
        zone_id: impl Into<String>,
    ) -> Result<Self, CloudflareError> {
        Self::with_api_base(token, account_id, zone_id, API_ORIGIN)
    }

    /// Non-production API URL override, restricted to loopback HTTP for mock servers.
    pub fn with_api_base(
        token: CloudflareApiToken,
        account_id: impl Into<String>,
        zone_id: impl Into<String>,
        api_base: &str,
    ) -> Result<Self, CloudflareError> {
        let account_id = account_id.into();
        let zone_id = zone_id.into();
        if !validate_cloudflare_id(&account_id) || !validate_cloudflare_id(&zone_id) {
            return Err(CloudflareError::InvalidInput);
        }
        let mut api_base = Url::parse(api_base).map_err(|_| CloudflareError::InvalidApiBase)?;
        let host = api_base.host_str().ok_or(CloudflareError::InvalidApiBase)?;
        let loopback_http = api_base.scheme() == "http"
            && (host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<IpAddr>()
                    .is_ok_and(|address| address.is_loopback()));
        let production_https = api_base.scheme() == "https"
            && host.eq_ignore_ascii_case("api.cloudflare.com")
            && api_base.port_or_known_default() == Some(443);
        if !(loopback_http || production_https)
            || !api_base.username().is_empty()
            || api_base.password().is_some()
            || api_base.query().is_some()
            || api_base.fragment().is_some()
            || !matches!(api_base.path(), "" | "/")
        {
            return Err(CloudflareError::InvalidApiBase);
        }
        api_base.set_path("/client/v4/");
        let client = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| CloudflareError::Transport)?;
        Ok(Self {
            client,
            api_base,
            token,
            account_id,
            zone_id,
        })
    }

    /// Validates zone ownership, confirms the hostname is unused, and returns an immutable intent.
    pub async fn inspect(
        &self,
        hostname: &str,
        upstream: &str,
    ) -> Result<CloudflarePlan, CloudflareError> {
        let hostname = validate_hostname(hostname)?;
        let upstream = validate_loopback_upstream(upstream)?;
        let zone = self.fetch_zone().await?;
        if !hostname_in_zone(&hostname, &zone.name) {
            return Err(CloudflareError::ZoneMismatch);
        }
        let tunnel_name = tunnel_name(&hostname);
        if !self.tunnels_named(&tunnel_name).await?.is_empty() {
            return Err(CloudflareError::UntrackedTunnel);
        }
        if !self.dns_records(&hostname).await?.is_empty() {
            return Err(CloudflareError::HostnameInUse);
        }
        Ok(CloudflarePlan {
            account_id: self.account_id.clone(),
            zone_id: self.zone_id.clone(),
            zone_name: zone.name,
            hostname,
            upstream,
            tunnel_name,
            tunnel_id: None,
            tunnel_create_attempted: false,
            dns_create_attempted: false,
            dns_record_id: None,
        })
    }

    /// Applies only a plan produced by `inspect` and/or resumed from its saved serialized state.
    /// Repeated calls reconcile the same tunnel configuration and CNAME; conflicting DNS is refused.
    pub async fn apply(
        &self,
        plan: &mut CloudflarePlan,
    ) -> Result<ProvisionedTunnel, CloudflareError> {
        self.apply_with_checkpoint(plan, |_| Ok(())).await
    }

    /// Applies a plan while durably checkpointing intent before each remote write and resource
    /// ownership immediately after discovery/creation. The callback must persist the serialized
    /// plan synchronously; its error aborts before the next write.
    pub async fn apply_with_checkpoint<F>(
        &self,
        plan: &mut CloudflarePlan,
        mut checkpoint: F,
    ) -> Result<ProvisionedTunnel, CloudflareError>
    where
        F: FnMut(&CloudflarePlan) -> Result<(), CloudflareError>,
    {
        self.validate_plan(plan).await?;
        let mut tunnel = self.find_tracked_tunnel(plan).await?;
        if tunnel.is_none() {
            let records = self.dns_records(&plan.hostname).await?;
            if !records.is_empty() {
                return Err(CloudflareError::HostnameInUse);
            }
        }
        let (tunnel_id, token) = match tunnel.take() {
            Some(tunnel) => {
                let id = tunnel.id;
                let token = self.fetch_tunnel_token(&id).await?;
                (id, token)
            }
            None => self.create_or_recover_tunnel(plan, &mut checkpoint).await?,
        };
        plan.tunnel_id = Some(tunnel_id.clone());
        checkpoint(plan)?;
        let target = format!("{tunnel_id}.cfargotunnel.com");
        self.put_tunnel_config(plan, &tunnel_id).await?;
        let dns_record_id = self
            .ensure_dns_record(plan, &target, &mut checkpoint)
            .await?;
        plan.dns_record_id = Some(dns_record_id.clone());
        checkpoint(plan)?;
        Ok(ProvisionedTunnel {
            tunnel_id,
            tunnel_name: plan.tunnel_name.clone(),
            hostname: plan.hostname.clone(),
            upstream: plan.upstream.clone(),
            dns_record_id,
            dns_target: target,
            connector_token: token,
        })
    }

    async fn validate_plan(&self, plan: &CloudflarePlan) -> Result<(), CloudflareError> {
        if plan.account_id != self.account_id
            || plan.zone_id != self.zone_id
            || validate_hostname(&plan.hostname)? != plan.hostname
            || validate_loopback_upstream(&plan.upstream)? != plan.upstream
            || plan.tunnel_name != tunnel_name(&plan.hostname)
            || plan
                .tunnel_id
                .as_deref()
                .is_some_and(|id| validate_tunnel_id(id).is_err())
            || (plan.dns_record_id.is_some() && plan.tunnel_id.is_none())
        {
            return Err(CloudflareError::InvalidInput);
        }
        let zone = self.fetch_zone().await?;
        if zone.name != plan.zone_name || !hostname_in_zone(&plan.hostname, &zone.name) {
            return Err(CloudflareError::ZoneMismatch);
        }
        Ok(())
    }

    async fn fetch_zone(&self) -> Result<ZoneResult, CloudflareError> {
        let response: ApiEnvelope<ZoneResult> = self
            .request_json(Method::GET, &format!("zones/{}", self.zone_id), None)
            .await?;
        let zone = response.result.ok_or(CloudflareError::MalformedResponse)?;
        if zone.id != self.zone_id
            || zone.account.id != self.account_id
            || validate_hostname(&zone.name).map_or(true, |name| name != zone.name)
        {
            return Err(CloudflareError::ZoneMismatch);
        }
        Ok(zone)
    }

    async fn tunnels_named(&self, name: &str) -> Result<Vec<TunnelEntry>, CloudflareError> {
        let path = format!("accounts/{}/cfd_tunnel", self.account_id);
        let url = self.api_url(&path)?;
        let mut url = url;
        url.query_pairs_mut()
            .append_pair("name", name)
            .append_pair("is_deleted", "false")
            .append_pair("per_page", "100");
        let response: ApiEnvelope<Vec<TunnelEntry>> =
            self.request_url(Method::GET, url, None).await?;
        let mut result = response.result.ok_or(CloudflareError::MalformedResponse)?;
        let total = response
            .result_info
            .and_then(|info| info.total_count)
            .unwrap_or(result.len() as u64);
        if total > 100 || result.len() as u64 != total {
            return Err(CloudflareError::AmbiguousResource);
        }
        result.retain(|tunnel| tunnel.name == name && tunnel.deleted_at.is_none());
        if result.len() > 1 {
            return Err(CloudflareError::AmbiguousResource);
        }
        Ok(result)
    }

    async fn find_tracked_tunnel(
        &self,
        plan: &CloudflarePlan,
    ) -> Result<Option<TunnelEntry>, CloudflareError> {
        let matches = self.tunnels_named(&plan.tunnel_name).await?;
        match (plan.tunnel_id.as_deref(), matches.into_iter().next()) {
            (None, None) => Ok(None),
            (None, Some(tunnel))
                if plan.tunnel_create_attempted && tunnel.account_tag == self.account_id =>
            {
                Ok(Some(tunnel))
            }
            (None, Some(_)) => Err(CloudflareError::UntrackedTunnel),
            (Some(expected), Some(tunnel))
                if tunnel.id == expected && tunnel.account_tag == self.account_id =>
            {
                Ok(Some(tunnel))
            }
            (Some(_), _) => Err(CloudflareError::OwnershipMismatch),
        }
    }

    async fn create_or_recover_tunnel(
        &self,
        plan: &mut CloudflarePlan,
        checkpoint: &mut impl FnMut(&CloudflarePlan) -> Result<(), CloudflareError>,
    ) -> Result<(String, TunnelToken), CloudflareError> {
        let path = format!("accounts/{}/cfd_tunnel", self.account_id);
        plan.tunnel_create_attempted = true;
        checkpoint(plan)?;
        let created = self
            .request_json::<TunnelCreateResult>(
                Method::POST,
                &path,
                Some(json!({"name":plan.tunnel_name,"config_src":"cloudflare"})),
            )
            .await;
        match created {
            Ok(envelope) => {
                let result = envelope.result.ok_or(CloudflareError::MalformedResponse)?;
                if result.account_tag != self.account_id || result.name != plan.tunnel_name {
                    return Err(CloudflareError::OwnershipMismatch);
                }
                let id = validate_tunnel_id(&result.id)?;
                let token = match result.token.filter(|value| !value.is_empty()) {
                    Some(value) => TunnelToken(value.0),
                    None => self.fetch_tunnel_token(&id).await?,
                };
                Ok((id, token))
            }
            Err(error) => {
                if !ambiguous_write_outcome(&error) {
                    return Err(error);
                }
                // Create may have committed while its response was lost. Recover only the single
                // exact deterministic name from this operation's previously clean plan.
                let existing = self.tunnels_named(&plan.tunnel_name).await?;
                let Some(tunnel) = existing.into_iter().next() else {
                    return Err(error);
                };
                if tunnel.account_tag != self.account_id {
                    return Err(CloudflareError::OwnershipMismatch);
                }
                let id = validate_tunnel_id(&tunnel.id)?;
                Ok((id.clone(), self.fetch_tunnel_token(&id).await?))
            }
        }
    }

    async fn fetch_tunnel_token(&self, tunnel_id: &str) -> Result<TunnelToken, CloudflareError> {
        let path = format!("accounts/{}/cfd_tunnel/{tunnel_id}/token", self.account_id);
        let response: ApiEnvelope<TunnelTokenResult> =
            self.request_json(Method::GET, &path, None).await?;
        let token = response
            .result
            .map(|value| match value {
                TunnelTokenResult::String(token) => token.0,
                TunnelTokenResult::Object { token } => token.0,
            })
            .filter(|value| !value.is_empty())
            .ok_or(CloudflareError::MalformedResponse)?;
        Ok(TunnelToken(token))
    }

    async fn put_tunnel_config(
        &self,
        plan: &CloudflarePlan,
        tunnel_id: &str,
    ) -> Result<(), CloudflareError> {
        let path = format!(
            "accounts/{}/cfd_tunnel/{tunnel_id}/configurations",
            self.account_id
        );
        let value: ApiEnvelope<Value> = self
            .request_json(
                Method::PUT,
                &path,
                Some(json!({"config":{"ingress":[
                    {"hostname":plan.hostname,"service":plan.upstream,"originRequest":{}},
                    {"service":"http_status:404"}
                ]}})),
            )
            .await?;
        if value.result.is_none() {
            return Err(CloudflareError::MalformedResponse);
        }
        Ok(())
    }

    async fn dns_records(&self, hostname: &str) -> Result<Vec<DnsRecord>, CloudflareError> {
        let path = format!("zones/{}/dns_records", self.zone_id);
        let mut url = self.api_url(&path)?;
        url.query_pairs_mut()
            .append_pair("name", hostname)
            .append_pair("per_page", "100")
            .append_pair("page", "1");
        let response: ApiEnvelope<Vec<DnsRecord>> =
            self.request_url(Method::GET, url, None).await?;
        let records = response.result.ok_or(CloudflareError::MalformedResponse)?;
        let total = response
            .result_info
            .and_then(|info| info.total_count)
            .unwrap_or(records.len() as u64);
        if total > 100 || records.len() as u64 != total {
            return Err(CloudflareError::AmbiguousResource);
        }
        Ok(records
            .into_iter()
            .filter(|record| record.name == hostname)
            .collect())
    }

    async fn ensure_dns_record(
        &self,
        plan: &mut CloudflarePlan,
        target: &str,
        checkpoint: &mut impl FnMut(&CloudflarePlan) -> Result<(), CloudflareError>,
    ) -> Result<String, CloudflareError> {
        let records = self.dns_records(&plan.hostname).await?;
        if let Some(record_id) = plan.dns_record_id.as_deref() {
            if records.len() != 1 {
                return Err(CloudflareError::OwnershipMismatch);
            }
            let record = &records[0];
            if record.id != record_id
                || record.kind != "CNAME"
                || record.content.trim_end_matches('.') != target
                || record.proxied != Some(true)
            {
                return Err(CloudflareError::OwnershipMismatch);
            }
            return Ok(record_id.to_owned());
        }
        if !records.is_empty() {
            if plan.tunnel_id.is_some()
                && plan.tunnel_create_attempted
                && plan.dns_create_attempted
                && records.len() == 1
                && records[0].kind == "CNAME"
                && records[0].content.trim_end_matches('.') == target
                && records[0].proxied == Some(true)
            {
                return Ok(records[0].id.clone());
            }
            return Err(CloudflareError::HostnameInUse);
        }
        let path = format!("zones/{}/dns_records", self.zone_id);
        plan.dns_create_attempted = true;
        checkpoint(plan)?;
        let created = self
            .request_json::<DnsRecord>(
                Method::POST,
                &path,
                Some(json!({"type":"CNAME","name":plan.hostname,"content":target,"proxied":true})),
            )
            .await;
        match created {
            Ok(envelope) => {
                let record = envelope.result.ok_or(CloudflareError::MalformedResponse)?;
                if record.name != plan.hostname
                    || record.kind != "CNAME"
                    || record.content.trim_end_matches('.') != target
                    || record.proxied != Some(true)
                {
                    return Err(CloudflareError::OwnershipMismatch);
                }
                Ok(record.id)
            }
            Err(error) => {
                if !ambiguous_write_outcome(&error) {
                    return Err(error);
                }
                // DNS creation is not repeated blindly after a lost response. Read back and
                // accept only one exact proxied CNAME to this plan's tunnel target.
                let records = self.dns_records(&plan.hostname).await?;
                if records.len() == 1
                    && records[0].kind == "CNAME"
                    && records[0].content.trim_end_matches('.') == target
                    && records[0].proxied == Some(true)
                {
                    Ok(records[0].id.clone())
                } else if records.is_empty() {
                    Err(error)
                } else {
                    Err(CloudflareError::HostnameInUse)
                }
            }
        }
    }

    fn api_url(&self, path: &str) -> Result<Url, CloudflareError> {
        self.api_base
            .join(path)
            .map_err(|_| CloudflareError::InvalidApiBase)
    }

    async fn request_json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<ApiEnvelope<T>, CloudflareError> {
        let url = self.api_url(path)?;
        self.request_url(method, url, body).await
    }

    async fn request_url<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<Value>,
    ) -> Result<ApiEnvelope<T>, CloudflareError> {
        let mut request = self
            .client
            .request(method, url)
            .bearer_auth(self.token.expose())
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|_| CloudflareError::Transport)?;
        let status = response.status();
        if !status.is_success() {
            return Err(CloudflareError::HttpStatus(status));
        }
        let bytes = Zeroizing::new(bounded_body(response).await?);
        let envelope: ApiEnvelope<T> =
            serde_json::from_slice(&bytes).map_err(|_| CloudflareError::MalformedResponse)?;
        if !envelope.success {
            return Err(CloudflareError::ApiRejected);
        }
        Ok(envelope)
    }
}

async fn bounded_body(mut response: Response) -> Result<Vec<u8>, CloudflareError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(CloudflareError::ResponseTooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| CloudflareError::Transport)?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(CloudflareError::ResponseTooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn validate_cloudflare_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn ambiguous_write_outcome(error: &CloudflareError) -> bool {
    match error {
        CloudflareError::Transport | CloudflareError::MalformedResponse => true,
        CloudflareError::HttpStatus(status) => status.is_server_error(),
        _ => false,
    }
}

fn validate_tunnel_id(value: &str) -> Result<String, CloudflareError> {
    uuid::Uuid::parse_str(value)
        .map(|_| value.to_ascii_lowercase())
        .map_err(|_| CloudflareError::MalformedResponse)
}

fn validate_hostname(value: &str) -> Result<String, CloudflareError> {
    let hostname = value.trim_end_matches('.').to_ascii_lowercase();
    if hostname.is_empty() || hostname.len() > 253 || value.ends_with("..") {
        return Err(CloudflareError::InvalidInput);
    }
    for label in hostname.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(CloudflareError::InvalidInput);
        }
    }
    Ok(hostname)
}

fn validate_loopback_upstream(value: &str) -> Result<String, CloudflareError> {
    let parsed = Url::parse(value).map_err(|_| CloudflareError::InvalidInput)?;
    let host = parsed.host_str().ok_or(CloudflareError::InvalidInput)?;
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    if parsed.scheme() != "http"
        || !loopback
        || parsed.port().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(CloudflareError::InvalidInput);
    }
    Ok(parsed.to_string().trim_end_matches('/').to_owned())
}

fn hostname_in_zone(hostname: &str, zone: &str) -> bool {
    hostname == zone
        || hostname
            .strip_suffix(zone)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn tunnel_name(hostname: &str) -> String {
    let digest = Sha256::digest(hostname.as_bytes());
    let suffix = hex::encode(&digest[..6]);
    let slug: String = hostname
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() {
                byte as char
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    format!("rays-{slug}-{suffix}")
}

#[derive(Deserialize)]
struct ApiEnvelope<T> {
    success: bool,
    result: Option<T>,
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

#[derive(Deserialize)]
struct ResultInfo {
    total_count: Option<u64>,
}

#[derive(Deserialize)]
struct ZoneResult {
    id: String,
    name: String,
    account: ZoneAccount,
}

#[derive(Deserialize)]
struct ZoneAccount {
    id: String,
}

#[derive(Deserialize)]
struct TunnelEntry {
    id: String,
    name: String,
    account_tag: String,
    #[serde(default)]
    deleted_at: Option<String>,
}

#[derive(Deserialize)]
struct TunnelCreateResult {
    id: String,
    name: String,
    account_tag: String,
    token: Option<SecretField>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TunnelTokenResult {
    String(SecretField),
    Object { token: SecretField },
}

struct SecretField(Zeroizing<String>);

impl SecretField {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'de> Deserialize<'de> for SecretField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(|value| Self(Zeroizing::new(value)))
    }
}

#[derive(Deserialize)]
struct DnsRecord {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    name: String,
    content: String,
    proxied: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        extract::State,
        http::{Request, Response},
        routing::any,
        Router,
    };
    use serde_json::Value;
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::{Arc, Mutex},
    };
    use tokio::{net::TcpListener, task::JoinHandle};

    const ACCOUNT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ZONE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const TUNNEL: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const API_TOKEN: &str = "mock-api-secret-never-printed";
    const CONNECTOR_TOKEN: &str = "mock-connector-token-secret";

    #[derive(Default)]
    struct MockState {
        auth_ok: bool,
        zone_account_id: String,
        zone_name: String,
        tunnel: Option<(String, String)>,
        dns: Vec<Value>,
        config: Option<Value>,
        fail_tunnel_create_response_once: bool,
        fail_tunnel_token_response_once: bool,
        fail_dns_create_response_once: bool,
        oversized_zone_response: bool,
        redirect_zone_response: bool,
        tunnel_creates: usize,
        dns_creates: usize,
        config_updates: usize,
    }

    async fn mock_api() -> (String, Arc<Mutex<MockState>>, JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockState {
            auth_ok: true,
            zone_account_id: ACCOUNT.to_owned(),
            zone_name: "example.com".to_owned(),
            fail_tunnel_create_response_once: true,
            fail_tunnel_token_response_once: true,
            fail_dns_create_response_once: true,
            ..Default::default()
        }));
        let app = Router::new()
            .fallback(any(mock_handler))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}"), state, task)
    }

    fn json_response(status: StatusCode, value: Value) -> Response<Body> {
        Response::builder()
            .status(status)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(Body::from(value.to_string()))
            .unwrap()
    }

    fn envelope(result: Value) -> Response<Body> {
        json_response(
            StatusCode::OK,
            json!({"success":true,"errors":[],"messages":[],"result":result}),
        )
    }

    async fn mock_handler(
        State(state): State<Arc<Mutex<MockState>>>,
        request: Request<Body>,
    ) -> Response<Body> {
        let authorized = request
            .headers()
            .get(reqwest::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            == Some("Bearer mock-api-secret-never-printed");
        state.lock().unwrap().auth_ok &= authorized;
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or_default().to_owned();
        let body = to_bytes(request.into_body(), 64 * 1024)
            .await
            .unwrap_or_default();
        let input: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);

        if path == "/client/v4/zones/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" && method == Method::GET {
            let mock = state.lock().unwrap();
            if mock.redirect_zone_response {
                return Response::builder()
                    .status(StatusCode::FOUND)
                    .header(reqwest::header::LOCATION, "/redirect-target")
                    .body(Body::empty())
                    .unwrap();
            }
            if mock.oversized_zone_response {
                let mut response = Response::new(Body::from(vec![b'x'; MAX_RESPONSE_BYTES + 1]));
                *response.status_mut() = StatusCode::OK;
                return response;
            }
            return envelope(json!({
                "id":ZONE,"name":mock.zone_name,"account":{"id":mock.zone_account_id}
            }));
        }
        if path == "/client/v4/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/cfd_tunnel"
            && method == Method::GET
        {
            let name = query
                .split('&')
                .find_map(|part| part.strip_prefix("name="))
                .unwrap_or_default();
            let mock = state.lock().unwrap();
            let tunnels = mock
                .tunnel
                .as_ref()
                .filter(|(stored_name, _)| stored_name == name)
                .map(|(stored_name, id)| {
                    vec![
                        json!({"id":id,"name":stored_name,"account_tag":ACCOUNT,"deleted_at":null}),
                    ]
                })
                .unwrap_or_default();
            return envelope(json!(tunnels));
        }
        if path == "/client/v4/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/cfd_tunnel"
            && method == Method::POST
        {
            let name = input["name"].as_str().unwrap_or_default().to_owned();
            if input["config_src"] != "cloudflare" {
                return json_response(StatusCode::BAD_REQUEST, json!({"success":false}));
            }
            let mut mock = state.lock().unwrap();
            mock.tunnel_creates += 1;
            mock.tunnel = Some((name.clone(), TUNNEL.to_owned()));
            if mock.fail_tunnel_create_response_once {
                mock.fail_tunnel_create_response_once = false;
                return json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({"success":false}));
            }
            return envelope(
                json!({"id":TUNNEL,"name":name,"account_tag":ACCOUNT,"token":CONNECTOR_TOKEN}),
            );
        }
        if path.ends_with(&format!("/cfd_tunnel/{TUNNEL}/token")) && method == Method::GET {
            let mut mock = state.lock().unwrap();
            if mock.fail_tunnel_token_response_once {
                mock.fail_tunnel_token_response_once = false;
                return json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({"success":false}));
            }
            drop(mock);
            return envelope(json!({"token":CONNECTOR_TOKEN}));
        }
        if path.ends_with(&format!("/cfd_tunnel/{TUNNEL}/configurations")) && method == Method::PUT
        {
            let mut mock = state.lock().unwrap();
            mock.config_updates += 1;
            mock.config = Some(input);
            return envelope(json!({"version":1}));
        }
        if path == "/client/v4/zones/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/dns_records"
            && method == Method::GET
        {
            let name = query
                .split('&')
                .find_map(|part| part.strip_prefix("name="))
                .unwrap_or_default();
            let mock = state.lock().unwrap();
            let records: Vec<Value> = mock
                .dns
                .iter()
                .filter(|record| record["name"] == name)
                .cloned()
                .collect();
            let count = records.len();
            return json_response(
                StatusCode::OK,
                json!({"success":true,"result":records,"result_info":{"total_count":count}}),
            );
        }
        if path == "/client/v4/zones/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/dns_records"
            && method == Method::POST
        {
            let mut mock = state.lock().unwrap();
            mock.dns_creates += 1;
            let record = json!({
                "id":"dns-record-1","type":input["type"],"name":input["name"],
                "content":input["content"],"proxied":input["proxied"]
            });
            mock.dns.push(record.clone());
            if mock.fail_dns_create_response_once {
                mock.fail_dns_create_response_once = false;
                return json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({"success":false}));
            }
            return envelope(record);
        }
        json_response(StatusCode::NOT_FOUND, json!({"success":false}))
    }

    fn provisioner(base: &str) -> CloudflareProvisioner {
        CloudflareProvisioner::with_api_base(
            CloudflareApiToken::new(API_TOKEN).unwrap(),
            ACCOUNT,
            ZONE,
            base,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn creates_loopback_tunnel_and_proxied_cname_and_recovers_lost_create_response() {
        let (base, state, server) = mock_api().await;
        let api = provisioner(&base);
        let mut plan = api
            .inspect("admin.example.com", "http://127.0.0.1:8765")
            .await
            .unwrap();
        assert!(plan.tunnel_name().starts_with("rays-admin-example-com-"));
        let mut checkpoint = None;
        let first = api
            .apply_with_checkpoint(&mut plan, |plan| {
                checkpoint = Some(serde_json::to_vec(plan).unwrap());
                Ok(())
            })
            .await;
        assert!(matches!(
            first,
            Err(CloudflareError::HttpStatus(
                StatusCode::INTERNAL_SERVER_ERROR
            ))
        ));
        let mut resumed: CloudflarePlan =
            serde_json::from_slice(checkpoint.as_ref().unwrap()).unwrap();
        let result = api
            .apply_with_checkpoint(&mut resumed, |plan| {
                checkpoint = Some(serde_json::to_vec(plan).unwrap());
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(result.tunnel_id, TUNNEL);
        assert_eq!(result.dns_target, format!("{TUNNEL}.cfargotunnel.com"));
        assert_eq!(result.connector_token.expose_secret(), CONNECTOR_TOKEN);
        assert_eq!(resumed.tunnel_id(), Some(TUNNEL));
        assert!(state.lock().unwrap().auth_ok);

        {
            let mock = state.lock().unwrap();
            assert_eq!(mock.tunnel_creates, 1);
            assert_eq!(mock.dns_creates, 1);
            let dns = &mock.dns[0];
            assert_eq!(dns["type"], "CNAME");
            assert_eq!(dns["content"], format!("{TUNNEL}.cfargotunnel.com"));
            assert_eq!(dns["proxied"], true);
            assert_eq!(
                mock.config.as_ref().unwrap()["config"]["ingress"][0]["service"],
                "http://127.0.0.1:8765"
            );
            assert_eq!(
                mock.config.as_ref().unwrap()["config"]["ingress"][1]["service"],
                "http_status:404"
            );
        }

        let serialized = serde_json::to_vec(&resumed).unwrap();
        let mut resumed: CloudflarePlan = serde_json::from_slice(&serialized).unwrap();
        api.apply(&mut resumed).await.unwrap();
        let mock = state.lock().unwrap();
        assert_eq!(mock.tunnel_creates, 1);
        assert_eq!(mock.dns_creates, 1);
        assert_eq!(mock.config_updates, 2);
        server.abort();
    }

    #[tokio::test]
    async fn refuses_existing_dns_records_without_modifying_them() {
        let (base, state, server) = mock_api().await;
        state.lock().unwrap().dns.push(json!({
            "id":"existing-a","type":"A","name":"admin.example.com",
            "content":"203.0.113.10","proxied":false
        }));
        let api = provisioner(&base);
        assert!(matches!(
            api.inspect("admin.example.com", "http://localhost:8765")
                .await,
            Err(CloudflareError::HostnameInUse)
        ));
        let mock = state.lock().unwrap();
        assert_eq!(mock.dns_creates, 0);
        assert_eq!(mock.tunnel_creates, 0);
        assert_eq!(mock.dns.len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn rechecks_hostname_before_creating_a_tunnel() {
        let (base, state, server) = mock_api().await;
        let api = provisioner(&base);
        let mut plan = api
            .inspect("admin.example.com", "http://127.0.0.1:8765")
            .await
            .unwrap();
        state.lock().unwrap().dns.push(json!({
            "id":"racing-a","type":"A","name":"admin.example.com",
            "content":"203.0.113.9","proxied":false
        }));
        assert!(matches!(
            api.apply(&mut plan).await,
            Err(CloudflareError::HostnameInUse)
        ));
        let mock = state.lock().unwrap();
        assert_eq!(mock.tunnel_creates, 0);
        assert_eq!(mock.dns_creates, 0);
        server.abort();
    }

    #[tokio::test]
    async fn rejects_wrong_zone_public_upstream_untrusted_api_host_redirect_and_large_body() {
        let (base, state, server) = mock_api().await;
        let api = provisioner(&base);
        state.lock().unwrap().zone_account_id = "cccccccccccccccccccccccccccccccc".to_owned();
        assert!(matches!(
            api.inspect("admin.example.com", "http://127.0.0.1:8765")
                .await,
            Err(CloudflareError::ZoneMismatch)
        ));
        state.lock().unwrap().zone_account_id = ACCOUNT.to_owned();
        assert!(matches!(
            api.inspect("attacker.invalid", "http://127.0.0.1:8765")
                .await,
            Err(CloudflareError::ZoneMismatch)
        ));
        for upstream in [
            "https://127.0.0.1:8765",
            "http://203.0.113.10:8765",
            "http://localhost",
            "http://user@localhost:8765",
        ] {
            assert!(matches!(
                api.inspect("admin.example.com", upstream).await,
                Err(CloudflareError::InvalidInput)
            ));
        }
        assert!(matches!(
            CloudflareProvisioner::with_api_base(
                CloudflareApiToken::new(API_TOKEN).unwrap(),
                ACCOUNT,
                ZONE,
                "https://attacker.example"
            ),
            Err(CloudflareError::InvalidApiBase)
        ));

        state.lock().unwrap().redirect_zone_response = true;
        assert!(matches!(
            api.inspect("admin.example.com", "http://127.0.0.1:8765")
                .await,
            Err(CloudflareError::HttpStatus(StatusCode::FOUND))
        ));
        state.lock().unwrap().redirect_zone_response = false;
        state.lock().unwrap().oversized_zone_response = true;
        assert!(matches!(
            api.inspect("admin.example.com", "http://127.0.0.1:8765")
                .await,
            Err(CloudflareError::ResponseTooLarge)
        ));
        server.abort();
    }

    #[test]
    fn accepts_loopback_ip_literals_only_for_mock_api_and_hostname_scope_is_label_bounded() {
        assert!(
            matches!("127.0.0.1".parse::<IpAddr>().unwrap(), IpAddr::V4(v4) if v4.is_loopback())
        );
        assert!(hostname_in_zone("example.com", "example.com"));
        assert!(hostname_in_zone("admin.example.com", "example.com"));
        assert!(!hostname_in_zone("evil-example.com", "example.com"));
        assert!(validate_hostname("Admin.Example.com").is_ok());
        assert!(validate_hostname("bad..example.com").is_err());
        assert!(validate_hostname("-bad.example.com").is_err());
        assert!(validate_loopback_upstream("http://[::1]:8765").is_ok());
    }
}
