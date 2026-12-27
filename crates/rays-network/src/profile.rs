use anyhow::{bail, ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    time::{SystemTime, UNIX_EPOCH},
};
use url::Url;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Websocket,
    HttpsPolling,
    Quic,
    Tls,
    Tcp,
    Tls2,
    Tls3,
    DirectQuic,
    DirectTls,
    Http,
    Http2,
    Http3,
    Http2Connect,
    Smtp,
}
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub id: String,
    pub url: String,
    pub transport: Transport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_der: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_token: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySource {
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_urls: Vec<String>,
    pub public_key: String,
    #[serde(default)]
    pub minimum_version: u64,
    #[serde(default)]
    pub checkpoint: crate::policy::PolicyCheckpoint,
    #[serde(skip)]
    active: Option<ActivePolicy>,
}

#[derive(Clone)]
struct ActivePolicy {
    expires_at: i64,
}

impl PolicySource {
    pub fn new(url: String, public_key: String, minimum_version: u64) -> Self {
        Self {
            url,
            fallback_urls: Vec::new(),
            public_key,
            minimum_version,
            checkpoint: Default::default(),
            active: None,
        }
    }
}
impl Transport {
    pub fn is_polling(self) -> bool {
        matches!(self, Self::HttpsPolling | Self::Http | Self::Http2)
    }

    pub(crate) fn direct_scheme(self) -> Option<&'static str> {
        match self {
            Self::Tcp => Some("tcp"),
            Self::Http | Self::Http2 => Some("http"),
            Self::Http3 => Some("https"),
            Self::Http2Connect => Some("h2"),
            Self::Smtp => Some("smtp"),
            Self::DirectTls => Some("tls"),
            Self::Tls2 => Some("tls2"),
            Self::Tls3 => Some("tls3"),
            Self::DirectQuic => Some("quic"),
            _ => None,
        }
    }
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("id", &self.id)
            .field("url", &self.url)
            .field("transport", &self.transport)
            .field(
                "ingress_token",
                &self.ingress_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}
fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Client export restriction, retained in private storage and policy refreshes.
    #[serde(default, skip_serializing_if = "is_false")]
    pub secret: bool,
    pub version: u32,
    pub name: String,
    pub server_public_key: String,
    pub device_private_key: String,
    pub tunnel_token: String,
    pub endpoints: Vec<Endpoint>,
    #[serde(default)]
    pub manual_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicySource>,
}
impl Profile {
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() <= 64 * 1024, "profile too large");
        let profile: Self = serde_json::from_str(text)?;
        profile.validate()?;
        Ok(profile)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "unsupported profile version");
        ensure!(
            !self.name.trim().is_empty() && self.name.len() <= 128,
            "invalid profile name"
        );
        ensure!(
            hex::decode(&self.server_public_key)?.len() == 32,
            "invalid server public key"
        );
        ensure!(
            hex::decode(&self.device_private_key)?.len() == 32,
            "invalid device private key"
        );
        ensure!(
            (32..=256).contains(&self.tunnel_token.len()),
            "invalid tunnel token"
        );
        ensure!(
            !self.endpoints.is_empty() && self.endpoints.len() <= 16,
            "invalid endpoints"
        );
        if let Some(source) = &self.policy {
            source.validate()?;
        }
        let mut ids = std::collections::HashSet::new();
        for endpoint in &self.endpoints {
            ensure!(
                !endpoint.id.trim().is_empty()
                    && endpoint.id.len() <= 64
                    && !endpoint.id.chars().any(char::is_control)
                    && ids.insert(&endpoint.id),
                "duplicate or invalid endpoint id"
            );
            if let Some(token) = &endpoint.ingress_token {
                ensure!(
                    (32..=256).contains(&token.len())
                        && token.bytes().all(|b| b.is_ascii_graphic()),
                    "invalid ingress token"
                );
                ensure!(
                    !matches!(endpoint.transport, Transport::Quic | Transport::Tls)
                        && endpoint.transport.direct_scheme().is_none(),
                    "this carrier does not support ingress bearer tokens"
                );
            }
            let url = Url::parse(&endpoint.url)?;
            ensure!(url.port() != Some(0), "invalid endpoint port");
            if matches!(
                endpoint.transport,
                Transport::Websocket | Transport::HttpsPolling
            ) {
                ensure!(
                    endpoint.certificate_der.is_none(),
                    "this transport uses public roots and cannot enforce a leaf pin"
                );
            }
            ensure!(
                url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none()
                    && url.query().is_none(),
                "endpoint cannot contain credentials, query or fragment"
            );
            let host = url
                .host_str()
                .ok_or_else(|| anyhow::anyhow!("endpoint has no host"))?;
            let loopback = host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            let valid = match endpoint.transport {
                Transport::Websocket => url.scheme() == "wss" || (loopback && url.scheme() == "ws"),
                Transport::Quic | Transport::DirectQuic | Transport::Http3 => {
                    use base64::Engine;
                    let cert = endpoint
                        .certificate_der
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("QUIC requires certificate trust"))?;
                    ensure!(
                        (1..=8192).contains(
                            &base64::engine::general_purpose::STANDARD
                                .decode(cert)?
                                .len()
                        ),
                        "invalid certificate"
                    );
                    url.scheme() == endpoint.transport.direct_scheme().unwrap_or("quic")
                        && url.port_or_known_default().is_some()
                }
                Transport::Tls
                | Transport::DirectTls
                | Transport::Tls2
                | Transport::Tls3
                | Transport::Http2Connect => {
                    use base64::Engine;
                    ensure!(
                        endpoint.transport != Transport::Tls
                            || !host
                                .parse::<std::net::IpAddr>()
                                .is_ok_and(|ip| !ip.is_loopback()),
                        "TLS endpoints cannot use public IP literals"
                    );
                    let cert = endpoint
                        .certificate_der
                        .as_deref()
                        .ok_or_else(|| anyhow::anyhow!("TLS requires certificate trust"))?;
                    let cert_der = base64::engine::general_purpose::STANDARD.decode(cert)?;
                    ensure!(
                        (1..=16 * 1024).contains(&cert_der.len()),
                        "invalid certificate"
                    );
                    url.scheme() == endpoint.transport.direct_scheme().unwrap_or("tls")
                        && url.port().is_some()
                        && (url.path().is_empty() || url.path() == "/")
                }
                Transport::Tcp | Transport::Http | Transport::Http2 | Transport::Smtp => {
                    endpoint.certificate_der.is_none()
                        && Some(url.scheme()) == endpoint.transport.direct_scheme()
                        && url.port_or_known_default().is_some()
                        && matches!(url.path(), "" | "/")
                }
                Transport::HttpsPolling => {
                    url.scheme() == "https" || (loopback && url.scheme() == "http")
                }
            };
            ensure!(
                valid,
                "endpoint requires HTTPS/WSS (loopback development excepted)"
            );
            if endpoint.transport.direct_scheme().is_some() {
                ensure!(
                    url.port_or_known_default().is_some_and(|port| port != 0)
                        && matches!(url.path(), "" | "/"),
                    "invalid direct endpoint"
                );
            }
            if endpoint.transport.direct_scheme().is_none()
                && !loopback
                && host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok()
            {
                bail!("public endpoints must use ingress hostnames, not origin IP addresses");
            }
        }
        if let Some(id) = &self.manual_endpoint {
            ensure!(ids.contains(id), "unknown manual endpoint");
        }
        Ok(())
    }
    pub fn selected_endpoints(&self) -> Vec<&Endpoint> {
        self.endpoints
            .iter()
            .filter(|e| self.manual_endpoint.as_ref().is_none_or(|id| id == &e.id))
            .collect()
    }

    /// Background refresh may reuse a verified policy until its renewal margin.
    /// Explicit refresh_policy calls still always contact the control plane.
    pub(crate) fn policy_refresh_due(&self) -> Result<bool> {
        let now: i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .try_into()?;
        Ok(self.policy.as_ref().is_some_and(|source| {
            source
                .active
                .as_ref()
                .is_none_or(|active| active.expires_at <= now.saturating_add(60))
        }))
    }

    pub async fn refresh_policy(&self) -> Result<Self> {
        let Some(source) = &self.policy else {
            return Ok(self.clone());
        };
        source.validate()?;
        let noise_key: [u8; 32] = hex::decode(&self.server_public_key)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid server public key"))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .try_into()?;
        let mut accepted = None;
        for url in std::iter::once(&source.url).chain(source.fallback_urls.iter()) {
            let result = crate::policy::fetch_policy(
                url,
                &self.tunnel_token,
                &source.public_key,
                &noise_key,
                source.minimum_version,
                source.checkpoint,
                now,
            )
            .await;
            match result {
                Ok(policy) => {
                    accepted = Some((url.clone(), policy));
                    break;
                }
                Err(crate::policy::PolicyError::Request) => {}
                Err(crate::policy::PolicyError::HttpStatus(status))
                    if status.is_server_error() || matches!(status.as_u16(), 408 | 429) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let (policy_url, verified) =
            accepted.ok_or_else(|| anyhow::anyhow!("no signed policy ingress is reachable"))?;

        let mut refreshed = self.clone();
        let allowed_transports: HashSet<&str> = verified
            .policy
            .transports
            .iter()
            .map(String::as_str)
            .collect();
        let approved: HashSet<String> = verified
            .policy
            .endpoints
            .iter()
            .map(|v| v.trim_end_matches('/').to_owned())
            .collect();
        let mut endpoints = Vec::with_capacity(16);
        let existing_limit = 16 - verified.policy.direct_endpoints.len();
        for endpoint in &self.endpoints {
            if endpoints.len() >= existing_limit {
                break;
            }
            if endpoint_is_approved(endpoint, &approved, &allowed_transports)
                && !endpoints.iter().any(|e: &Endpoint| e.id == endpoint.id)
            {
                endpoints.push(endpoint.clone());
            }
        }
        if endpoints.len() == existing_limit {
            // Keep an approved manual choice when direct listeners reduce
            // the number of slots available for existing ingress endpoints.
            if let Some(manual) = self.manual_endpoint.as_ref().and_then(|id| {
                self.endpoints.iter().find(|endpoint| {
                    &endpoint.id == id
                        && !endpoints.iter().any(|current| &current.id == id)
                        && endpoint_is_approved(endpoint, &approved, &allowed_transports)
                })
            }) {
                endpoints.pop();
                endpoints.push(manual.clone());
            }
        }
        for endpoint in &verified.policy.direct_endpoints {
            if let Some(index) = endpoints.iter().position(|e| e.id == endpoint.id) {
                endpoints[index] = endpoint.clone();
            } else {
                endpoints.push(endpoint.clone());
            }
        }
        for base in &verified.policy.endpoints {
            let origin = Url::parse(base)?;
            for (name, transport, url) in [
                (
                    "websocket",
                    Transport::Websocket,
                    endpoint_url(&origin, Transport::Websocket)?,
                ),
                (
                    "https_polling",
                    Transport::HttpsPolling,
                    endpoint_url(&origin, Transport::HttpsPolling)?,
                ),
            ] {
                if allowed_transports.contains(name) && endpoints.len() < 16 {
                    let id = policy_endpoint_id(name, base);
                    if !endpoints
                        .iter()
                        .any(|e| e.transport == transport && e.url == url)
                    {
                        endpoints.push(Endpoint {
                            id,
                            url,
                            transport,
                            certificate_der: None,
                            ingress_token: None,
                        });
                    }
                }
            }
        }
        ensure!(
            !endpoints.is_empty(),
            "signed policy leaves no usable endpoints"
        );
        if let Some(manual) = &self.manual_endpoint {
            ensure!(
                endpoints.iter().any(|e| &e.id == manual),
                "signed policy removed the pinned manual endpoint"
            );
        }
        refreshed.endpoints = endpoints;
        let updated = refreshed.policy.as_mut().expect("source exists");
        updated.url = policy_url;
        updated.fallback_urls = verified
            .policy
            .endpoints
            .iter()
            .filter_map(|base| {
                let mut url = Url::parse(base).ok()?;
                url.set_path("/api/v1/policy");
                let url: String = url.into();
                (url != updated.url).then_some(url)
            })
            .take(8)
            .collect();
        refreshed.policy.as_mut().expect("source exists").checkpoint = verified.checkpoint;
        refreshed.policy.as_mut().expect("source exists").active = Some(ActivePolicy {
            expires_at: verified.policy.expires_at,
        });
        refreshed.validate()?;
        Ok(refreshed)
    }

    pub fn ensure_policy_current(&self) -> Result<()> {
        let Some(source) = &self.policy else {
            return Ok(());
        };
        source.validate()?;
        let active = source
            .active
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("signed policy has not been refreshed"))?;
        let now: i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .try_into()?;
        ensure!(active.expires_at > now, "signed policy has expired");
        Ok(())
    }
}

impl PolicySource {
    fn validate(&self) -> Result<()> {
        crate::policy::validate_policy_url(&self.url)?;
        ensure!(
            self.fallback_urls.len() <= 8,
            "too many policy fallback URLs"
        );
        for url in &self.fallback_urls {
            crate::policy::validate_policy_url(url)?;
        }
        let key = URL_SAFE_NO_PAD.decode(self.public_key.as_bytes())?;
        ensure!(
            key.len() == 32 && URL_SAFE_NO_PAD.encode(&key) == self.public_key,
            "invalid policy signing key"
        );
        ensure!(self.checkpoint.issued_at >= 0, "invalid policy checkpoint");
        Ok(())
    }
}

fn endpoint_is_approved(
    endpoint: &Endpoint,
    approved: &HashSet<String>,
    transports: &HashSet<&str>,
) -> bool {
    let Ok(url) = Url::parse(&endpoint.url) else {
        return false;
    };
    match endpoint.transport {
        Transport::Websocket if transports.contains("websocket") => {
            origin_for(&url, "https", "http").is_some_and(|origin| approved.contains(&origin))
        }
        Transport::HttpsPolling if transports.contains("https_polling") => {
            origin_for(&url, "https", "http").is_some_and(|origin| approved.contains(&origin))
        }
        Transport::Quic if transports.contains("native_quic") => approved.iter().any(|base| {
            Url::parse(base).ok().is_some_and(|approved| {
                approved.host_str() == url.host_str()
                    && approved.port_or_known_default() == url.port()
            })
        }),
        Transport::Tls if transports.contains("native_tls") => approved.iter().any(|base| {
            Url::parse(base).ok().is_some_and(|approved| {
                approved.host_str() == url.host_str()
                    && approved.port_or_known_default() == url.port()
            })
        }),
        _ => false,
    }
}

fn origin_for(url: &Url, secure_scheme: &str, insecure_scheme: &str) -> Option<String> {
    let scheme = match url.scheme() {
        "wss" | "https" => secure_scheme,
        "ws" | "http" => insecure_scheme,
        _ => return None,
    };
    let mut origin = url.clone();
    origin.set_scheme(scheme).ok()?;
    origin.set_path("/");
    origin.set_query(None);
    origin.set_fragment(None);
    Some(origin.as_str().trim_end_matches('/').to_owned())
}

fn endpoint_url(base: &Url, transport: Transport) -> Result<String> {
    let mut endpoint = base.clone();
    match transport {
        Transport::Websocket => {
            endpoint
                .set_scheme(if base.scheme() == "https" {
                    "wss"
                } else {
                    "ws"
                })
                .map_err(|_| anyhow::anyhow!("invalid endpoint scheme"))?;
            endpoint.set_path("/transport/v1/ws");
        }
        Transport::HttpsPolling => endpoint.set_path("/transport/v1/poll"),
        Transport::Quic => bail!("QUIC endpoints require pinned certificate metadata"),
        _ => bail!("native endpoints require explicit configuration"),
    }
    Ok(endpoint.into())
}

fn policy_endpoint_id(transport: &str, base: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    base.hash(&mut hasher);
    format!("policy-{transport}-{:016x}", hasher.finish())
}

impl Drop for Profile {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.device_private_key.zeroize();
        self.tunnel_token.zeroize();
        for endpoint in &mut self.endpoints {
            endpoint.ingress_token.zeroize();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn p(url: &str) -> Profile {
        Profile {
            secret: false,
            version: 1,
            name: "test".into(),
            server_public_key: "11".repeat(32),
            device_private_key: "22".repeat(32),
            tunnel_token: "x".repeat(43),
            endpoints: vec![Endpoint {
                id: "ingress".into(),
                url: url.into(),
                transport: Transport::Websocket,
                certificate_der: None,
                ingress_token: None,
            }],
            manual_endpoint: None,
            policy: None,
        }
    }
    #[test]
    fn rejects_ignored_certificate_pins_invalid_ports_and_control_characters() {
        for (protocol, url) in [
            (Transport::Websocket, "wss://ingress.example/transport"),
            (Transport::HttpsPolling, "https://ingress.example/transport"),
        ] {
            let mut profile = p(url);
            profile.endpoints[0].transport = protocol;
            profile.validate().unwrap();
            profile.endpoints[0].certificate_der = Some("AA==".into());
            assert!(profile.validate().is_err());
        }
        assert!(p("wss://ingress.example:0/transport").validate().is_err());
        let mut profile = p("wss://ingress.example/transport");
        profile.endpoints[0].id = "test\r\nsecond".into();
        assert!(profile.validate().is_err());
    }

    #[test]
    fn background_policy_refresh_never_reuses_unverified_or_expired_state() {
        let mut profile = p("wss://ingress.example/transport");
        assert!(!profile.policy_refresh_due().unwrap());
        profile.policy = Some(PolicySource {
            url: "https://control.example/api/v1/policy".into(),
            fallback_urls: vec![],
            public_key: "test-key".into(),
            minimum_version: 1,
            checkpoint: crate::policy::PolicyCheckpoint::default(),
            active: None,
        });
        assert!(profile.policy_refresh_due().unwrap());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        profile.policy.as_mut().unwrap().active = Some(ActivePolicy {
            expires_at: now + 300,
        });
        assert!(!profile.policy_refresh_due().unwrap());
        let serialized = serde_json::to_string(&profile).unwrap();
        let loaded: Profile = serde_json::from_str(&serialized).unwrap();
        assert!(
            loaded.policy_refresh_due().unwrap(),
            "saved checkpoints are not active verified policies"
        );
        profile.policy.as_mut().unwrap().active = Some(ActivePolicy {
            expires_at: now + 30,
        });
        assert!(profile.policy_refresh_due().unwrap());
        profile.policy.as_mut().unwrap().active = Some(ActivePolicy {
            expires_at: now - 1,
        });
        assert!(profile.policy_refresh_due().unwrap());
    }

    #[test]
    fn rejects_origin_ips_plaintext_and_credentials() {
        for url in [
            "ws://ingress.example/transport",
            "wss://203.0.113.41/transport",
            "wss://secret@ingress.example/transport",
            "wss://ingress.example/transport?token=secret",
        ] {
            assert!(p(url).validate().is_err(), "{url}");
        }
        assert!(p("wss://ingress.example/transport").validate().is_ok());
    }
    #[test]
    fn rejects_unknown_versions_duplicate_ids_and_unknown_fields() {
        let mut profile = p("ws://127.0.0.1:1234/ws");
        profile.version = 2;
        assert!(profile.validate().is_err());
        profile.version = 1;
        profile.endpoints.push(profile.endpoints[0].clone());
        assert!(profile.validate().is_err());
        let mut v = serde_json::to_value(p("wss://ingress.example/t")).unwrap();
        v["origin_ip"] = serde_json::json!("1.2.3.4");
        assert!(Profile::parse(&v.to_string()).is_err());
    }

    #[test]
    fn signed_policy_quic_approval_includes_the_port() {
        let transports = HashSet::from(["native_quic"]);
        let approved = HashSet::from(["https://edge.example".to_owned()]);
        let endpoint = |url: &str| Endpoint {
            id: "quic".into(),
            url: url.into(),
            transport: Transport::Quic,
            certificate_der: Some("AQ==".into()),
            ingress_token: None,
        };

        assert!(endpoint_is_approved(
            &endpoint("quic://edge.example:443"),
            &approved,
            &transports
        ));
        assert!(!endpoint_is_approved(
            &endpoint("quic://edge.example:9443"),
            &approved,
            &transports
        ));
    }

    #[test]
    fn signed_policy_tls_approval_includes_hostname_and_port() {
        let transports = HashSet::from(["native_tls"]);
        let approved = HashSet::from(["https://edge.example".to_owned()]);
        let endpoint = |url: &str| Endpoint {
            id: "tls".into(),
            url: url.into(),
            transport: Transport::Tls,
            certificate_der: Some("AQ==".into()),
            ingress_token: None,
        };

        assert!(endpoint_is_approved(
            &endpoint("tls://edge.example:443"),
            &approved,
            &transports
        ));
        assert!(!endpoint_is_approved(
            &endpoint("tls://edge.example:9443"),
            &approved,
            &transports
        ));
        assert!(!endpoint_is_approved(
            &endpoint("tls://other.example:443"),
            &approved,
            &transports
        ));
    }
}
