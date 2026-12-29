//! Administrator-owned server egress policy. Never stores observed destinations.
use crate::{authorized, ApiState, ControlError, ControlStore};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use ipnet::IpNet;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const WARP_PROXY: SocketAddr =
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 40000);

#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WarpRouting {
    pub revision: u64,
    pub enabled: bool,
    pub rules: Vec<String>,
}

impl WarpRouting {
    pub fn validated(mut self) -> Result<Self, ControlError> {
        if self.rules.len() > 128 {
            return Err(ControlError::Invalid(
                "At most 128 WARP rules are allowed".into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for rule in &mut self.rules {
            *rule = rule.trim().trim_end_matches('.').to_ascii_lowercase();
            let domain = rule.strip_prefix("*.").unwrap_or(rule);
            let valid_domain = domain.len() <= 253
                && domain.contains('.')
                && domain.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
            if rule.is_empty()
                || rule.len() > 255
                || !(rule.parse::<IpAddr>().is_ok()
                    || rule.parse::<IpNet>().is_ok()
                    || valid_domain)
                || !seen.insert(rule.clone())
            {
                return Err(ControlError::Invalid(
                    "Use unique domains, *.domain suffixes, IP addresses, or CIDRs".into(),
                ));
            }
        }
        Ok(self)
    }

    pub fn matches(&self, host: &str, addresses: &[SocketAddr]) -> bool {
        if !self.enabled {
            return false;
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.rules.iter().any(|rule| {
            if let Ok(ip) = rule.parse::<IpAddr>() {
                host.parse::<IpAddr>().ok() == Some(ip) || addresses.iter().any(|a| a.ip() == ip)
            } else if let Ok(net) = rule.parse::<IpNet>() {
                addresses.iter().any(|a| net.contains(&a.ip()))
            } else if let Some(domain) = rule.strip_prefix("*.") {
                host == domain
                    || host
                        .strip_suffix(domain)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            } else {
                host == *rule
            }
        })
    }
}

pub(crate) struct WarpState {
    config: RwLock<WarpRouting>,
    selected: AtomicU64,
}

pub(crate) fn initialize(db: &Connection) -> Result<Arc<WarpState>, ControlError> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS warp_routing(id INTEGER PRIMARY KEY CHECK(id=1),config TEXT NOT NULL);")?;
    let text: Option<String> = db
        .query_row("SELECT config FROM warp_routing WHERE id=1", [], |r| {
            r.get(0)
        })
        .optional()?;
    let config = match text {
        Some(text) => serde_json::from_str::<WarpRouting>(&text)
            .map_err(|_| ControlError::Invalid("Stored WARP routing is invalid".into()))?
            .validated()?,
        None => WarpRouting::default(),
    };
    Ok(Arc::new(WarpState {
        config: RwLock::new(config),
        selected: AtomicU64::new(0),
    }))
}

impl ControlStore {
    pub fn warp_routing(&self) -> WarpRouting {
        self.warp.config.read().unwrap().clone()
    }

    pub fn update_warp_routing(
        &self,
        input: WarpRouting,
    ) -> Result<Option<WarpRouting>, ControlError> {
        let mut next = input.validated()?;
        let mut db = self.db.lock().unwrap();
        let mut current = self.warp.config.write().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let stored: Option<String> = tx
            .query_row("SELECT config FROM warp_routing WHERE id=1", [], |r| {
                r.get(0)
            })
            .optional()?;
        let revision = stored
            .map(|s| serde_json::from_str::<WarpRouting>(&s))
            .transpose()
            .map_err(|_| ControlError::Invalid("Stored WARP routing is invalid".into()))?
            .unwrap_or_default()
            .revision;
        if next.revision != revision {
            return Ok(None);
        }
        next.revision = revision
            .checked_add(1)
            .ok_or_else(|| ControlError::Invalid("Revision exhausted".into()))?;
        let text = serde_json::to_string(&next)
            .map_err(|_| ControlError::Invalid("Invalid WARP routing".into()))?;
        tx.execute("INSERT INTO warp_routing(id,config) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET config=excluded.config", [text])?;
        tx.execute(
            "INSERT INTO audit(happened_at,action,subject_id) VALUES(?,?,?)",
            params![
                crate::now(),
                "warp_routing_updated",
                next.revision.to_string()
            ],
        )?;
        tx.commit()?;
        *current = next.clone();
        Ok(Some(next))
    }

    pub fn warp_proxy_for(&self, host: &str, addresses: &[SocketAddr]) -> Option<SocketAddr> {
        if self.warp.config.read().unwrap().matches(host, addresses) {
            self.warp.selected.fetch_add(1, Ordering::Relaxed);
            Some(WARP_PROXY)
        } else {
            None
        }
    }

    pub fn warp_blocks_udp(&self) -> bool {
        let config = self.warp.config.read().unwrap();
        config.enabled && !config.rules.is_empty()
    }
}

async fn proxy_ready() -> bool {
    tokio::time::timeout(Duration::from_secs(1), async {
        let mut socket = tokio::net::TcpStream::connect(WARP_PROXY).await?;
        socket.write_all(&[5, 1, 0]).await?;
        let mut reply = [0; 2];
        socket.read_exact(&mut reply).await?;
        Ok::<_, std::io::Error>(reply == [5, 0])
    })
    .await
    .is_ok_and(|r| r.unwrap_or(false))
}

pub(crate) async fn get_config(State(state): State<Arc<ApiState>>, headers: HeaderMap) -> Response {
    if !authorized(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(serde_json::json!({
        "config": state.store.warp_routing(), "proxy_ready": proxy_ready().await,
        "warp_connection_attempts": state.store.warp.selected.load(Ordering::Relaxed),
    }))
    .into_response()
}

pub(crate) async fn put_config(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(input): Json<WarpRouting>,
) -> Response {
    if !authorized(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match state.store.update_warp_routing(input) {
        Ok(Some(config)) => Json(config).into_response(),
        Ok(None) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error":"Routing changed. Reload before saving."})),
        )
            .into_response(),
        Err(ControlError::Invalid(message)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":message})),
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rules_are_bounded_and_domain_suffixes_respect_label_boundaries() {
        let config = WarpRouting {
            enabled: true,
            rules: vec![
                "Flow.Google.Com.".into(),
                "*.example.com".into(),
                "203.0.113.0/24".into(),
                "2001:db8::1".into(),
            ],
            ..Default::default()
        }
        .validated()
        .unwrap();
        assert!(config.matches("flow.google.com", &[]));
        assert!(!config.matches("other.google.com", &[]));
        assert!(config.matches("a.example.com.", &[]));
        assert!(config.matches("example.com", &[]));
        assert!(!config.matches("notexample.com", &[]));
        assert!(config.matches("other", &["203.0.113.5:443".parse().unwrap()]));
        assert!(config.matches("other", &["[2001:db8::1]:443".parse().unwrap()]));
        for rule in [
            "https://flow.google.com",
            "*",
            "*.com/",
            "a..com",
            "a.com:443",
            "a.com/path",
        ] {
            assert!(WarpRouting {
                rules: vec![rule.into()],
                ..Default::default()
            }
            .validated()
            .is_err());
        }
        assert!(WarpRouting {
            rules: vec!["a.com".into(); 129],
            ..Default::default()
        }
        .validated()
        .is_err());
    }
    #[test]
    fn updates_persist_reject_stale_writes_and_change_live_selection() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path().join("control.db")).unwrap();
        let clone = store.clone();
        let input = WarpRouting {
            enabled: true,
            rules: vec!["flow.google.com".into()],
            ..Default::default()
        };
        let saved = store.update_warp_routing(input.clone()).unwrap().unwrap();
        assert_eq!(saved.revision, 1);
        assert!(store.update_warp_routing(input).unwrap().is_none());
        assert_eq!(
            clone.warp_proxy_for("flow.google.com", &[]),
            Some(WARP_PROXY)
        );
        assert_eq!(clone.warp_proxy_for("other.google.com", &[]), None);
        assert!(clone.warp_blocks_udp());
        assert_eq!(
            ControlStore::open(dir.path().join("control.db"))
                .unwrap()
                .warp_routing(),
            saved
        );
        store
            .update_warp_routing(WarpRouting {
                enabled: false,
                ..saved
            })
            .unwrap()
            .unwrap();
        assert_eq!(clone.warp_proxy_for("flow.google.com", &[]), None);
        assert!(!clone.warp_blocks_udp());
    }
}
