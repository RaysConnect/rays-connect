//! Fail-closed selection of operator-configured loopback SOCKS5 gateways.
//! Probes exercise HTTPS through each gateway. Losing qualification closes the
//! affected sockets. Existing sessions are never silently transferred to another exit.
mod resolve;
mod socks;
pub(crate) use socks::Datagrams;

use crate::health::{https_url, ExitCheck};
use anyhow::{bail, ensure, Result};
use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, time::timeout};
use tokio_util::sync::CancellationToken;

pub(crate) async fn connect_selective(proxy: SocketAddr, target: SocketAddr) -> Result<TcpStream> {
    timeout(Duration::from_secs(10), socks::connect(proxy, target, None)).await?
}

const CHECK_BUDGET: Duration = Duration::from_secs(6);
const CHECK_INTERVAL: Duration = Duration::from_secs(20);
const MAX_AGE: Duration = Duration::from_secs(45);

/// Local SOCKS credentials are loaded from a protected file, never from a URL
/// in a client profile, diagnostic output or process arguments.
#[derive(Clone, serde::Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct GatewayAuth {
    pub(crate) username: String,
    pub(crate) password: String,
}

impl GatewayAuth {
    pub fn parse(json: &str) -> Result<Self> {
        let auth: Self = serde_json::from_str(json)
            .map_err(|_| anyhow::anyhow!("invalid gateway credential file"))?;
        auth.validate()?;
        Ok(auth)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            [&self.username, &self.password]
                .into_iter()
                .all(|s| (1..=255).contains(&s.len())
                    && s.bytes().all(
                        |c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~')
                    )),
            "expected 1..=255 URL-safe bytes per SOCKS credential"
        );
        Ok(())
    }
}

#[derive(Clone)]
pub struct GatewayConfig {
    pub gateways: Vec<SocketAddr>,
    pub check: Option<ExitCheck>,
    pub auth: Option<GatewayAuth>,
    /// Enable RFC 1928 UDP ASSOCIATE only when supported by the gateway.
    pub udp: bool,
    /// Optional HTTPS resolver, reached through the same selected proxy.
    pub doh: Option<String>,
}

impl GatewayConfig {
    pub fn single(gateway: SocketAddr) -> Self {
        Self {
            gateways: vec![gateway],
            check: None,
            auth: None,
            udp: false,
            doh: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        let mut seen = HashSet::new();
        ensure!(
            (1..=8).contains(&self.gateways.len())
                && self
                    .gateways
                    .iter()
                    .all(|address| address.ip().is_loopback()
                        && address.port() != 0
                        && seen.insert(*address)),
            "expected 1..=8 distinct loopback SOCKS gateways"
        );
        ensure!(
            self.gateways.len() == 1 || self.check.is_some(),
            "multiple gateways require an HTTPS exit check"
        );
        if let Some(auth) = &self.auth {
            auth.validate()?;
        }
        if let Some(url) = &self.doh {
            https_url(url)?;
        }
        Ok(())
    }
}

struct Route {
    address: SocketAddr,
    resolver: Option<resolve::Resolver>,
}

#[derive(Default)]
struct Status {
    last_good: Option<Instant>,
    latency: Duration,
    failures: u32,
    observed_good: bool,
    qualification: CancellationToken,
}

impl Status {
    fn record(&mut self, latency: Option<Duration>) -> Duration {
        if let Some(elapsed) = latency {
            self.latency = if self.last_good.is_some() {
                (self.latency * 3 + elapsed) / 4
            } else {
                elapsed
            };
            self.last_good = Some(Instant::now());
            self.observed_good = true;
            if self.qualification.is_cancelled() {
                self.qualification = CancellationToken::new();
            }
            self.failures = 0;
            CHECK_INTERVAL
        } else {
            // A failed check immediately removes this gateway, even when it
            // previously won. Never hold a stale exit-IP assertion open.
            self.last_good = None;
            self.qualification.cancel();
            self.failures = self.failures.saturating_add(1);
            // Retry a previously working gateway quickly after a local
            // restart. Spend fewer probes on a path that has never worked.
            if self.observed_good {
                Duration::from_secs(1 << (self.failures - 1).min(3))
            } else {
                Duration::from_secs((5 << (self.failures - 1).min(4)).min(60))
            }
        }
    }
}

struct Ranking {
    statuses: Vec<Status>,
    current: Option<usize>,
}

impl Ranking {
    fn available(&mut self) -> Vec<usize> {
        for status in &mut self.statuses {
            if status.last_good.is_some_and(|t| t.elapsed() >= MAX_AGE) {
                status.record(None);
            }
        }
        let mut indices = self
            .statuses
            .iter()
            .enumerate()
            .filter(|(_, s)| s.last_good.is_some())
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        indices.sort_by_key(|i| self.statuses[*i].latency);
        if let (Some(&best), Some(current)) = (indices.first(), self.current) {
            let threshold = self.statuses[best].latency;
            if self.statuses[current].latency
                <= threshold + (threshold / 8).max(Duration::from_millis(15))
            {
                if let Some(index) = indices.iter().position(|i| *i == current) {
                    indices.swap(0, index);
                }
            }
        }
        self.current = indices.first().copied();
        indices
    }
}

pub(crate) struct GatewayPool {
    routes: Vec<Route>,
    ranking: Option<Arc<Mutex<Ranking>>>,
    auth: Option<GatewayAuth>,
    udp: bool,
}

impl GatewayPool {
    pub(crate) fn new(config: GatewayConfig, cancel: &CancellationToken) -> Result<Self> {
        config.validate()?;
        let routes: Vec<_> = config
            .gateways
            .iter()
            .map(|&address| {
                let resolver = config
                    .doh
                    .as_deref()
                    .map(|url| resolve::Resolver::new(address, url, config.auth.as_ref()))
                    .transpose()?;
                Ok::<_, anyhow::Error>(Route { address, resolver })
            })
            .collect::<Result<_>>()?;
        let ranking = config.check.map(|check| {
            let ranking = Arc::new(Mutex::new(Ranking {
                statuses: routes.iter().map(|_| Status::default()).collect(), current: None
            }));
            for (slot, &address) in config.gateways.iter().enumerate() {
                let check = check.clone();
                let auth = config.auth.clone();
                let ranking = ranking.clone();
                let cancel = cancel.clone();
                tokio::spawn(async move {
                    loop {
                        let outcome = tokio::select! {
                            _ = cancel.cancelled() => break,
                            result = timeout(CHECK_BUDGET,check.through_gateway(address,CHECK_BUDGET,auth.as_ref())) => result.ok().and_then(Result::ok),
                        };
                        let interval = {
                            let Ok(mut ranking) = ranking.lock() else { break; };
                            let old = ranking.current;
                            let delay = ranking.statuses[slot].record(outcome);
                            ranking.available();
                            if old != ranking.current {
                                crate::diagnostics::record(ranking.current.map_or(0, |i| i as u64 + 1),
                                    if ranking.current.is_some() { "egress_selected" } else { "egress_unavailable" });
                            }
                            delay
                        };
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = tokio::time::sleep(interval) => {},
                        }
                    }
                });
            }
            ranking
        });
        Ok(Self {
            routes,
            ranking,
            auth: config.auth,
            udp: config.udp,
        })
    }

    fn available(&self) -> Vec<usize> {
        match &self.ranking {
            None => vec![0],
            Some(state) => state.lock().map(|mut r| r.available()).unwrap_or_default(),
        }
    }

    pub(crate) fn ready(&self) -> bool {
        !self.available().is_empty()
    }

    fn qualification(&self, index: usize) -> Result<CancellationToken> {
        let Some(ranking) = &self.ranking else {
            return Ok(CancellationToken::new());
        };
        let mut ranking = ranking
            .lock()
            .map_err(|_| anyhow::anyhow!("exit health unavailable"))?;
        ensure!(
            ranking.available().contains(&index),
            "exit lost qualification"
        );
        Ok(ranking.statuses[index].qualification.clone())
    }

    pub(crate) async fn connect(
        &self,
        host: &str,
        port: u16,
        allow_private: bool,
    ) -> Result<(TcpStream, CancellationToken)> {
        let indices = self.available();
        for index in indices {
            let route = &self.routes[index];
            let dial = async {
                let qualification = self.qualification(index)?;
                let addresses =
                    resolve::targets(route.resolver.as_ref(), host, port, allow_private).await?;
                for target in addresses.into_iter().take(4) {
                    ensure!(!qualification.is_cancelled(), "exit lost qualification");
                    match timeout(
                        Duration::from_secs(3),
                        socks::connect(route.address, target, self.auth.as_ref()),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => {
                            ensure!(!qualification.is_cancelled(), "exit lost qualification");
                            return Ok::<_, anyhow::Error>((stream, qualification));
                        }
                        // A refused local listener is independent of the target address.
                        Ok(Err(error))
                            if error.downcast_ref::<std::io::Error>().is_some_and(|e| {
                                e.kind() == std::io::ErrorKind::ConnectionRefused
                            }) =>
                        {
                            break
                        }
                        _ => {}
                    }
                }
                bail!("gateway refused target")
            };
            if let Ok(Ok(stream)) = timeout(Duration::from_secs(6), dial).await {
                return Ok(stream);
            }
        }
        bail!("no qualified gateway connected")
    }

    pub(crate) async fn associate(&self) -> Result<(Datagrams, CancellationToken)> {
        ensure!(
            self.udp,
            "UDP unavailable through configured egress gateway"
        );
        for index in self.available() {
            let Ok(qualification) = self.qualification(index) else {
                continue;
            };
            if let Ok(Ok(socket)) = timeout(
                Duration::from_secs(3),
                Datagrams::associate(self.routes[index].address, index, self.auth.as_ref()),
            )
            .await
            {
                if !qualification.is_cancelled() {
                    return Ok((socket, qualification));
                }
            }
        }
        bail!("no qualified UDP gateway")
    }

    pub(crate) async fn resolve_datagram(
        &self,
        index: usize,
        host: &str,
        port: u16,
        allow_private: bool,
    ) -> Result<SocketAddr> {
        self.ensure_qualified(index)?;
        let addresses = resolve::targets(
            self.routes[index].resolver.as_ref(),
            host,
            port,
            allow_private,
        )
        .await?;
        Ok(addresses[0])
    }

    pub(crate) fn ensure_qualified(&self, index: usize) -> Result<()> {
        ensure!(
            self.available().contains(&index),
            "UDP gateway lost qualification"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credentials_are_validated_even_for_library_callers() -> Result<()> {
        for invalid in [
            r#"{"username":"","password":"pw"}"#,
            r#"{"username":"device","password":"with:colon"}"#,
        ] {
            assert!(GatewayAuth::parse(invalid).is_err());
            let mut cfg = GatewayConfig::single("127.0.0.1:1234".parse()?);
            cfg.auth = Some(serde_json::from_str(invalid)?);
            assert!(cfg.validate().is_err());
        }
        Ok(())
    }
    #[test]
    fn refuses_ambiguous_or_unchecked_pools() -> Result<()> {
        for addresses in [
            vec![],
            vec!["127.0.0.1:0"],
            vec!["192.0.2.1:1080"],
            vec!["127.0.0.1:1", "127.0.0.1:1"],
        ] {
            let mut config = GatewayConfig::single("127.0.0.1:1".parse()?);
            config.gateways = addresses.iter().map(|a| a.parse().unwrap()).collect();
            config.check = Some(ExitCheck::new("https://check.invalid/", None)?);
            assert!(config.validate().is_err());
        }
        let mut config = GatewayConfig::single("127.0.0.1:1".parse()?);
        config.gateways.push("127.0.0.1:2".parse()?);
        assert!(config.validate().is_err());
        Ok(())
    }
    #[test]
    fn healthy_routes_resist_jitter_and_fail_closed_when_stale() {
        let mut rank = Ranking {
            statuses: vec![Status::default(), Status::default()],
            current: None,
        };
        assert!(rank.available().is_empty());
        rank.statuses[0].record(Some(Duration::from_millis(100)));
        assert_eq!(rank.available(), [0]);
        rank.statuses[1].record(Some(Duration::from_millis(95)));
        assert_eq!(rank.available(), [0, 1]);
        rank.statuses[0].record(Some(Duration::from_millis(400)));
        assert_eq!(rank.available(), [1, 0]);
        let active = rank.statuses[1].qualification.clone();
        assert_eq!(rank.statuses[1].record(None), Duration::from_secs(1));
        assert!(active.is_cancelled());
        assert_eq!(rank.available(), [0]);
        rank.statuses[0].last_good = Some(Instant::now() - MAX_AGE);
        assert!(rank.available().is_empty());
        assert!(rank.statuses[0].qualification.is_cancelled());
        rank.statuses[1].record(Some(Duration::from_millis(120)));
        assert_eq!(rank.available(), [1]);
        assert!(active.is_cancelled());
        assert!(!rank.statuses[1].qualification.is_cancelled());
    }
}
