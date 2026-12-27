use crate::{dns, health, server::public_target};
use anyhow::{ensure, Result};
use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RecordType},
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use url::Url;

const DNS_MEDIA: &str = "application/dns-message";
const MAX_CACHE: usize = 256;
const MAX_TTL: u32 = 60;
type Lookup = tokio::sync::OnceCell<Option<Vec<IpAddr>>>;

pub(super) struct Resolver {
    url: Url,
    client: reqwest::Client,
    cache: Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>,
    pending: Mutex<HashMap<String, Weak<Lookup>>>,
}

impl Resolver {
    pub(super) fn new(
        proxy: SocketAddr,
        url: &str,
        auth: Option<&super::GatewayAuth>,
    ) -> Result<Self> {
        Ok(Self {
            url: health::https_url(url)?,
            client: health::socks_client(proxy, Duration::from_secs(4), true, auth)?,
            cache: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
        })
    }

    async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>> {
        ensure!(
            host.is_ascii()
                && host.split_terminator('.').count() >= 2
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')),
            "invalid public hostname"
        );
        let name = Name::from_ascii(host)?;
        let key = name.to_ascii().trim_end_matches('.').to_ascii_lowercase();
        if let Some(addresses) = self.cache.lock().ok().and_then(|cache| {
            cache
                .get(&key)
                .filter(|(until, _)| *until > Instant::now())
                .map(|(_, addresses)| addresses.clone())
        }) {
            return Ok(addresses);
        }
        // A page may start dozens of connections to the same origin. Share
        // only simultaneous queries on this route. No lock is held over I/O,
        // and a cancelled leader lets the next waiter run the lookup.
        let flight = {
            let mut pending = self
                .pending
                .lock()
                .map_err(|_| anyhow::anyhow!("DNS queue unavailable"))?;
            if let Some(existing) = pending.get(&key).and_then(Weak::upgrade) {
                existing
            } else {
                pending.retain(|_, entry| entry.strong_count() > 0);
                ensure!(pending.len() < MAX_CACHE, "DNS queue full");
                let entry = Arc::new(Lookup::new());
                pending.insert(key.clone(), Arc::downgrade(&entry));
                entry
            }
        };
        flight
            .get_or_init(|| async { self.query_both(name, key).await.ok() })
            .await
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no tunneled DNS answer"))
    }

    async fn query_both(&self, name: Name, key: String) -> Result<Vec<IpAddr>> {
        let (v4, v6) = tokio::join!(
            self.query(&name, RecordType::A),
            self.query(&name, RecordType::AAAA)
        );
        let mut ttl = MAX_TTL;
        let mut ips = Vec::new();
        for (answers, lifetime) in [v4, v6].into_iter().flatten() {
            if !answers.is_empty() {
                ttl = ttl.min(lifetime);
                ips.extend(answers);
            }
        }
        ensure!(!ips.is_empty(), "no tunneled DNS answer");
        if ttl > 0 {
            if let Ok(mut cache) = self.cache.lock() {
                let now = Instant::now();
                cache.retain(|_, (until, _)| *until > now);
                if cache.len() < MAX_CACHE {
                    cache.insert(key, (now + Duration::from_secs(ttl.into()), ips.clone()));
                }
            }
        }
        Ok(ips)
    }

    async fn query(&self, name: &Name, kind: RecordType) -> Result<(Vec<IpAddr>, u32)> {
        let mut query = Message::query();
        query.metadata.id = 0;
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(name.clone(), kind));
        let response = self
            .client
            .post(self.url.clone())
            .header(reqwest::header::ACCEPT, DNS_MEDIA)
            .header(reqwest::header::CONTENT_TYPE, DNS_MEDIA)
            .body(query.to_vec()?)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("tunneled DNS request failed"))?;
        ensure!(
            response.status() == reqwest::StatusCode::OK
                && response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|s| s
                        .split(';')
                        .next()
                        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case(DNS_MEDIA))),
            "invalid DNS response"
        );
        let age = response
            .headers()
            .get(reqwest::header::AGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|age| age.parse::<u32>().ok())
            .unwrap_or_default();
        let data = health::bounded_body(response, 16 * 1024).await?;
        let message = dns::validate_response(&data, 0, name, kind)?;
        ensure!(!message.metadata.truncation, "truncated DNS response");
        let ttl = message
            .answers
            .iter()
            .map(|r| r.ttl)
            .min()
            .unwrap_or(0)
            .saturating_sub(age);
        Ok((dns::extract_addresses(&message, name, kind), ttl))
    }
}

/// Validate the full candidate set before handing a numeric address to a
/// gateway. In DoH mode, no failure can initiate a system-resolver request.
pub(super) async fn targets(
    resolver: Option<&Resolver>,
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<Vec<SocketAddr>> {
    ensure!(
        port != 0 && !host.is_empty() && host.len() <= 253,
        "invalid target"
    );
    let addresses: Vec<_> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else if let Some(resolver) = resolver {
        resolver
            .lookup(host)
            .await?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect()
    } else {
        tokio::net::lookup_host((host, port))
            .await?
            .take(dns::MAX_RESULTS)
            .collect()
    };
    ensure!(!addresses.is_empty(), "target unavailable");
    ensure!(
        allow_private || addresses.iter().all(|a| public_target(a.ip())),
        "target forbidden"
    );
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn concurrent_names_share_one_pair_of_queries_and_failure_is_not_cached() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let resolver = Resolver::new(listener.local_addr()?, "https://dns.invalid/query", None)?;
        let requests = futures_util::future::join_all((0..32).map(|i| {
            resolver.lookup(if i % 2 == 0 {
                "name.invalid."
            } else {
                "NAME.invalid"
            })
        }));
        let deny = async {
            let a = listener.accept().await?;
            let b = listener.accept().await?;
            assert!(
                tokio::time::timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err()
            );
            drop((a, b));
            Ok::<_, anyhow::Error>(())
        };
        let (results, checked) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(requests, deny)
        })
        .await?;
        checked?;
        assert!(results.into_iter().all(|r| r.is_err()));
        assert!(resolver.cache.lock().unwrap().is_empty());
        assert!(resolver
            .pending
            .lock()
            .unwrap()
            .values()
            .all(|v| v.strong_count() == 0));
        Ok(())
    }
    #[tokio::test]
    async fn validates_literals_and_cached_answers_without_falling_back() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let resolver = Resolver::new(listener.local_addr()?, "https://dns.invalid/query", None)?;
        drop(listener);
        assert!(targets(Some(&resolver), "127.0.0.1", 443, false)
            .await
            .is_err());
        assert!(targets(Some(&resolver), "example.com", 443, false)
            .await
            .is_err());
        let expiry = Instant::now() + Duration::from_secs(30);
        resolver.cache.lock().unwrap().insert(
            "mixed.invalid".into(),
            (expiry, vec!["1.1.1.1".parse()?, "169.254.169.254".parse()?]),
        );
        assert!(targets(Some(&resolver), "mixed.invalid", 443, false)
            .await
            .is_err());
        assert_eq!(
            targets(Some(&resolver), "1.1.1.1", 443, false).await?,
            ["1.1.1.1:443".parse::<SocketAddr>()?]
        );
        Ok(())
    }
}
