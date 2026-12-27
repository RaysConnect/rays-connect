//! Optional, operator-specified HTTPS checks. No system proxy, redirect, or direct retry.
use crate::egress::GatewayAuth;
use anyhow::{ensure, Result};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use url::Url;

#[derive(Clone)]
pub struct ExitCheck {
    url: Url,
    fallback: Option<Url>,
    expected: Option<IpAddr>,
    download_bytes: Option<usize>,
}

impl ExitCheck {
    pub fn new(url: &str, expected: Option<IpAddr>) -> Result<Self> {
        Ok(Self {
            url: https_url(url)?,
            fallback: None,
            expected,
            download_bytes: None,
        })
    }

    pub(crate) fn download(url: &str, bytes: usize) -> Result<Self> {
        ensure!(
            (65536..=4194304).contains(&bytes),
            "download must be 64 KiB to 4 MiB"
        );
        Ok(Self {
            download_bytes: Some(bytes),
            ..Self::new(url, None)?
        })
    }

    /// An independent check is only valid for an explicitly pinned IP.
    /// Never ask a second provider to overrule an observed address mismatch.
    pub fn with_fallback(mut self, fallback: &str) -> Result<Self> {
        let url = https_url(fallback)?;
        ensure!(
            self.expected.is_some(),
            "fallback requires an expected exit IP"
        );
        ensure!(
            url.host() != self.url.host(),
            "fallback requires another HTTPS host"
        );
        self.fallback = Some(url);
        Ok(self)
    }

    pub(crate) fn matches_target(&self, host: &str, port: u16) -> bool {
        self.url
            .host_str()
            .is_some_and(|s| s.trim_matches(['[', ']']).eq_ignore_ascii_case(host))
            && self.url.port_or_known_default() == Some(port)
    }

    fn validate_body(&self, body: &[u8]) -> Result<()> {
        if let Some(expected) = self.expected {
            let actual = std::str::from_utf8(body)
                .ok()
                .and_then(|s| s.trim().parse::<IpAddr>().ok());
            ensure!(actual == Some(expected), "unexpected exit address");
        }
        Ok(())
    }

    /// Check a fresh connection, including certificate validation and a bounded response.
    /// The observed address and URL are deliberately absent from reports and error text.
    pub async fn through(&self, proxy: SocketAddr, budget: Duration) -> Result<Duration> {
        self.through_gateway(proxy, budget, None).await
    }

    pub(crate) async fn through_gateway(
        &self,
        proxy: SocketAddr,
        budget: Duration,
        auth: Option<&GatewayAuth>,
    ) -> Result<Duration> {
        let client = socks_client(proxy, budget, false, auth)?;
        let start = Instant::now();
        let primary_budget = if self.fallback.is_some() {
            budget / 2
        } else {
            budget
        };
        let primary = client
            .get(self.url.clone())
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .timeout(primary_budget)
            .send()
            .await;
        let response = match primary {
            Ok(response)
                if !response.status().is_server_error()
                    && response.status() != reqwest::StatusCode::TOO_MANY_REQUESTS =>
            {
                response
            }
            _ => {
                let fallback = self
                    .fallback
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("exit HTTPS check failed"))?;
                let remaining = budget.saturating_sub(start.elapsed());
                ensure!(!remaining.is_zero(), "exit HTTPS check timed out");
                client
                    .get(fallback.clone())
                    .timeout(remaining)
                    .send()
                    .await
                    .map_err(|_| anyhow::anyhow!("fallback HTTPS check failed"))?
            }
        };
        ensure!(response.status().is_success(), "exit HTTPS status rejected");
        if let Some(expected) = self.download_bytes {
            ensure!(
                response.status() == reqwest::StatusCode::OK,
                "download status rejected"
            );
            ensure!(
                response
                    .content_length()
                    .is_none_or(|n| n == expected as u64),
                "unexpected download length"
            );
            let mut response = response;
            let mut remaining = expected;
            while let Some(block) = response
                .chunk()
                .await
                .map_err(|_| anyhow::anyhow!("incomplete download"))?
            {
                remaining = remaining
                    .checked_sub(block.len())
                    .ok_or_else(|| anyhow::anyhow!("oversized download"))?;
            }
            ensure!(remaining == 0, "short download");
        } else {
            let body = bounded_body(response, 4096).await?;
            self.validate_body(&body)?;
        }
        Ok(start.elapsed())
    }
}

pub(crate) fn https_url(value: &str) -> Result<Url> {
    ensure!(value.len() <= 2048, "check URL too long");
    let url = Url::parse(value)?;
    ensure!(
        url.scheme() == "https"
            && url.host().is_some()
            && url.port_or_known_default() != Some(0)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "expected an HTTPS URL without credentials or fragment"
    );
    Ok(url)
}

pub(crate) fn socks_client(
    proxy: SocketAddr,
    budget: Duration,
    pool: bool,
    auth: Option<&GatewayAuth>,
) -> Result<reqwest::Client> {
    ensure!(
        proxy.ip().is_loopback() && proxy.port() != 0,
        "loopback gateway required"
    );
    let mut gateway = reqwest::Proxy::all(format!("socks5h://{proxy}"))?;
    if let Some(auth) = auth {
        gateway = gateway.basic_auth(&auth.username, &auth.password);
    }
    Ok(reqwest::Client::builder()
        .no_proxy()
        .proxy(gateway)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(if pool { 2 } else { 0 })
        .timeout(budget)
        .build()?)
}

pub(crate) async fn bounded_body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        response.content_length().is_none_or(|n| n <= limit as u64),
        "oversized response"
    );
    let mut body = Vec::new();
    while let Some(bytes) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("incomplete response"))?
    {
        ensure!(bytes.len() <= limit - body.len(), "oversized response");
        body.extend_from_slice(&bytes);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn probe_is_bound_to_the_requested_target_and_exact_address() -> Result<()> {
        let check = ExitCheck::new("https://check.invalid:8443/", Some("192.0.2.11".parse()?))?;
        assert!(ExitCheck::new("https://check.invalid", None)?
            .with_fallback("https://backup.invalid")
            .is_err());
        assert!(check
            .clone()
            .with_fallback("https://check.invalid/other")
            .is_err());
        assert!(check
            .clone()
            .with_fallback("http://backup.invalid/")
            .is_err());
        let check = check.with_fallback("https://backup.invalid")?;
        assert!(check.matches_target("check.invalid", 8443));
        assert!(!check.matches_target("check.invalid", 443));
        assert!(!check.matches_target("other.invalid", 8443));
        check.validate_body(b"192.0.2.11\n")?;
        for wrong in [
            b"".as_slice(),
            b"192.0.2.10",
            b"192.0.2.11\n192.0.2.10",
            b"<html>192.0.2.11</html>",
        ] {
            assert!(check.validate_body(wrong).is_err());
        }
        Ok(())
    }
    #[test]
    fn checks_require_tls_and_local_gateways() {
        assert!(ExitCheck::download("https://speed.invalid", 65535).is_err());
        assert!(ExitCheck::download("https://speed.invalid", 4194305).is_err());
        assert!(ExitCheck::download("http://speed.invalid", 65536).is_err());
        assert!(ExitCheck::download("https://speed.invalid", 1048576).is_ok());
        for url in [
            "http://localhost",
            "https://user@a.test",
            "https://a.test:0",
            "https://a.test/#bad",
        ] {
            assert!(ExitCheck::new(url, None).is_err());
        }
        assert!(socks_client(
            "8.8.8.8:1080".parse().unwrap(),
            Duration::from_secs(3),
            false,
            None
        )
        .is_err());
    }
    #[tokio::test]
    async fn uses_remote_dns_through_configured_gateway() -> Result<()> {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let addr = proxy.local_addr()?;
        let task = tokio::spawn(async move {
            let (mut socket, _) = proxy.accept().await.unwrap();
            let mut hello = [0; 3];
            socket.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            socket.write_all(&[5, 0]).await.unwrap();
            let mut header = [0; 5];
            socket.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[..4], &[5, 1, 0, 3]);
            let mut name = vec![0; header[4] as usize];
            socket.read_exact(&mut name).await.unwrap();
            assert_eq!(name, b"check.invalid");
            socket
                .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let check = ExitCheck::new("https://check.invalid/", None)?;
        assert!(check.through(addr, Duration::from_secs(3)).await.is_err());
        tokio::time::timeout(Duration::from_secs(3), task).await??;
        Ok(())
    }
}
