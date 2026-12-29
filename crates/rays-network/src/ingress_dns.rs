//! Transport-only DNS answers captured before a system tunnel changes the resolver.
//! URL hostnames still drive HTTP Host, TLS SNI and certificate verification.
use anyhow::{ensure, Result};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{OnceLock, RwLock},
};

static HOSTS: OnceLock<RwLock<BTreeMap<String, Vec<IpAddr>>>> = OnceLock::new();

pub fn pin(hosts: BTreeMap<String, Vec<IpAddr>>) -> Result<()> {
    ensure!(hosts.len() <= 16, "too many ingress hostnames");
    for (host, ips) in &hosts {
        ensure!(
            !host.is_empty()
                && host.len() <= 253
                && host.is_ascii()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'-' | b':' | b'[' | b']')),
            "invalid ingress hostname"
        );
        ensure!(
            !ips.is_empty()
                && ips.len() <= 16
                && ips
                    .iter()
                    .all(|ip| !ip.is_unspecified() && !ip.is_multicast()),
            "invalid ingress addresses"
        );
    }
    *HOSTS
        .get_or_init(Default::default)
        .write()
        .map_err(|_| anyhow::anyhow!("ingress resolver unavailable"))? = hosts
        .into_iter()
        .map(|(h, ips)| (h.to_ascii_lowercase(), ips))
        .collect();
    Ok(())
}

pub fn clear() {
    let _ = pin(BTreeMap::new());
}

pub fn pinned(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    HOSTS
        .get()?
        .read()
        .ok()?
        .get(&host.to_ascii_lowercase())
        .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
}

pub async fn lookup(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if let Some(addresses) = pinned(host, port) {
        return Ok(addresses);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if crate::mac_egress::has_context() {
        return crate::mac_egress::resolve(host, port)
            .await
            .map_err(std::io::Error::other);
    }
    Ok(tokio::net::lookup_host((host, port))
        .await?
        .take(16)
        .collect())
}

/// Keep ingress handshakes compatible with middleboxes that drop large TLS records.
/// This only controls client writes; server certificate/name verification and inbound
/// record sizes are unchanged. Public roots match reqwest's rustls default.
pub fn tls_config() -> rustls::ClientConfig {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .expect("supported TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.max_fragment_size = Some(133);
    config
}

/// Bulk streaming should use normal TLS records when the ingress permits them.
/// The small-record configuration remains available for filtered handshakes.
pub(crate) fn streaming_tls_config() -> rustls::ClientConfig {
    let mut config = tls_config();
    config.max_fragment_size = None;
    config
}

pub fn http(mut builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    builder = builder.use_preconfigured_tls(tls_config()).http1_only();
    if let Some(hosts) = HOSTS.get().and_then(|hosts| hosts.read().ok()) {
        for (host, ips) in hosts.iter() {
            let addresses: Vec<_> = ips.iter().map(|ip| SocketAddr::new(*ip, 0)).collect();
            builder = builder.resolve_to_addrs(host, &addresses);
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Ok(Some(context)) = crate::mac_egress::context() {
        builder = builder
            .interface(&context.interface)
            .dns_resolver(std::sync::Arc::new(PhysicalResolver));
    }
    builder
}

pub async fn connect_tcp(address: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        crate::mac_egress::carrier_tcp(address).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        tokio::net::TcpStream::connect(address).await
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct PhysicalResolver;
#[cfg(any(target_os = "linux", target_os = "macos"))]
impl reqwest::dns::Resolve for PhysicalResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addresses = lookup(name.as_str(), 0).await?;
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn streaming_client_hello_uses_normal_record_sizes() {
        let mut connection = rustls::ClientConnection::new(
            std::sync::Arc::new(streaming_tls_config()),
            rustls::pki_types::ServerName::try_from("ingress.example.net").unwrap(),
        )
        .unwrap();
        let mut bytes = Vec::new();
        connection.write_tls(&mut bytes).unwrap();
        assert_eq!(bytes[0], 22);
        assert!(u16::from_be_bytes([bytes[3], bytes[4]]) > 128);
    }

    #[test]
    fn ingress_client_hello_uses_small_verified_tls_records() {
        let config = tls_config();
        let mut connection = rustls::ClientConnection::new(
            std::sync::Arc::new(config),
            rustls::pki_types::ServerName::try_from("ingress.example.net").unwrap(),
        )
        .unwrap();
        let mut bytes = Vec::new();
        connection.write_tls(&mut bytes).unwrap();
        let mut records = 0;
        while !bytes.is_empty() {
            assert!(bytes.len() >= 5);
            assert_eq!(bytes[0], 22, "ClientHello must remain a TLS handshake");
            let length = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
            assert!(length <= 128, "middlebox-compatible fragment size");
            assert!(bytes.len() >= 5 + length);
            bytes.drain(..5 + length);
            records += 1;
        }
        assert!(records > 1);
    }

    #[tokio::test]
    async fn pinned_ingress_avoids_system_dns_and_preserves_http_and_websocket_hosts() {
        let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_port = ws_listener.local_addr().unwrap().port();
        pin(BTreeMap::from([(
            "vpn-bootstrap.invalid".into(),
            vec!["127.0.0.1".parse().unwrap()],
        )]))
        .unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = http_listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let n = socket.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..n]).to_ascii_lowercase();
            assert!(request.contains(&format!("host: vpn-bootstrap.invalid:{http_port}")));
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });
        let response = http(reqwest::Client::builder().no_proxy())
            .build()
            .unwrap()
            .get(format!("http://vpn-bootstrap.invalid:{http_port}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "ok");
        server.await.unwrap();
        let ws_server = tokio::spawn(async move {
            use futures_util::{SinkExt, StreamExt};
            let (socket, _) = ws_listener.accept().await.unwrap();
            // The handshake callback's rejection type is fixed by tungstenite.
            #[allow(clippy::result_large_err)]
            let mut socket = tokio_tungstenite::accept_hdr_async(
                socket,
                |request: &tokio_tungstenite::tungstenite::handshake::server::Request, response| {
                    assert_eq!(
                        request.headers()["host"],
                        format!("vpn-bootstrap.invalid:{ws_port}")
                    );
                    Ok(response)
                },
            )
            .await
            .unwrap();
            let message = socket.next().await.unwrap().unwrap();
            socket.send(message).await.unwrap();
        });
        let endpoint = crate::Endpoint {
            id: "bootstrap".into(),
            url: format!("ws://vpn-bootstrap.invalid:{ws_port}/"),
            transport: crate::Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let mut link = crate::carrier::connect(&endpoint).await.unwrap();
        link.send(vec![1, 2, 3]).await.unwrap();
        assert_eq!(link.recv().await.unwrap(), vec![1, 2, 3]);
        drop(link);
        ws_server.await.unwrap();
        // DNS overrides must never become certificate-verification overrides.
        let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_port = tls_listener.local_addr().unwrap().port();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["vpn-bootstrap.invalid".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let tls_server = tokio::spawn(async move {
            let (socket, _) = tls_listener.accept().await.unwrap();
            let _ = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config))
                .accept(socket)
                .await;
        });
        let endpoint = crate::Endpoint {
            url: format!("wss://vpn-bootstrap.invalid:{tls_port}/"),
            ..endpoint
        };
        assert!(crate::carrier::connect(&endpoint).await.is_err());
        tls_server.await.unwrap();
        clear();
    }
}
