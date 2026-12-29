//! QUIC stream carrier. QUIC only transports bounded records; the application
//! handshake and authorization remain end-to-end in `Server::accept_carrier`.
use crate::{
    carrier::{Link, MAX_RECORD},
    profile::{Endpoint, Transport},
};
use anyhow::{anyhow, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    task::JoinSet,
    time::{sleep_until, timeout, Instant},
};
use tokio_util::sync::CancellationToken;

const ALPN: &[u8] = b"rays/1";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_RACE_DELAY: Duration = Duration::from_millis(250);
const MAX_CONNECT_ATTEMPTS: usize = 2;
const MAX_RESOLVED_ADDRESSES: usize = 16;
const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_PENDING_CONNECTIONS: usize = 128;

/// Connect to a QUIC endpoint pinned to its configured certificate DER.
/// The endpoint remains alive in the Link's carrier task and is dropped when
/// that link is cancelled or the stream closes.
pub async fn connect(endpoint: &Endpoint) -> Result<Link> {
    let url = url::Url::parse(&endpoint.url).context("invalid QUIC endpoint URL")?;
    let http3 = endpoint.transport == Transport::Http3;
    ensure!(
        url.scheme() == if http3 { "https" } else { "quic" },
        "invalid QUIC carrier scheme"
    );
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && (url.path().is_empty() || url.path() == "/"),
        "QUIC endpoint cannot contain credentials, path, query, or fragment"
    );
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("QUIC endpoint has no host"))?;
    let host = host.trim_matches(['[', ']']);
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow!("QUIC endpoint must include a port"))?;
    let addresses: Vec<_> = crate::ingress_dns::lookup(host, port)
        .await?
        .into_iter()
        .take(MAX_RESOLVED_ADDRESSES)
        .collect();
    ensure!(!addresses.is_empty(), "QUIC endpoint did not resolve");

    let pinned_certificate = endpoint
        .certificate_der
        .as_deref()
        .ok_or_else(|| anyhow!("QUIC endpoint requires a pinned certificate"))?;
    let cert_der = STANDARD
        .decode(pinned_certificate)
        .context("QUIC certificate pin is not valid base64")?;
    ensure!(
        !cert_der.is_empty() && cert_der.len() <= 16 * 1024,
        "invalid QUIC certificate size"
    );

    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(cert_der.clone()))?;
    let mut tls = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn(http3).to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(transport_config(http3)?);

    let (quic_endpoint, connection) = race_addresses(host.to_owned(), addresses, config).await?;
    let chain = connection
        .peer_identity()
        .and_then(|certs| certs.downcast::<Vec<CertificateDer<'static>>>().ok())
        .context("missing QUIC peer certificates")?;
    ensure!(
        chain.first().is_some_and(|leaf| leaf.as_ref() == cert_der),
        "QUIC leaf pin mismatch"
    );
    if http3 {
        return timeout(
            HANDSHAKE_TIMEOUT,
            crate::http3::connect(quic_endpoint, connection, url),
        )
        .await?;
    }
    let (send, recv) = timeout(HANDSHAKE_TIMEOUT, connection.open_bi())
        .await
        .context("opening QUIC carrier stream timed out")??;
    Ok(link_from_stream(
        send,
        recv,
        connection,
        Some(quic_endpoint),
    ))
}

async fn race_addresses(
    host: String,
    addresses: Vec<SocketAddr>,
    config: quinn::ClientConfig,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let mut candidates = addresses.into_iter().collect::<VecDeque<_>>();
    let mut attempts = JoinSet::new();
    let mut last_error = None;
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut next_launch = Instant::now();

    loop {
        while attempts.len() < MAX_CONNECT_ATTEMPTS
            && !candidates.is_empty()
            && (attempts.is_empty() || Instant::now() >= next_launch)
        {
            let address = candidates.pop_front().expect("candidate exists");
            let host = host.clone();
            let config = config.clone();
            attempts.spawn(async move { connect_address(host, address, config).await });
            next_launch = Instant::now() + CONNECT_RACE_DELAY;
        }
        if attempts.is_empty() && candidates.is_empty() {
            return Err(
                last_error.unwrap_or_else(|| anyhow!("QUIC endpoint had no usable addresses"))
            );
        }
        tokio::select! {
            joined = attempts.join_next(), if !attempts.is_empty() => {
                match joined {
                    Some(Ok(Ok(connection))) => {
                        attempts.abort_all();
                        while attempts.join_next().await.is_some() {}
                        return Ok(connection);
                    }
                    Some(Ok(Err(error))) => {
                        last_error = Some(error);
                        // Replace a failed attempt immediately while keeping at
                        // most two endpoints and TLS handshakes alive at once.
                        next_launch = Instant::now();
                    }
                    Some(Err(error)) => last_error = Some(anyhow!("QUIC connection attempt failed: {error}")),
                    None => {}
                }
            }
            _ = sleep_until(next_launch), if !candidates.is_empty() && attempts.len() < MAX_CONNECT_ATTEMPTS => {}
            _ = sleep_until(deadline) => {
                attempts.abort_all();
                while attempts.join_next().await.is_some() {}
                return Err(last_error.unwrap_or_else(|| anyhow!("QUIC connection timed out")));
            }
        }
    }
}

async fn connect_address(
    host: String,
    address: SocketAddr,
    config: quinn::ClientConfig,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let local = match address.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mut endpoint = if crate::mac_egress::has_context() {
        let socket = crate::mac_egress::udp_socket(address.is_ipv4())
            .await?
            .into_std()?;
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )?
    } else {
        quinn::Endpoint::client(local)?
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let mut endpoint = quinn::Endpoint::client(local)?;
    endpoint.set_default_client_config(config);
    let server_name = ServerName::try_from(host).context("invalid QUIC server name")?;
    let connecting = endpoint
        .connect(address, server_name.to_str().as_ref())
        .context("could not start QUIC connection")?;
    let connection = connecting.await.context("QUIC handshake failed")?;
    Ok((endpoint, connection))
}

/// A QUIC listener whose certificate, private key, and UDP socket were
/// validated and bound synchronously before it is handed to the runtime.
pub struct Listener {
    endpoint: quinn::Endpoint,
    http3: bool,
}

impl Listener {
    /// Validate TLS identity and bind the requested UDP socket.
    pub fn bind(
        addr: SocketAddr,
        certificate_der: Vec<u8>,
        private_key_pkcs8_der: Vec<u8>,
    ) -> Result<Self> {
        Self::bind_protocol(addr, certificate_der, private_key_pkcs8_der, false)
    }

    pub fn bind_http3(
        addr: SocketAddr,
        certificate_der: Vec<u8>,
        private_key_pkcs8_der: Vec<u8>,
    ) -> Result<Self> {
        Self::bind_protocol(addr, certificate_der, private_key_pkcs8_der, true)
    }

    fn bind_protocol(
        addr: SocketAddr,
        certificate_der: Vec<u8>,
        private_key_pkcs8_der: Vec<u8>,
        http3: bool,
    ) -> Result<Self> {
        ensure!(
            !certificate_der.is_empty() && certificate_der.len() <= 16 * 1024,
            "invalid QUIC certificate size"
        );
        ensure!(
            !private_key_pkcs8_der.is_empty() && private_key_pkcs8_der.len() <= 16 * 1024,
            "invalid QUIC private key size"
        );
        let config = server_config(certificate_der, private_key_pkcs8_der, http3)?;
        let endpoint = quinn::Endpoint::server(config, addr)?;
        Ok(Self { endpoint, http3 })
    }

    /// Return the actual bound address, including an OS-assigned ephemeral port.
    pub fn address(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Run the listener until cancelled, draining bounded connection tasks.
    pub async fn run(self, server: crate::server::Server, cancel: CancellationToken) -> Result<()> {
        let endpoint = self.endpoint;
        let http3 = self.http3;
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    if tasks.len() >= MAX_PENDING_CONNECTIONS {
                        incoming.refuse();
                        continue;
                    }
                    let server = server.clone();
                    tasks.spawn(async move { accept_one(server, incoming, http3).await });
                }
            }
        }
        endpoint.close(quinn::VarInt::from_u32(0), b"server shutting down");
        while tasks.join_next().await.is_some() {}
        endpoint.wait_idle().await;
        Ok(())
    }
}

/// Convenience API retained for tests and simple embedders. Production
/// runtimes should call `Listener::bind` before announcing readiness.
pub async fn serve(
    server: crate::server::Server,
    addr: SocketAddr,
    certificate_der: Vec<u8>,
    private_key_der: Vec<u8>,
    cancel: CancellationToken,
) -> Result<()> {
    Listener::bind(addr, certificate_der, private_key_der)?
        .run(server, cancel)
        .await
}

async fn accept_one(
    server: crate::server::Server,
    incoming: quinn::Incoming,
    http3: bool,
) -> Result<()> {
    let connecting = incoming.accept()?;
    let connection = timeout(HANDSHAKE_TIMEOUT, connecting)
        .await
        .context("QUIC handshake timed out")??;
    if http3 {
        let result = crate::http3::accept(server, connection.clone()).await;
        connection.close(quinn::VarInt::from_u32(0), b"carrier closed");
        return result;
    }
    let (send, recv) = timeout(HANDSHAKE_TIMEOUT, connection.accept_bi())
        .await
        .context("waiting for QUIC carrier stream timed out")??;
    let link = link_from_stream(send, recv, connection.clone(), None);
    let result = server.accept_carrier(link).await;
    connection.close(quinn::VarInt::from_u32(0), b"carrier closed");
    result
}

fn server_config(
    certificate_der: Vec<u8>,
    private_key_der: Vec<u8>,
    http3: bool,
) -> Result<quinn::ServerConfig> {
    let cert = CertificateDer::from(certificate_der);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key_der));
    let mut tls = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    tls.alpn_protocols = vec![alpn(http3).to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(transport_config(http3)?);
    Ok(config)
}

fn alpn(http3: bool) -> &'static [u8] {
    if http3 {
        b"h3"
    } else {
        ALPN
    }
}

fn transport_config(http3: bool) -> Result<Arc<quinn::TransportConfig>> {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(1_u32.into());
    transport.max_concurrent_uni_streams(if http3 { 3_u32 } else { 0_u32 }.into());
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(IDLE_TIMEOUT).context("invalid QUIC idle timeout")?,
    ));
    // QUIC datagrams are deliberately not enabled; only one reliable stream is
    // currently implemented by Link.
    transport.datagram_receive_buffer_size(None);
    transport.datagram_send_buffer_size(0);
    Ok(Arc::new(transport))
}

fn link_from_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    connection: quinn::Connection,
    keep_endpoint: Option<quinn::Endpoint>,
) -> Link {
    let (link, mut outbound, inbound, cancel) = Link::channels();
    tokio::spawn(async move {
        let _keep_endpoint_alive = keep_endpoint;
        // Keep partial record reads alive while the opposite direction writes.
        // Cancel either pump only when closing the entire carrier, never when
        // the other direction makes progress or its bounded queue fills up.
        let reader = async {
            loop {
                let record = read_record(&mut recv).await?;
                inbound
                    .send(Ok(record))
                    .await
                    .map_err(|_| anyhow!("carrier closed"))?;
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        };
        let writer = async {
            while let Some(record) = outbound.recv().await {
                ensure!(
                    !record.is_empty() && record.len() <= MAX_RECORD,
                    "invalid outbound QUIC record length"
                );
                send.write_all(&(record.len() as u32).to_be_bytes()).await?;
                send.write_all(&record).await?;
            }
            Ok::<(), anyhow::Error>(())
        };
        tokio::select! {
            _ = cancel.cancelled() => {},
            _ = reader => {},
            _ = writer => {},
        }
        cancel.cancel();
        let _ = send.finish();
        connection.close(quinn::VarInt::from_u32(0), b"carrier closed");
    });
    link
}

async fn read_record(recv: &mut quinn::RecvStream) -> Result<Vec<u8>> {
    let mut prefix = [0u8; 4];
    recv.read_exact(&mut prefix)
        .await
        .context("reading QUIC record length")?;
    let length = u32::from_be_bytes(prefix) as usize;
    ensure!(
        length > 0 && length <= MAX_RECORD,
        "invalid QUIC record length"
    );
    let mut record = vec![0; length];
    recv.read_exact(&mut record)
        .await
        .context("reading QUIC record")?;
    Ok(record)
}
