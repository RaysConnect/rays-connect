//! Native TLS 1.3 TCP carrier for bounded Rays records. The end-to-end Noise
//! handshake remains responsible for device identity and authorization.
use crate::{
    carrier::{Link, MAX_RECORD},
    profile::{Endpoint, Transport},
};
use anyhow::{anyhow, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

const ALPN: &[u8] = b"rays/1";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_PENDING_HANDSHAKES: usize = 128;
const MAX_RESOLVED_ADDRESSES: usize = 16;

/// Use rustls' maintained provider explicitly. Several HTTP dependencies also
/// enable ring, so relying on feature-based process-wide selection is ambiguous.
pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .clone()
}

/// Connect to one fixed TLS endpoint, pinning its DER certificate and still
/// verifying the configured hostname using rustls' standard verifier.
pub async fn connect(endpoint: &Endpoint) -> Result<Link> {
    let url = url::Url::parse(&endpoint.url).context("invalid TLS carrier URL")?;
    ensure!(
        url.scheme() == endpoint.transport.direct_scheme().unwrap_or("tls"),
        "TLS carrier endpoint must use tls://"
    );
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && (url.path().is_empty() || url.path() == "/"),
        "invalid TLS carrier URL components"
    );
    let host = url
        .host_str()
        .context("TLS carrier URL has no host")?
        .trim_matches(['[', ']']);
    let port = url.port().context("TLS carrier URL must include a port")?;
    let certificate = endpoint
        .certificate_der
        .as_deref()
        .context("TLS endpoint requires pinned certificate DER")?;
    let certificate = STANDARD
        .decode(certificate)
        .context("TLS certificate pin is not valid base64")?;
    ensure!(
        (1..=16 * 1024).contains(&certificate.len()),
        "invalid TLS certificate size"
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(certificate.clone()))?;
    let versions: &[&rustls::SupportedProtocolVersion] = match endpoint.transport {
        Transport::DirectTls => &[&rustls::version::TLS13, &rustls::version::TLS12],
        Transport::Tls2 => &[&rustls::version::TLS12],
        _ => &[&rustls::version::TLS13],
    };
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let h2 = endpoint.transport == Transport::Http2Connect;
    let expected_alpn: &[u8] = if h2 { b"h2" } else { ALPN };
    config.alpn_protocols = vec![expected_alpn.to_vec()];
    // Rustls does not send early data unless explicitly enabled; leave the
    // default disabled and never retain a resumable 0-RTT session here.
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(host.to_owned()).context("invalid TLS server name")?;
    let addresses = timeout(
        Duration::from_secs(5),
        crate::ingress_dns::lookup(host, port),
    )
    .await
    .context("TLS DNS lookup timed out")??
    .into_iter()
    .take(MAX_RESOLVED_ADDRESSES)
    .collect::<Vec<_>>();
    ensure!(!addresses.is_empty(), "TLS endpoint did not resolve");
    let connect = async {
        let mut last_error = None;
        for address in addresses {
            let attempt = async {
                let socket = crate::ingress_dns::connect_tcp(address).await?;
                socket.set_nodelay(true)?;
                let stream = connector.connect(server_name.clone(), socket).await?;
                ensure!(
                    stream.get_ref().1.alpn_protocol() == Some(expected_alpn),
                    "unexpected TLS protocol"
                );
                ensure!(
                    stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|chain| chain.first())
                        .is_some_and(|leaf| leaf.as_ref() == certificate),
                    "TLS leaf pin mismatch"
                );
                Ok::<_, anyhow::Error>(stream)
            };
            match attempt.await {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("TLS connection failed")))
    };
    let stream = timeout(HANDSHAKE_TIMEOUT, connect)
        .await
        .context("TLS connect or handshake timed out")??;
    if h2 {
        return timeout(HANDSHAKE_TIMEOUT, crate::http2_connect::connect(stream)).await?;
    }
    Ok(link_from_stream(stream))
}

/// Serve TLS carrier connections using an already-bound listener. The private
/// key argument is DER-encoded PKCS#8. Cancellation closes active carrier tasks.
pub async fn serve(
    listener: TcpListener,
    server: crate::server::Server,
    certificate_der: Vec<u8>,
    private_key_pkcs8_der: Vec<u8>,
    cancel: CancellationToken,
) -> Result<()> {
    ensure!(
        (1..=16 * 1024).contains(&certificate_der.len()),
        "invalid TLS certificate size"
    );
    ensure!(
        (1..=16 * 1024).contains(&private_key_pkcs8_der.len()),
        "invalid TLS PKCS#8 private key size"
    );
    let config = server_config(&certificate_der, &private_key_pkcs8_der, false)?;
    serve_streams(
        listener,
        server,
        Some(TlsAcceptor::from(Arc::new(config))),
        false,
        cancel,
    )
    .await
}

pub async fn serve_direct_tls(
    listener: TcpListener,
    server: crate::server::Server,
    certificate_der: &[u8],
    private_key_pkcs8_der: &[u8],
    cancel: CancellationToken,
) -> Result<()> {
    serve_direct_tls_with_policy(
        listener,
        server,
        certificate_der,
        private_key_pkcs8_der,
        false,
        cancel,
    )
    .await
}

pub async fn serve_direct_tls_with_policy(
    listener: TcpListener,
    server: crate::server::Server,
    certificate_der: &[u8],
    private_key_pkcs8_der: &[u8],
    tls13_only: bool,
    cancel: CancellationToken,
) -> Result<()> {
    let mut config = server_config(certificate_der, private_key_pkcs8_der, !tls13_only)?;
    config.alpn_protocols.push(b"h2".to_vec());
    serve_streams(
        listener,
        server,
        Some(TlsAcceptor::from(Arc::new(config))),
        false,
        cancel,
    )
    .await
}

pub async fn serve_tcp(
    listener: TcpListener,
    server: crate::server::Server,
    smtp: bool,
    cancel: CancellationToken,
) -> Result<()> {
    serve_streams(listener, server, None, smtp, cancel).await
}

pub async fn connect_tcp(endpoint: &Endpoint) -> Result<Link> {
    let url = url::Url::parse(&endpoint.url)?;
    let host = url
        .host_str()
        .context("TCP endpoint has no host")?
        .trim_matches(['[', ']']);
    let port = url.port().context("TCP endpoint must include a port")?;
    let mut stream = timeout(HANDSHAKE_TIMEOUT, async {
        let mut last_error = None;
        for address in crate::ingress_dns::lookup(host, port)
            .await?
            .into_iter()
            .take(MAX_RESOLVED_ADDRESSES)
        {
            match crate::ingress_dns::connect_tcp(address).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error
            .map(anyhow::Error::from)
            .unwrap_or_else(|| anyhow!("TCP endpoint did not resolve")))
    })
    .await
    .context("TCP connection timed out")??;
    stream.set_nodelay(true)?;
    if endpoint.transport == Transport::Smtp {
        timeout(HANDSHAKE_TIMEOUT, smtp_upgrade(&mut stream, false)).await??;
    }
    Ok(link_from_stream(stream))
}

async fn serve_streams(
    listener: TcpListener,
    server: crate::server::Server,
    acceptor: Option<TlsAcceptor>,
    smtp: bool,
    cancel: CancellationToken,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = crate::accept::retry(|| listener.accept()) => {
                let (socket, _) = accepted?;
                if tasks.len() >= MAX_PENDING_HANDSHAKES { drop(socket); continue; }
                let server = server.clone();
                let acceptor = acceptor.clone();
                let child_cancel = cancel.child_token();
                tasks.spawn(async move { accept_one(server, acceptor, socket, smtp, child_cancel).await });
            }
        }
    }
    cancel.cancel();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

/// Validate the certificate and PKCS#8 key before a runtime announces ingress.
pub fn validate_server_identity(
    certificate_der: &[u8],
    private_key_pkcs8_der: &[u8],
) -> Result<()> {
    let _ = server_config(certificate_der, private_key_pkcs8_der, false)?;
    Ok(())
}

fn server_config(
    certificate_der: &[u8],
    private_key_pkcs8_der: &[u8],
    allow_tls12: bool,
) -> Result<rustls::ServerConfig> {
    ensure!(
        (1..=16 * 1024).contains(&certificate_der.len()),
        "invalid TLS certificate size"
    );
    ensure!(
        (1..=16 * 1024).contains(&private_key_pkcs8_der.len()),
        "invalid TLS PKCS#8 private key size"
    );
    let versions: &[&rustls::SupportedProtocolVersion] = if allow_tls12 {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate_der.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key_pkcs8_der.to_vec())),
        )?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(config)
}

async fn accept_one(
    server: crate::server::Server,
    acceptor: Option<TlsAcceptor>,
    mut socket: TcpStream,
    smtp: bool,
    cancel: CancellationToken,
) -> Result<()> {
    socket.set_nodelay(true)?;
    let link = if let Some(acceptor) = acceptor {
        let handshake = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            result = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(socket)) => result.context("TLS handshake timed out")??,
        };
        if handshake.get_ref().1.alpn_protocol() == Some(b"h2") {
            ensure!(
                handshake.get_ref().1.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
                "HTTP/2 CONNECT requires TLS 1.3"
            );
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                result = timeout(HANDSHAKE_TIMEOUT, crate::http2_connect::accept(handshake)) => result??,
            }
        } else {
            ensure!(
                handshake.get_ref().1.alpn_protocol() == Some(ALPN),
                "TLS client did not negotiate rays/1"
            );
            link_from_stream(handshake)
        }
    } else {
        if smtp {
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                result = timeout(HANDSHAKE_TIMEOUT, smtp_upgrade(&mut socket, true)) => result??,
            }
        }
        link_from_stream(socket)
    };
    let transport_cancel = link.cancellation_token();
    let carrier = server.accept_carrier(link);
    tokio::pin!(carrier);
    tokio::select! {
        _ = cancel.cancelled() => {
            // Close carrier I/O to wake Noise reads/writes, but keep the
            // server future alive so an AccessControl lease that may already
            // have committed can finish and follow its normal cleanup path.
            transport_cancel.cancel();
            carrier.await
        },
        result = &mut carrier => result,
    }
}

// The private SMTP extension explicitly switches to the authenticated Rays
// record protocol. There is no mail submission or forwarding.
async fn smtp_upgrade(socket: &mut TcpStream, server: bool) -> Result<()> {
    const GREETING: &[u8] = b"220 rays ESMTP\r\n";
    const EHLO: &[u8] = b"EHLO rays\r\n";
    const CAPABILITIES: &[u8] = b"250-rays\r\n250 X-RAYS\r\n";
    const UPGRADE: &[u8] = b"X-RAYS\r\n";
    const READY: &[u8] = b"250 Rays ready\r\n";

    async fn expect(socket: &mut TcpStream, expected: &[u8]) -> Result<()> {
        let mut received = vec![0; expected.len()];
        socket.read_exact(&mut received).await?;
        ensure!(received == expected, "unexpected SMTP upgrade message");
        Ok(())
    }

    if server {
        socket.write_all(GREETING).await?;
        expect(socket, EHLO).await?;
        socket.write_all(CAPABILITIES).await?;
        expect(socket, UPGRADE).await?;
        socket.write_all(READY).await?;
    } else {
        expect(socket, GREETING).await?;
        socket.write_all(EHLO).await?;
        expect(socket, CAPABILITIES).await?;
        socket.write_all(UPGRADE).await?;
        expect(socket, READY).await?;
    }
    Ok(())
}

pub(crate) fn link_from_stream<S>(stream: S) -> Link
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (link, mut outgoing, incoming, cancel) = Link::channels();
    let last_activity = Arc::new(Mutex::new(Instant::now()));

    let read_cancel = cancel.clone();
    let read_activity = last_activity.clone();
    let mut read_task = tokio::spawn(async move {
        loop {
            let record = tokio::select! {
                _ = read_cancel.cancelled() => break,
                result = read_record(&mut reader) => match result { Ok(record) => record, Err(_) => break },
            };
            *read_activity.lock().expect("TLS activity mutex poisoned") = Instant::now();
            tokio::select! {
                _ = read_cancel.cancelled() => break,
                result = incoming.send(Ok(record)) => if result.is_err() { break },
            }
        }
    });

    let write_cancel = cancel.clone();
    let write_activity = last_activity.clone();
    let mut write_task = tokio::spawn(async move {
        loop {
            let record = tokio::select! {
                _ = write_cancel.cancelled() => break,
                record = outgoing.recv() => match record { Some(record) => record, None => break },
            };
            if write_record(&mut writer, &record).await.is_err() {
                break;
            }
            *write_activity.lock().expect("TLS activity mutex poisoned") = Instant::now();
        }
    });

    let monitor_cancel = cancel.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut read_done = false;
        let mut write_done = false;
        loop {
            tokio::select! {
                _ = monitor_cancel.cancelled() => break,
                _ = &mut read_task, if !read_done => {
                    read_done = true;
                    break;
                }
                _ = &mut write_task, if !write_done => {
                    write_done = true;
                    break;
                }
                _ = tick.tick() => {
                    if last_activity.lock().expect("TLS activity mutex poisoned").elapsed() >= IDLE_TIMEOUT { break; }
                }
            }
        }
        monitor_cancel.cancel();
        if !read_done {
            read_task.abort();
        }
        if !write_done {
            write_task.abort();
        }
        if !read_done {
            let _ = (&mut read_task).await;
        }
        if !write_done {
            let _ = (&mut write_task).await;
        }
    });
    link
}

async fn read_record<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut length = [0u8; 4];
    reader
        .read_exact(&mut length)
        .await
        .context("TLS carrier closed while reading record length")?;
    let length = u32::from_be_bytes(length) as usize;
    ensure!(
        (1..=MAX_RECORD).contains(&length),
        "invalid TLS carrier record length"
    );
    let mut record = vec![0; length];
    reader
        .read_exact(&mut record)
        .await
        .context("TLS carrier closed during record")?;
    Ok(record)
}

async fn write_record<W: AsyncWrite + Unpin>(writer: &mut W, record: &[u8]) -> Result<()> {
    ensure!(
        (1..=MAX_RECORD).contains(&record.len()),
        "invalid outgoing TLS carrier record length"
    );
    let length = u32::try_from(record.len())?.to_be_bytes();
    writer.write_all(&length).await?;
    writer.write_all(record).await?;
    writer.flush().await?;
    Ok(())
}
