use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rays_network::{
    client::start,
    crypto, quic,
    server::{AccessControl, DeviceIdentity, Server, ServerConfig},
    Endpoint, Profile, Transport,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "quic-integration-test-token-012345";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_quic_fragmented_record_survives_outbound_send() -> Result<()> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let der = cert.cert.der().to_vec();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(der.clone())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der())),
    )?;
    tls.alpn_protocols = vec![b"rays/1".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse()?)?;
    let address = endpoint.local_addr()?;
    let listener = endpoint.clone();
    let (partial_tx, partial_rx) = tokio::sync::oneshot::channel();
    let remote = tokio::spawn(async move {
        let connection = listener.accept().await.context("listener closed")?.await?;
        let (mut send, mut recv) = connection.accept_bi().await?;
        let mut first = [0u8; 5];
        recv.read_exact(&mut first).await?;
        anyhow::ensure!(first == [0, 0, 0, 1, 1], "first outbound record mismatch");
        send.write_all(&1024u32.to_be_bytes()).await?;
        send.write_all(&[0x5a; 2]).await?;
        let _ = partial_tx.send(());
        let mut second = [0u8; 5];
        recv.read_exact(&mut second).await?;
        anyhow::ensure!(second == [0, 0, 0, 1, 2], "second outbound record mismatch");
        send.write_all(&[0x5a; 1022]).await?;
        // Hold the connection open: EOF must not be the reason for rejection.
        let _ = connection.closed().await;
        Ok::<_, anyhow::Error>(())
    });
    let mut link = quic::connect(&Endpoint {
        id: "fragmented-quic-audit".into(),
        url: format!("quic://localhost:{}", address.port()),
        transport: Transport::Quic,
        certificate_der: Some(STANDARD.encode(der)),
        ingress_token: None,
    })
    .await?;
    link.send(vec![1]).await?;
    timeout(Duration::from_secs(3), partial_rx).await??;
    tokio::time::sleep(Duration::from_millis(200)).await;
    link.send(vec![2]).await?;
    let received = timeout(Duration::from_secs(3), link.recv()).await;
    drop(link);
    endpoint.close(0u32.into(), b"audit done");
    remote.abort();
    let _ = remote.await;
    let bytes = received.context("fragmented QUIC record stalled")??;
    anyhow::ensure!(
        bytes == vec![0x5a; 1024],
        "fragmented QUIC record corrupted"
    );
    Ok(())
}

struct TestAccess {
    public_key: String,
}
#[async_trait]
impl AccessControl for TestAccess {
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
        if token != TOKEN {
            return Err(anyhow!("bad token"));
        }
        Ok(DeviceIdentity {
            id: "quic-test-device".into(),
            public_key: self.public_key.clone(),
        })
    }
    async fn lease(&self, _device: &str, _id: &str) -> Result<()> {
        Ok(())
    }
    async fn charge(&self, _device: &str, _bytes: usize) -> Result<()> {
        Ok(())
    }
    async fn release(&self, _id: &str) {}
}

async fn start_echo() -> Result<SocketAddr> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    Ok(address)
}

async fn socks_connect(address: SocketAddr, target: SocketAddr) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    stream.read_exact(&mut method).await?;
    anyhow::ensure!(method == [5, 0], "SOCKS auth negotiation failed");
    let ip = match target.ip() {
        std::net::IpAddr::V4(ip) => ip,
        _ => unreachable!(),
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0; 10];
    timeout(Duration::from_secs(10), stream.read_exact(&mut reply)).await??;
    anyhow::ensure!(reply[1] == 0, "SOCKS CONNECT failed: {}", reply[1]);
    Ok(stream)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_quic_carrier_transfers_stream_and_rejects_wrong_certificate() -> Result<()> {
    // Force the ordering under test even on IPv4-only builders and machines
    // whose local resolver returns the IPv4 loopback address first.
    const HOST: &str = "dual-stack-quic.invalid";
    struct ResetPins;
    impl Drop for ResetPins {
        fn drop(&mut self) {
            rays_network::ingress_dns::clear();
        }
    }
    rays_network::ingress_dns::pin(std::collections::BTreeMap::from([(
        HOST.to_owned(),
        vec!["::1".parse()?, "127.0.0.1".parse()?],
    )]))?;
    let _reset = ResetPins;
    let mut cert_params = rcgen::CertificateParams::new(vec![HOST.into()])?;
    cert_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let cert_key = rcgen::KeyPair::generate()?;
    let cert = cert_params.self_signed(&cert_key)?;
    let cert_der = cert.der().to_vec();
    let cert_pin = STANDARD.encode(&cert_der);
    let bad_cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
    let (device_private, device_public) = crypto::keypair()?;
    let (server_private, server_public) = crypto::keypair()?;
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(server_private)?,
            allow_private_targets: true,
            max_carriers: 8,
            max_flows: 8,
        },
        Arc::new(TestAccess {
            public_key: device_public,
        }),
    )?;

    let quic_listener = quic::Listener::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        cert_der,
        cert_key.serialize_der(),
    )?;
    let quic_addr = quic_listener.address()?;
    let localhost_addresses = rays_network::ingress_dns::lookup(HOST, quic_addr.port()).await?;
    anyhow::ensure!(
        localhost_addresses.len() >= 2
            && localhost_addresses[0].is_ipv6()
            && localhost_addresses.iter().any(SocketAddr::is_ipv4),
        "regression requires IPv6-first, dual-stack localhost resolution"
    );
    let cancel = CancellationToken::new();
    let listener_cancel = cancel.clone();
    let listener_server = server.clone();
    let listener_task =
        tokio::spawn(async move { quic_listener.run(listener_server, listener_cancel).await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let endpoint = Endpoint {
        id: "local-quic".into(),
        url: format!("quic://{HOST}:{}", quic_addr.port()),
        transport: Transport::Quic,
        certificate_der: Some(cert_pin.clone()),
        ingress_token: None,
    };
    let wrong_pin = Endpoint {
        url: format!("quic://127.0.0.1:{}", quic_addr.port()),
        certificate_der: Some(STANDARD.encode(bad_cert.cert.der())),
        ..endpoint.clone()
    };
    anyhow::ensure!(
        quic::connect(&wrong_pin).await.is_err(),
        "wrong certificate was accepted"
    );
    let connect_started = Instant::now();
    let probe = quic::connect(&endpoint).await?;
    anyhow::ensure!(
        connect_started.elapsed() < Duration::from_secs(2),
        "IPv4-only QUIC listener was delayed by the first IPv6 localhost address"
    );
    drop(probe);

    let profile = Profile {
        secret: false,
        version: 1,
        name: "local QUIC test".into(),
        server_public_key: server_public,
        device_private_key: device_private,
        tunnel_token: TOKEN.into(),
        endpoints: vec![endpoint],
        manual_endpoint: None,
        policy: None,
    };
    let echo = start_echo().await?;
    let client = start(profile, "127.0.0.1:0".parse()?)
        .await
        .context("starting QUIC SOCKS client")?;
    let socks_address: SocketAddr = client
        .status
        .borrow()
        .socks_address
        .as_deref()
        .unwrap()
        .parse()?;
    let mut stream = socks_connect(socks_address, echo)
        .await
        .context("opening SOCKS tunnel over QUIC")?;
    let payload = b"pinned-quic-carrier-roundtrip";
    stream.write_all(payload).await?;
    let mut received = vec![0; payload.len()];
    timeout(Duration::from_secs(10), stream.read_exact(&mut received))
        .await
        .context("waiting for QUIC echo")??;
    anyhow::ensure!(received == payload, "QUIC echo did not preserve bytes");

    client.stop().await?;
    server.shutdown();
    cancel.cancel();
    timeout(Duration::from_secs(5), listener_task).await???;
    Ok(())
}

#[tokio::test]
async fn quic_listener_binds_and_validates_before_runtime_start() -> Result<()> {
    let cert_key = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])?.self_signed(&cert_key)?;
    let held = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let address = held.local_addr()?;
    anyhow::ensure!(
        quic::Listener::bind(address, cert.der().to_vec(), cert_key.serialize_der()).is_err(),
        "QUIC listener reported success for an occupied address"
    );
    let listener = quic::Listener::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        cert.der().to_vec(),
        cert_key.serialize_der(),
    )?;
    anyhow::ensure!(
        listener.address()?.port() != 0,
        "listener did not bind an OS port"
    );
    anyhow::ensure!(
        quic::Listener::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            cert.der().to_vec(),
            vec![1, 2, 3]
        )
        .is_err(),
        "invalid private key passed startup validation"
    );
    Ok(())
}
