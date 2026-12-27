use anyhow::{anyhow, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rays_network::{
    client::start, crypto, tls, AccessControl, DeviceIdentity, Endpoint, Profile, Server,
    ServerConfig, Transport,
};
use rcgen::{CertificateParams, KeyPair, SanType};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "native-tls-device-token-integration-012345";

struct TestAccess {
    device_public_key: String,
}
#[async_trait]
impl AccessControl for TestAccess {
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
        if token != TOKEN {
            return Err(anyhow!("bad device token"));
        }
        Ok(DeviceIdentity {
            id: "native-tls-device".into(),
            public_key: self.device_public_key.clone(),
        })
    }
    async fn lease(&self, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
    async fn charge(&self, _: &str, _: usize) -> Result<()> {
        Ok(())
    }
    async fn release(&self, _: &str) {}
}

struct Cert {
    der: Vec<u8>,
    key: Vec<u8>,
}
fn certificate(names: Vec<String>, include_ip: bool) -> Result<Cert> {
    let mut params = CertificateParams::new(names)?;
    if include_ip {
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }
    let key = KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    Ok(Cert {
        der: cert.der().to_vec(),
        key: key.serialize_der(),
    })
}

struct Running {
    server: Server,
    cancel: CancellationToken,
    task: JoinHandle<Result<()>>,
    address: SocketAddr,
    profile: Profile,
    cert_der: Vec<u8>,
}
async fn start_tls_server(cert: Cert) -> Result<Running> {
    let (server_private, server_public) = crypto::keypair()?;
    let (device_private, device_public) = crypto::keypair()?;
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(server_private)?,
            allow_private_targets: true,
            max_carriers: 32,
            max_flows: 32,
        },
        Arc::new(TestAccess {
            device_public_key: device_public,
        }),
    )?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let task_server = server.clone();
    let cert_der = cert.der.clone();
    let task = tokio::spawn(async move {
        tls::serve(listener, task_server, cert.der, cert.key, task_cancel).await
    });
    let endpoint = Endpoint {
        id: "tls".into(),
        url: format!("tls://localhost:{}", address.port()),
        transport: Transport::Tls,
        certificate_der: Some(STANDARD.encode(&cert_der)),
        ingress_token: None,
    };
    let profile = Profile {
        secret: false,
        version: 1,
        name: "native TLS integration".into(),
        server_public_key: server_public,
        device_private_key: device_private,
        tunnel_token: TOKEN.into(),
        endpoints: vec![endpoint],
        manual_endpoint: Some("tls".into()),
        policy: None,
    };
    Ok(Running {
        server,
        cancel,
        task,
        address,
        profile,
        cert_der,
    })
}

async fn start_echo() -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    Ok((address, task))
}

async fn socks_connect(address: SocketAddr, target: SocketAddr) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    timeout(Duration::from_secs(5), stream.read_exact(&mut method)).await??;
    anyhow::ensure!(method == [5, 0], "SOCKS method negotiation failed");
    let ip = match target.ip() {
        IpAddr::V4(ip) => ip,
        _ => anyhow::bail!("test echo must be IPv4"),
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

fn pin_for(cert: &[u8]) -> String {
    STANDARD.encode(cert)
}
async fn raw_tls(
    address: SocketAddr,
    server_name: &'static str,
    cert: &[u8],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(cert.to_vec()))?;
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"rays/1".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let socket = TcpStream::connect(address).await?;
    Ok(connector
        .connect(
            rustls::pki_types::ServerName::try_from(server_name.to_owned())?,
            socket,
        )
        .await?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_carrier_carries_authenticated_noise_socks_tcp_and_udp() -> Result<()> {
    let cert = certificate(vec!["localhost".into()], true)?;
    let running = start_tls_server(cert).await?;
    tls::validate_server_identity(&running.cert_der, &[]).unwrap_err();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let client = start(running.profile.clone(), "127.0.0.1:0".parse()?).await?;
    let socks_addr: SocketAddr = client
        .status
        .borrow()
        .socks_address
        .as_deref()
        .unwrap()
        .parse()?;
    let echo = start_echo().await?;
    let mut stream = socks_connect(socks_addr, echo.0).await?;
    let payload = b"Noise protected TCP over native TLS 1.3";
    stream.write_all(payload).await?;
    let mut received = vec![0; payload.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut received)).await??;
    anyhow::ensure!(received == payload, "TLS carrier TCP echo mismatch");
    drop(stream);

    let udp_echo = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_target = udp_echo.local_addr()?;
    let udp_echo_task = tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });
    let mut control = TcpStream::connect(socks_addr).await?;
    control.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    control.read_exact(&mut method).await?;
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut reply = [0; 10];
    timeout(Duration::from_secs(5), control.read_exact(&mut reply)).await??;
    anyhow::ensure!(
        reply[1] == 0,
        "TLS carrier UDP association failed: {}",
        reply[1]
    );
    let udp_port = u16::from_be_bytes([reply[8], reply[9]]);
    let udp_client = UdpSocket::bind("127.0.0.1:0").await?;
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend_from_slice(&udp_target.port().to_be_bytes());
    packet.extend_from_slice(b"TLS UDP payload");
    udp_client
        .send_to(&packet, (Ipv4Addr::LOCALHOST, udp_port))
        .await?;
    let mut response = [0; 128];
    let (n, _) = timeout(Duration::from_secs(5), udp_client.recv_from(&mut response)).await??;
    anyhow::ensure!(
        &response[10..n] == b"TLS UDP payload",
        "TLS carrier UDP echo mismatch"
    );
    drop(control);
    udp_echo_task.abort();

    client.stop().await?;
    running.server.shutdown();
    running.cancel.cancel();
    timeout(Duration::from_secs(5), running.task).await???;
    echo.1.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_verifies_certificate_pin_and_server_name() -> Result<()> {
    let cert = certificate(vec!["localhost".into()], false)?;
    let running = start_tls_server(cert).await?;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let endpoint = running.profile.endpoints[0].clone();
    let wrong_cert = certificate(vec!["localhost".into()], false)?;
    let wrong_pin = Endpoint {
        certificate_der: Some(pin_for(&wrong_cert.der)),
        ..endpoint.clone()
    };
    anyhow::ensure!(
        tls::connect(&wrong_pin).await.is_err(),
        "wrong certificate pin was accepted"
    );
    let wrong_name = Endpoint {
        url: format!("tls://127.0.0.1:{}", running.address.port()),
        ..endpoint
    };
    anyhow::ensure!(
        tls::connect(&wrong_name).await.is_err(),
        "certificate with the wrong hostname was accepted"
    );
    running.server.shutdown();
    running.cancel.cancel();
    timeout(Duration::from_secs(5), running.task).await???;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_rejects_oversized_records_and_cancels_active_connections() -> Result<()> {
    let cert = certificate(vec!["localhost".into()], false)?;
    let running = start_tls_server(cert).await?;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut stream = raw_tls(running.address, "localhost", &running.cert_der).await?;
    assert_eq!(
        stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768),
        "updated peers should negotiate the rustls default hybrid group"
    );
    let oversized = (rays_network::carrier::MAX_RECORD as u32 + 1).to_be_bytes();
    stream.write_all(&oversized).await?;
    let mut byte = [0; 1];
    let closed = timeout(Duration::from_secs(3), stream.read(&mut byte)).await?;
    anyhow::ensure!(
        matches!(closed, Err(_) | Ok(0)),
        "oversized TLS carrier record was not rejected"
    );

    let active = raw_tls(running.address, "localhost", &running.cert_der).await?;
    running.cancel.cancel();
    timeout(Duration::from_secs(3), running.task).await???;
    let mut active = active;
    let closed = timeout(Duration::from_secs(3), active.read(&mut byte)).await?;
    anyhow::ensure!(
        matches!(closed, Err(_) | Ok(0)),
        "active TLS connection survived listener cancellation"
    );
    running.server.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listener_stop_waits_for_pending_durable_flow_lease() -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::{oneshot, Notify};

    struct GatedAccess {
        public_key: String,
        entered: Notify,
        gate: tokio::sync::Mutex<Option<oneshot::Receiver<()>>>,
        leases_committed: AtomicUsize,
        releases: AtomicUsize,
    }
    #[async_trait]
    impl AccessControl for GatedAccess {
        async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
            if token != TOKEN {
                return Err(anyhow!("bad device token"));
            }
            Ok(DeviceIdentity {
                id: "gated-tls-device".into(),
                public_key: self.public_key.clone(),
            })
        }
        async fn lease(&self, _: &str, _: &str) -> Result<()> {
            self.entered.notify_one();
            if let Some(gate) = self.gate.lock().await.take() {
                let _ = gate.await;
            }
            self.leases_committed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn charge(&self, _: &str, _: usize) -> Result<()> {
            Ok(())
        }
        async fn release(&self, _: &str) {
            self.releases.fetch_add(1, Ordering::SeqCst);
        }
    }

    let certificate = certificate(vec!["localhost".into()], false)?;
    let certificate_der = certificate.der.clone();
    let (server_private, server_public) = crypto::keypair()?;
    let (device_private, device_public) = crypto::keypair()?;
    let (lease_tx, lease_rx) = oneshot::channel();
    let access = Arc::new(GatedAccess {
        public_key: device_public,
        entered: Notify::new(),
        gate: tokio::sync::Mutex::new(Some(lease_rx)),
        leases_committed: AtomicUsize::new(0),
        releases: AtomicUsize::new(0),
    });
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(server_private)?,
            allow_private_targets: true,
            max_carriers: 8,
            max_flows: 8,
        },
        access.clone(),
    )?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    let task_server = server.clone();
    let task = tokio::spawn(async move {
        tls::serve(
            listener,
            task_server,
            certificate.der,
            certificate.key,
            task_cancel,
        )
        .await
    });
    let (target, echo_task) = start_echo().await?;
    let profile = Profile {
        secret: false,
        version: 1,
        name: "TLS listener stop during durable lease".into(),
        server_public_key: server_public,
        device_private_key: device_private,
        tunnel_token: TOKEN.into(),
        endpoints: vec![Endpoint {
            id: "tls".into(),
            url: format!("tls://localhost:{}", address.port()),
            transport: Transport::Tls,
            certificate_der: Some(pin_for(&certificate_der)),
            ingress_token: None,
        }],
        manual_endpoint: Some("tls".into()),
        policy: None,
    };
    let client = start(profile, "127.0.0.1:0".parse()?).await?;
    let socks_address: SocketAddr = client
        .status
        .borrow()
        .socks_address
        .as_deref()
        .unwrap()
        .parse()?;
    let mut socks = TcpStream::connect(socks_address).await?;
    socks.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    socks.read_exact(&mut method).await?;
    socks.write_all(&[5, 1, 0, 1]).await?;
    socks.write_all(&Ipv4Addr::LOCALHOST.octets()).await?;
    socks.write_all(&target.port().to_be_bytes()).await?;
    timeout(Duration::from_secs(5), access.entered.notified()).await?;

    cancel.cancel();
    tokio::time::sleep(Duration::from_millis(50)).await;
    anyhow::ensure!(
        !task.is_finished(),
        "TLS listener dropped server future with a durable lease pending"
    );
    let _ = lease_tx.send(());
    timeout(Duration::from_secs(3), task).await???;
    server.shutdown();
    timeout(Duration::from_secs(3), async {
        while access.releases.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    anyhow::ensure!(
        access.leases_committed.load(Ordering::SeqCst) == 1
            && access.releases.load(Ordering::SeqCst) == 1,
        "durable pending flow lease was not cleaned up exactly once"
    );
    client.stop().await?;
    echo_task.abort();
    Ok(())
}

#[test]
fn tls_profile_requires_certificate_hostname_and_port() -> Result<()> {
    let (_, public) = crypto::keypair()?;
    let cert = certificate(vec!["localhost".into()], false)?;
    let profile = Profile {
        secret: false,
        version: 1,
        name: "tls validation".into(),
        server_public_key: public,
        device_private_key: "22".repeat(32),
        tunnel_token: TOKEN.into(),
        endpoints: vec![Endpoint {
            id: "tls".into(),
            url: "tls://localhost:443".into(),
            transport: Transport::Tls,
            certificate_der: Some(pin_for(&cert.der)),
            ingress_token: None,
        }],
        manual_endpoint: None,
        policy: None,
    };
    profile.validate()?;
    let no_port = Endpoint {
        url: "tls://localhost".into(),
        ..profile.endpoints[0].clone()
    };
    let mut invalid = profile.clone();
    invalid.endpoints[0] = no_port;
    anyhow::ensure!(
        invalid.validate().is_err(),
        "TLS endpoint without explicit port passed validation"
    );
    let no_pin = Endpoint {
        certificate_der: None,
        ..profile.endpoints[0].clone()
    };
    invalid.endpoints[0] = no_pin;
    anyhow::ensure!(
        invalid.validate().is_err(),
        "TLS endpoint without certificate pin passed validation"
    );
    let non_loopback_ip = Endpoint {
        url: "tls://8.8.8.8:443".into(),
        ..profile.endpoints[0].clone()
    };
    invalid.endpoints[0] = non_loopback_ip;
    anyhow::ensure!(
        invalid.validate().is_err(),
        "public IP literal passed TLS profile validation"
    );
    Ok(())
}
