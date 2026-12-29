use anyhow::Result;
use async_trait::async_trait;
use rays_network::{
    client, crypto, egress::GatewayConfig, health::ExitCheck, AccessControl, DeviceIdentity,
    Endpoint, Profile, Server, ServerConfig, Transport,
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};

const TOKEN: &str = "egress-device-token-integration-0123456789";
type SelectiveRoute = Arc<Mutex<Option<(u16, SocketAddr)>>>;

struct TestAccess {
    device_public_key: String,
    route: Option<SelectiveRoute>,
}
#[async_trait]
impl AccessControl for TestAccess {
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
        anyhow::ensure!(token == TOKEN, "unexpected tunnel token");
        Ok(DeviceIdentity {
            id: "egress-test-device".into(),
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
    async fn tcp_egress(&self, _: &str, addresses: &[SocketAddr]) -> Result<Option<SocketAddr>> {
        Ok(self
            .route
            .as_ref()
            .and_then(|r| *r.lock().unwrap())
            .filter(|(port, _)| addresses.iter().any(|a| a.port() == *port))
            .map(|(_, proxy)| proxy))
    }
    async fn datagrams_allowed(&self) -> Result<bool> {
        Ok(!self
            .route
            .as_ref()
            .is_some_and(|r| r.lock().unwrap().is_some()))
    }
}

struct Echo {
    address: SocketAddr,
    accepted: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}
async fn start_echo() -> Result<Echo> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            count.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    Ok(Echo {
        address,
        accepted,
        task,
    })
}

#[derive(Clone, Copy)]
enum GatewayMode {
    Forward,
    Reject,
}
struct Gateway {
    address: SocketAddr,
    requests: Arc<AtomicUsize>,
    targets: Arc<Mutex<Vec<SocketAddr>>>,
    task: JoinHandle<()>,
}
async fn start_gateway(mode: GatewayMode) -> Result<Gateway> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let requests = Arc::new(AtomicUsize::new(0));
    let targets = Arc::new(Mutex::new(Vec::new()));
    let requests_copy = requests.clone();
    let targets_copy = targets.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let requests = requests_copy.clone();
            let targets = targets_copy.clone();
            tokio::spawn(async move {
                let _ = handle_gateway(stream, mode, requests, targets).await;
            });
        }
    });
    Ok(Gateway {
        address,
        requests,
        targets,
        task,
    })
}

async fn handle_gateway(
    mut stream: TcpStream,
    mode: GatewayMode,
    requests: Arc<AtomicUsize>,
    targets: Arc<Mutex<Vec<SocketAddr>>>,
) -> Result<()> {
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await?;
    anyhow::ensure!(greeting == [5, 1, 0], "unexpected SOCKS greeting");
    stream.write_all(&[5, 0]).await?;
    let mut request = [0; 4];
    stream.read_exact(&mut request).await?;
    anyhow::ensure!(
        request[0] == 5 && request[1] == 1 && request[2] == 0,
        "expected SOCKS CONNECT"
    );
    let ip = match request[3] {
        1 => {
            let mut b = [0; 4];
            stream.read_exact(&mut b).await?;
            std::net::IpAddr::V4(b.into())
        }
        4 => {
            let mut b = [0; 16];
            stream.read_exact(&mut b).await?;
            std::net::IpAddr::V6(b.into())
        }
        _ => anyhow::bail!("gateway expected an IP address"),
    };
    let mut port = [0; 2];
    stream.read_exact(&mut port).await?;
    let target = SocketAddr::new(ip, u16::from_be_bytes(port));
    requests.fetch_add(1, Ordering::Relaxed);
    targets.lock().unwrap().push(target);
    if matches!(mode, GatewayMode::Reject) {
        stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    let mut upstream = TcpStream::connect(target).await?;
    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}

struct TestServer {
    server: Server,
    profile: Profile,
    task: JoinHandle<()>,
}
async fn start_server(egress: Option<SocketAddr>) -> Result<TestServer> {
    start_with_gateways(egress.map(GatewayConfig::single)).await
}
async fn start_with_gateways(egress: Option<GatewayConfig>) -> Result<TestServer> {
    start_with_policy(egress, None).await
}
async fn start_selective_server(
    egress: Option<SocketAddr>,
    route: Option<SelectiveRoute>,
) -> Result<TestServer> {
    start_with_policy(egress.map(GatewayConfig::single), route).await
}
async fn start_with_policy(
    egress: Option<GatewayConfig>,
    route: Option<SelectiveRoute>,
) -> Result<TestServer> {
    let (server_private, server_public) = crypto::keypair()?;
    let (device_private, device_public) = crypto::keypair()?;
    let server = Server::new_with_gateways(
        ServerConfig {
            private_key: hex::decode(server_private)?,
            allow_private_targets: true,
            max_carriers: 32,
            max_flows: 32,
        },
        Arc::new(TestAccess {
            device_public_key: device_public,
            route,
        }),
        egress,
    )?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let state = server.clone();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, state.router()).await;
    });
    // Let the server task enter axum::serve before the client probes it.
    tokio::task::yield_now().await;
    let profile = Profile {
        secret: false,
        version: 1,
        name: "egress integration".into(),
        server_public_key: server_public,
        device_private_key: device_private,
        tunnel_token: TOKEN.into(),
        endpoints: vec![Endpoint {
            id: "primary".into(),
            url: format!("ws://{address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        }],
        manual_endpoint: Some("primary".into()),
        policy: None,
    };
    Ok(TestServer {
        server,
        profile,
        task,
    })
}

async fn start_client(server: &TestServer) -> Result<client::ClientHandle> {
    client::start(server.profile.clone(), "127.0.0.1:0".parse()?).await
}

async fn socks_connect(address: SocketAddr, target: SocketAddr) -> Result<(TcpStream, u8)> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    timeout(Duration::from_secs(5), stream.read_exact(&mut method)).await??;
    anyhow::ensure!(method == [5, 0], "SOCKS method negotiation failed");
    let ip = match target.ip() {
        std::net::IpAddr::V4(ip) => ip,
        _ => anyhow::bail!("test target must use IPv4"),
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0; 10];
    timeout(Duration::from_secs(10), stream.read_exact(&mut reply)).await??;
    Ok((stream, reply[1]))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configured_socks_gateway_forwards_real_authenticated_noise_tcp() -> Result<()> {
    let echo = start_echo().await?;
    let gateway = start_gateway(GatewayMode::Forward).await?;
    let server = start_server(Some(gateway.address)).await?;
    let handle = start_client(&server).await?;
    let socks_addr: SocketAddr = handle
        .status
        .borrow()
        .socks_address
        .as_deref()
        .unwrap()
        .parse()?;
    let (mut stream, status) = socks_connect(socks_addr, echo.address).await?;
    anyhow::ensure!(status == 0, "SOCKS tunnel failed");
    let payload = b"authenticated-noise-through-socks-egress";
    stream.write_all(payload).await?;
    let mut echoed = vec![0; payload.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut echoed)).await??;
    anyhow::ensure!(echoed == payload, "egress echo mismatch");
    anyhow::ensure!(
        gateway.requests.load(Ordering::Relaxed) == 1,
        "gateway did not receive exactly one CONNECT"
    );
    anyhow::ensure!(
        gateway.targets.lock().unwrap().as_slice() == [echo.address],
        "gateway received the wrong resolved target"
    );
    anyhow::ensure!(
        echo.accepted.load(Ordering::Relaxed) == 1,
        "gateway did not connect to echo target"
    );
    drop(stream);
    handle.stop().await?;
    server.server.shutdown();
    server.task.abort();
    gateway.task.abort();
    echo.task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_independent_rays_servers_forward_tcp_and_udp_and_fail_closed() -> Result<()> {
    let exit = start_server(None).await?;
    let downstream = start_client(&exit).await?;
    let gateway = downstream
        .status
        .borrow()
        .socks_address
        .as_ref()
        .unwrap()
        .parse()?;
    let entry = start_with_gateways(Some(GatewayConfig {
        udp: true,
        ..GatewayConfig::single(gateway)
    }))
    .await?;
    assert_ne!(
        entry.profile.server_public_key,
        exit.profile.server_public_key
    );
    let client = start_client(&entry).await?;
    let address = client
        .status
        .borrow()
        .socks_address
        .as_ref()
        .unwrap()
        .parse()?;
    let echo = start_echo().await?;
    let (mut stream, status) = socks_connect(address, echo.address).await?;
    assert_eq!(status, 0);
    let payload = vec![0x4a; 128 * 1024];
    stream.write_all(&payload).await?;
    let mut reply = vec![0; payload.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut reply)).await??;
    assert_eq!(payload, reply);
    assert_eq!(entry.server.capacity_snapshot().await.retained_flows, 1);
    assert_eq!(exit.server.capacity_snapshot().await.retained_flows, 1);

    let local = UdpSocket::bind("127.0.0.1:0").await?;
    let target = UdpSocket::bind("127.0.0.1:0").await?;
    let mut control = TcpStream::connect(address).await?;
    let mut request = vec![5, 1, 0, 5, 3, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&local.local_addr()?.port().to_be_bytes());
    control.write_all(&request).await?;
    let mut response = [0; 12];
    timeout(Duration::from_secs(5), control.read_exact(&mut response)).await??;
    assert_eq!(&response[..6], &[5, 0, 5, 0, 0, 1]);
    let relay = (
        Ipv4Addr::LOCALHOST,
        u16::from_be_bytes([response[10], response[11]]),
    );
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend_from_slice(&target.local_addr()?.port().to_be_bytes());
    packet.extend_from_slice(b"nested");
    // The association declared its UDP port. A different loopback client
    // must not acquire it by racing to send the first valid datagram.
    let other = UdpSocket::bind("127.0.0.1:0").await?;
    other.send_to(&packet, relay).await?;
    let mut buf = [0; 256];
    assert!(
        timeout(Duration::from_millis(150), target.recv_from(&mut buf))
            .await
            .is_err()
    );
    local.send_to(&packet, relay).await?;
    let (n, from) = timeout(Duration::from_secs(4), target.recv_from(&mut buf)).await??;
    assert_eq!(&buf[..n], b"nested");
    target.send_to(&buf[..n], from).await?;
    let (n, _) = timeout(Duration::from_secs(4), local.recv_from(&mut buf)).await??;
    assert_eq!(&buf[..n], &packet);
    assert_eq!(exit.server.capacity_snapshot().await.admitted_flows, 2);

    downstream.stop().await?;
    assert_eq!(
        timeout(Duration::from_secs(4), control.read(&mut buf)).await??,
        0
    );
    let (_, status) = socks_connect(address, echo.address).await?;
    assert_ne!(status, 0);
    assert_eq!(echo.accepted.load(Ordering::Relaxed), 1);
    assert!(
        timeout(Duration::from_millis(150), target.recv_from(&mut buf))
            .await
            .is_err()
    );
    client.stop().await?;
    for server in [entry, exit] {
        server.server.shutdown();
        server.task.abort();
    }
    echo.task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_rejection_or_unavailability_never_falls_back_to_direct() -> Result<()> {
    for unavailable in [false, true] {
        let echo = start_echo().await?;
        let (gateway_address, gateway) = if unavailable {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let address = listener.local_addr()?;
            drop(listener);
            (address, None)
        } else {
            let gateway = start_gateway(GatewayMode::Reject).await?;
            (gateway.address, Some(gateway))
        };
        let server = start_server(Some(gateway_address)).await?;
        let handle = start_client(&server).await?;
        let socks_addr: SocketAddr = handle
            .status
            .borrow()
            .socks_address
            .as_deref()
            .unwrap()
            .parse()?;
        let (_stream, status) = socks_connect(socks_addr, echo.address).await?;
        anyhow::ensure!(
            status != 0,
            "unavailable/refusing gateway unexpectedly connected"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        anyhow::ensure!(
            echo.accepted.load(Ordering::Relaxed) == 0,
            "server fell back to direct target connection"
        );
        if let Some(gateway) = &gateway {
            anyhow::ensure!(
                gateway.requests.load(Ordering::Relaxed) == 1,
                "refusing gateway did not receive CONNECT"
            );
            gateway.task.abort();
        }
        handle.stop().await?;
        server.server.shutdown();
        server.task.abort();
        echo.task.abort();
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configured_egress_fails_closed_for_datagrams() -> Result<()> {
    let echo = start_echo().await?;
    let gateway = start_gateway(GatewayMode::Forward).await?;
    let server = start_server(Some(gateway.address)).await?;
    let handle = start_client(&server).await?;
    let socks_addr: SocketAddr = handle
        .status
        .borrow()
        .socks_address
        .as_deref()
        .unwrap()
        .parse()?;
    let mut control = TcpStream::connect(socks_addr).await?;
    control.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    timeout(Duration::from_secs(5), control.read_exact(&mut method)).await??;
    anyhow::ensure!(method == [5, 0]);
    control.write_all(&[5, 3, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    let mut reply = [0; 10];
    timeout(Duration::from_secs(5), control.read_exact(&mut reply)).await??;
    anyhow::ensure!(
        reply[1] != 0,
        "UDP ASSOCIATE unexpectedly succeeded via configured gateway"
    );
    anyhow::ensure!(
        gateway.requests.load(Ordering::Relaxed) == 0,
        "UDP path attempted an unsupported gateway request"
    );
    anyhow::ensure!(echo.accepted.load(Ordering::Relaxed) == 0);
    handle.stop().await?;
    server.server.shutdown();
    server.task.abort();
    gateway.task.abort();
    echo.task.abort();
    Ok(())
}

#[test]
fn egress_gateway_must_be_loopback() -> Result<()> {
    let (private_key, _) = crypto::keypair()?;
    let config = ServerConfig {
        private_key: hex::decode(private_key)?,
        allow_private_targets: true,
        max_carriers: 1,
        max_flows: 1,
    };
    let access = Arc::new(TestAccess {
        device_public_key: "11".repeat(32),
        route: None,
    });
    assert!(Server::new_with_egress(config, access, Some("8.8.8.8:1080".parse()?)).is_err());
    Ok(())
}

#[tokio::test]
async fn checked_pool_rejects_all_unhealthy_exits_without_direct_retry() -> Result<()> {
    let echo = start_echo().await?;
    let gateway = start_gateway(GatewayMode::Reject).await?;
    let unavailable = TcpListener::bind("127.0.0.1:0").await?;
    let other = unavailable.local_addr()?;
    drop(unavailable);
    let server = start_with_gateways(Some(GatewayConfig {
        gateways: vec![gateway.address, other],
        check: Some(ExitCheck::new("https://check.invalid/", None)?),
        doh: None,
        auth: None,
        udp: true,
    }))
    .await?;
    let report = client::probe_transports(
        &server.profile,
        client::ProbeOptions {
            timeout: Duration::from_secs(2),
            ..Default::default()
        },
    )
    .await?;
    assert!(report.selected.is_none());
    let handle = start_client(&server).await?;
    let address = handle
        .status
        .borrow()
        .socks_address
        .as_ref()
        .unwrap()
        .parse()?;
    let (_, status) = socks_connect(address, echo.address).await?;
    assert_ne!(status, 0);
    assert_eq!(echo.accepted.load(Ordering::Relaxed), 0);
    let status = handle.status.borrow().clone();
    assert_eq!(status.state, "reconnecting");
    assert_eq!(status.error.as_deref(), Some("no_healthy_transport"));
    assert!(status.endpoint.is_none());
    handle.stop().await?;
    server.server.shutdown();
    server.task.abort();
    gateway.task.abort();
    echo.task.abort();
    Ok(())
}

#[tokio::test]
async fn gateway_udp_uses_qualified_relay_and_filters_fragments_and_unrelated_replies() -> Result<()>
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let gateway = listener.local_addr()?;
    let trap = UdpSocket::bind("127.0.0.1:0").await?;
    let target = trap.local_addr()?;
    let (release, done) = tokio::sync::oneshot::channel::<()>();
    let peer = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await?;
        let mut greeting = [0; 3];
        control.read_exact(&mut greeting).await?;
        assert_eq!(greeting, [5, 1, 0]);
        control.write_all(&[5, 0]).await?;
        let mut request = [0; 10];
        control.read_exact(&mut request).await?;
        assert_eq!(&request[..8], &[5, 3, 0, 1, 127, 0, 0, 1]);
        let relay = UdpSocket::bind("127.0.0.1:0").await?;
        let mut reply = vec![5, 0, 0, 1, 0, 0, 0, 0];
        reply.extend_from_slice(&relay.local_addr()?.port().to_be_bytes());
        control.write_all(&reply).await?;
        let mut packet = [0; 512];
        let (n, from) = relay.recv_from(&mut packet).await?;
        assert_eq!(from.port().to_be_bytes(), request[8..]);
        assert_eq!(target.port().to_be_bytes(), packet[8..10]);
        assert_eq!(&packet[10..n], b"through-gateway");
        let mut forged = packet[..n].to_vec();
        forged[2] = 1;
        forged[10] = 0;
        relay.send_to(&forged, from).await?;
        forged[2] = 0;
        forged[8] ^= 1;
        relay.send_to(&forged, from).await?;
        relay.send_to(&packet[..n], from).await?;
        let _ = done.await;
        Ok::<(), anyhow::Error>(())
    });
    let server = start_with_gateways(Some(GatewayConfig {
        udp: true,
        ..GatewayConfig::single(gateway)
    }))
    .await?;
    let handle = start_client(&server).await?;
    let addr = handle.status.borrow().socks_address.clone().unwrap();
    let mut control = TcpStream::connect(&addr).await?;
    control
        .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut reply = [0; 12];
    timeout(Duration::from_secs(4), control.read_exact(&mut reply)).await??;
    assert_eq!(&reply[..6], &[5, 0, 5, 0, 0, 1]);
    let relay = (
        Ipv4Addr::LOCALHOST,
        u16::from_be_bytes([reply[10], reply[11]]),
    );
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(b"through-gateway");
    udp.send_to(&packet, relay).await?;
    let mut data = [0; 512];
    let (n, _) = timeout(Duration::from_secs(3), udp.recv_from(&mut data)).await??;
    assert_eq!(&packet[..], &data[..n]);
    release.send(()).unwrap();
    peer.await??;
    // The TCP association closes and the SOCKS client must tear down UDP.
    assert_eq!(
        timeout(Duration::from_secs(3), control.read(&mut data)).await??,
        0
    );
    assert!(
        timeout(Duration::from_millis(100), trap.recv_from(&mut data))
            .await
            .is_err()
    );
    handle.stop().await?;
    server.server.shutdown();
    server.task.abort();
    Ok(())
}

#[tokio::test]
async fn authenticated_probe_cannot_count_failed_target_as_working_exit() -> Result<()> {
    let gateway = start_gateway(GatewayMode::Reject).await?;
    let server = start_server(Some(gateway.address)).await?;
    let options = client::ProbeOptions {
        check: Some(ExitCheck::new("https://127.0.0.1:4443/", None)?),
        ..Default::default()
    };
    let report = client::probe_transports(&server.profile, options).await?;
    assert!(report.selected.is_none());
    assert!(report.measurements[0].cold_ms.is_some());
    assert_eq!(report.measurements[0].failure, Some("exit_failed"));
    assert_eq!(gateway.requests.load(Ordering::Relaxed), 1);
    let download = client::ProbeOptions {
        download: Some(("https://127.0.0.1:4443/speed".into(), 65536)),
        ..Default::default()
    };
    let report = client::probe_transports(&server.profile, download).await?;
    assert!(report.selected.is_none());
    assert_eq!(report.measurements[0].failure, Some("download_failed"));
    assert!(report.measurements[0].download_mbps.is_none());
    assert_eq!(gateway.requests.load(Ordering::Relaxed), 2);
    server.server.shutdown();
    server.task.abort();
    gateway.task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn selective_egress_updates_new_flows_and_never_falls_back() -> Result<()> {
    let routed = start_echo().await?;
    let direct = start_echo().await?;
    let gateway = start_gateway(GatewayMode::Forward).await?;
    let policy = Arc::new(Mutex::new(Some((routed.address.port(), gateway.address))));
    let server = start_selective_server(None, Some(policy.clone())).await?;
    let handle = start_client(&server).await?;
    let socks: SocketAddr = handle
        .status
        .borrow()
        .socks_address
        .as_deref()
        .unwrap()
        .parse()?;
    for target in [routed.address, direct.address] {
        let (mut stream, status) = socks_connect(socks, target).await?;
        assert_eq!(status, 0);
        stream.write_all(b"selective").await?;
        let mut echoed = [0; 9];
        timeout(Duration::from_secs(5), stream.read_exact(&mut echoed)).await??;
        assert_eq!(&echoed, b"selective");
    }
    assert_eq!(gateway.requests.load(Ordering::Relaxed), 1);
    *policy.lock().unwrap() = None;
    let (stream, status) = socks_connect(socks, routed.address).await?;
    assert_eq!(status, 0);
    drop(stream);
    assert_eq!(
        gateway.requests.load(Ordering::Relaxed),
        1,
        "disabled rule must use direct egress"
    );
    assert_eq!(routed.accepted.load(Ordering::Relaxed), 2);

    let rejecting = start_gateway(GatewayMode::Reject).await?;
    *policy.lock().unwrap() = Some((routed.address.port(), rejecting.address));
    let (_, status) = socks_connect(socks, routed.address).await?;
    assert_ne!(status, 0);
    assert_eq!(
        routed.accepted.load(Ordering::Relaxed),
        2,
        "failed gateway must not dial directly"
    );
    let (_, status) = socks_connect(socks, direct.address).await?;
    assert_eq!(status, 0, "unmatched target remains directly reachable");
    let mut control = TcpStream::connect(socks).await?;
    control.write_all(&[5, 1, 0]).await?;
    let mut reply = [0; 2];
    control.read_exact(&mut reply).await?;
    control.write_all(&[5, 3, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    let mut response = [0; 10];
    timeout(Duration::from_secs(5), control.read_exact(&mut response)).await??;
    assert_ne!(
        response[1], 0,
        "selective policy must prevent UDP from bypassing domain routes"
    );
    handle.stop().await?;
    server.server.shutdown();
    server.task.abort();
    gateway.task.abort();
    rejecting.task.abort();
    routed.task.abort();
    direct.task.abort();
    Ok(())
}
