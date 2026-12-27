use rays_network::{
    client::{start_with_routing, ClientHandle},
    BypassRule, Endpoint, Profile, RoutingRules, Transport,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{timeout, Duration},
};

fn profile() -> Profile {
    Profile {
        secret: false,
        version: 1,
        name: "routing fixture".into(),
        server_public_key: hex::encode([1; 32]),
        device_private_key: hex::encode([2; 32]),
        tunnel_token: "x".repeat(64),
        endpoints: vec![Endpoint {
            id: "unreachable".into(),
            url: "ws://127.0.0.1:1/transport/v1/ws".into(),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        }],
        manual_endpoint: Some("unreachable".into()),
        policy: None,
    }
}

async fn start_client(rules: RoutingRules) -> ClientHandle {
    start_with_routing(profile(), "127.0.0.1:0".parse().unwrap(), rules)
        .await
        .unwrap()
}

async fn open_socks(handle: &ClientHandle) -> TcpStream {
    let address: SocketAddr = handle
        .status
        .borrow()
        .socks_address
        .as_deref()
        .unwrap()
        .parse()
        .unwrap();
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    stream
}

async fn start_tcp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0; 2048];
                loop {
                    let Ok(size) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if size == 0 {
                        return;
                    }
                    if stream.write_all(&buffer[..size]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (address, task)
}

#[tokio::test]
async fn matched_tcp_ip_bypasses_unreachable_tunnel() {
    let (echo_address, echo_task) = start_tcp_echo().await;
    let handle = start_client(RoutingRules {
        bypass: vec![BypassRule::Cidr {
            network: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
            prefix: 8,
        }],
    })
    .await;
    let mut socks = open_socks(&handle).await;
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    request.extend_from_slice(&echo_address.port().to_be_bytes());
    socks.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    timeout(Duration::from_secs(3), socks.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply[1], 0, "matched direct route should connect locally");

    let payload = b"direct traffic never needs the tunnel";
    socks.write_all(payload).await.unwrap();
    let mut echoed = vec![0; payload.len()];
    timeout(Duration::from_secs(3), socks.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    drop(socks);
    handle.stop().await.unwrap();
    echo_task.abort();
}

#[tokio::test]
async fn matched_domain_bypass_resolves_and_connects_on_the_client_device() {
    let (echo_address, echo_task) = start_tcp_echo().await;
    let handle = start_client(RoutingRules {
        bypass: vec![BypassRule::DomainExact {
            domain: "localhost".into(),
        }],
    })
    .await;
    let mut socks = open_socks(&handle).await;
    let host = b"LOCALHOST";
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host);
    request.extend_from_slice(&echo_address.port().to_be_bytes());
    socks.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    timeout(Duration::from_secs(3), socks.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply[1], 0, "matched domain should connect directly");

    let payload = b"explicit domain bypass";
    socks.write_all(payload).await.unwrap();
    let mut echoed = vec![0; payload.len()];
    timeout(Duration::from_secs(3), socks.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    drop(socks);
    handle.stop().await.unwrap();
    echo_task.abort();
}

#[tokio::test]
async fn direct_udp_association_works_without_opening_a_tunnel_session() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_address = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0; 2048];
        while let Ok((size, peer)) = echo.recv_from(&mut buffer).await {
            let _ = echo.send_to(&buffer[..size], peer).await;
        }
    });
    let handle = start_client(RoutingRules {
        bypass: vec![BypassRule::Cidr {
            network: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
            prefix: 8,
        }],
    })
    .await;
    let mut control = open_socks(&handle).await;
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut associate = [0; 10];
    timeout(Duration::from_secs(3), control.read_exact(&mut associate))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(associate[1], 0);
    let relay = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(
            associate[4],
            associate[5],
            associate[6],
            associate[7],
        )),
        u16::from_be_bytes([associate[8], associate[9]]),
    );

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let payload = b"direct udp bypass";
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    packet.extend_from_slice(&echo_address.port().to_be_bytes());
    packet.extend_from_slice(payload);
    client.send_to(&packet, relay).await.unwrap();
    let mut response = [0; 2048];
    let size = timeout(Duration::from_secs(3), client.recv_from(&mut response))
        .await
        .unwrap()
        .unwrap()
        .0;
    assert!(size >= 10);
    assert_eq!(&response[..3], &[0, 0, 0]);
    assert_eq!(response[3], 1);
    assert_eq!(&response[4..8], &Ipv4Addr::LOCALHOST.octets());
    assert_eq!(
        u16::from_be_bytes([response[8], response[9]]),
        echo_address.port()
    );
    assert_eq!(&response[10..size], payload);

    drop(control);
    handle.stop().await.unwrap();
    echo_task.abort();
}

#[tokio::test]
async fn direct_udp_ipv6_uses_family_specific_egress_socket() {
    let echo = match UdpSocket::bind("[::1]:0").await {
        Ok(socket) => socket,
        Err(_) => return, // Some CI hosts disable IPv6 loopback.
    };
    let echo_address = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0; 2048];
        while let Ok((size, peer)) = echo.recv_from(&mut buffer).await {
            let _ = echo.send_to(&buffer[..size], peer).await;
        }
    });
    let handle = start_client(RoutingRules {
        bypass: vec![BypassRule::Cidr {
            network: IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            prefix: 128,
        }],
    })
    .await;
    let mut control = open_socks(&handle).await;
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut associate = [0; 10];
    timeout(Duration::from_secs(3), control.read_exact(&mut associate))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(associate[1], 0);
    let relay = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(
            associate[4],
            associate[5],
            associate[6],
            associate[7],
        )),
        u16::from_be_bytes([associate[8], associate[9]]),
    );

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let payload = b"direct ipv6 udp bypass";
    let mut packet = vec![0, 0, 0, 4];
    packet.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
    packet.extend_from_slice(&echo_address.port().to_be_bytes());
    packet.extend_from_slice(payload);
    client.send_to(&packet, relay).await.unwrap();
    let mut response = [0; 2048];
    let size = timeout(Duration::from_secs(3), client.recv_from(&mut response))
        .await
        .unwrap()
        .unwrap()
        .0;
    assert_eq!(&response[..3], &[0, 0, 0]);
    assert_eq!(response[3], 4);
    assert_eq!(&response[4..20], &std::net::Ipv6Addr::LOCALHOST.octets());
    assert_eq!(
        u16::from_be_bytes([response[20], response[21]]),
        echo_address.port()
    );
    assert_eq!(&response[22..size], payload);

    drop(control);
    handle.stop().await.unwrap();
    echo_task.abort();
}

#[tokio::test]
async fn unmatched_udp_never_falls_back_direct_when_tunnel_is_down() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_address = echo.local_addr().unwrap();
    let handle = start_client(RoutingRules {
        bypass: vec![BypassRule::DomainExact {
            domain: "only-this-name.example".into(),
        }],
    })
    .await;
    let mut control = open_socks(&handle).await;
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut associate = [0; 10];
    timeout(Duration::from_secs(3), control.read_exact(&mut associate))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(associate[1], 0);
    let relay = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(
            associate[4],
            associate[5],
            associate[6],
            associate[7],
        )),
        u16::from_be_bytes([associate[8], associate[9]]),
    );
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    packet.extend_from_slice(&echo_address.port().to_be_bytes());
    packet.extend_from_slice(b"must stay tunneled");
    client.send_to(&packet, relay).await.unwrap();

    let mut received = [0; 2048];
    assert!(
        timeout(Duration::from_millis(300), echo.recv_from(&mut received))
            .await
            .is_err()
    );
    let mut control_eof = [0; 1];
    assert_eq!(
        timeout(Duration::from_secs(3), control.read(&mut control_eof))
            .await
            .unwrap()
            .unwrap(),
        0,
        "failed tunnel must close the association, not retry direct"
    );

    handle.stop().await.unwrap();
}

#[tokio::test]
async fn unmatched_target_does_not_fall_back_to_direct_when_tunnel_is_down() {
    let (echo_address, echo_task) = start_tcp_echo().await;
    let handle = start_client(RoutingRules {
        bypass: vec![BypassRule::DomainExact {
            domain: "only-this-name.example".into(),
        }],
    })
    .await;
    let mut socks = open_socks(&handle).await;
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    request.extend_from_slice(&echo_address.port().to_be_bytes());
    socks.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    timeout(Duration::from_secs(5), socks.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(reply[1], 0, "unmatched route must attempt tunnel and fail");

    drop(socks);
    handle.stop().await.unwrap();
    echo_task.abort();
}
