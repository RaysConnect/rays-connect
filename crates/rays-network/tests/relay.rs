use anyhow::{anyhow, Result};
use async_trait::async_trait;
use rays_network::server::DeviceIdentity;
use rays_network::{
    client::start,
    crypto,
    relay::{Config, Relay},
    AccessControl, Endpoint, Profile, Server, ServerConfig, Transport,
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const TOKEN: &str = "relay-ingress-token-for-tests-0123456789";
const DEVICE_TOKEN: &str = "device-token-for-relay-integration-tests-012345";
struct Access {
    pubkey: String,
}
#[async_trait]
impl AccessControl for Access {
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
        if token != DEVICE_TOKEN {
            return Err(anyhow!("invalid device token"));
        }
        Ok(DeviceIdentity {
            id: "device".into(),
            public_key: self.pubkey.clone(),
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
struct Running {
    url: String,
    task: JoinHandle<()>,
}
async fn listen(router: axum::Router) -> Result<Running> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    Ok(Running {
        url: format!("http://{addr}"),
        task: tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        }),
    })
}
fn endpoint(url: String, token: Option<&str>) -> Endpoint {
    Endpoint {
        id: "relay".into(),
        url,
        transport: Transport::Websocket,
        certificate_der: None,
        ingress_token: token.map(str::to_owned),
    }
}
async fn start_relay(upstream: Endpoint) -> Result<(Relay, Running)> {
    let mut upstream = upstream;
    if upstream.url.starts_with("http://") {
        upstream.url.replace_range(..4, "ws");
    }
    let relay = Relay::new(Config {
        upstream,
        ingress_token: TOKEN.into(),
    })?;
    let running = listen(relay.router()).await?;
    Ok((relay, running))
}
async fn echo_server() -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    Ok((addr, task))
}
async fn verify_tunnel(profile: Profile, target: SocketAddr) -> Result<()> {
    let handle = start(profile, "127.0.0.1:0".parse()?).await?;
    let addr: SocketAddr = handle
        .status
        .borrow()
        .socks_address
        .as_deref()
        .unwrap()
        .parse()?;
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    stream.read_exact(&mut method).await?;
    anyhow::ensure!(method == [5, 0]);
    let ip = match target.ip() {
        std::net::IpAddr::V4(ip) => ip,
        _ => unreachable!(),
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0; 10];
    timeout(Duration::from_secs(5), stream.read_exact(&mut reply)).await??;
    anyhow::ensure!(reply[1] == 0, "SOCKS connect failed code {}", reply[1]);
    stream.write_all(b"opaque-record-forwarding").await?;
    let mut echoed = [0; 24];
    timeout(Duration::from_secs(5), stream.read_exact(&mut echoed)).await??;
    anyhow::ensure!(&echoed == b"opaque-record-forwarding");
    handle.stop().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_and_two_relay_chains_forward_authenticated_noise() -> Result<()> {
    let (private, public) = crypto::keypair()?;
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(&private)?,
            allow_private_targets: true,
            max_carriers: 64,
            max_flows: 64,
        },
        Arc::new(Access {
            pubkey: public.clone(),
        }),
    )?;
    let exit = listen(server.router()).await?;
    let (_second, second_http) = start_relay(endpoint(
        format!("{}{}", exit.url, "/transport/v1/ws"),
        None,
    ))
    .await?;
    let (_first, first_http) = start_relay(endpoint(
        format!("{}{}", second_http.url, "/transport/v1/ws"),
        Some(TOKEN),
    ))
    .await?;
    let (target, echo_task) = echo_server().await?;
    for ingress in [&second_http, &first_http] {
        let url = format!("ws{}{}", &ingress.url[4..], "/transport/v1/ws");
        let profile = Profile {
            secret: false,
            version: 1,
            name: "relay chain".into(),
            server_public_key: public.clone(),
            device_private_key: private.clone(),
            tunnel_token: DEVICE_TOKEN.into(),
            endpoints: vec![endpoint(url, Some(TOKEN))],
            manual_endpoint: None,
            policy: None,
        };
        verify_tunnel(profile, target).await?;
    }
    let wrong_private = crypto::keypair()?.0;
    let wrong_profile = Profile {
        secret: false,
        version: 1,
        name: "wrong exit key".into(),
        server_public_key: public.clone(),
        device_private_key: wrong_private,
        tunnel_token: DEVICE_TOKEN.into(),
        endpoints: vec![endpoint(
            format!("ws{}{}", &first_http.url[4..], "/transport/v1/ws"),
            Some(TOKEN),
        )],
        manual_endpoint: None,
        policy: None,
    };
    anyhow::ensure!(
        verify_tunnel(wrong_profile, target).await.is_err(),
        "wrong exit key unexpectedly authenticated"
    );
    server.shutdown();
    first_http.task.abort();
    second_http.task.abort();
    exit.task.abort();
    echo_task.abort();
    Ok(())
}

#[tokio::test]
async fn ingress_rejects_wrong_bearer_and_excessive_hops() -> Result<()> {
    let (_relay, running) = start_relay(endpoint("ws://127.0.0.1:9".into(), None)).await?;
    let url = format!("ws{}{}", &running.url[4..], "/transport/v1/ws");
    let mut bad = url.as_str().into_client_request()?;
    bad.headers_mut()
        .insert("authorization", "Bearer incorrect".parse()?);
    let error = tokio_tungstenite::connect_async(bad).await.unwrap_err();
    anyhow::ensure!(
        error.to_string().contains("401"),
        "wrong bearer was not rejected: {error}"
    );
    let mut too_many = url.as_str().into_client_request()?;
    too_many
        .headers_mut()
        .insert("authorization", format!("Bearer {TOKEN}").parse()?);
    too_many
        .headers_mut()
        .insert("x-rays-hop-count", "8".parse()?);
    let error = tokio_tungstenite::connect_async(too_many)
        .await
        .unwrap_err();
    anyhow::ensure!(
        error.to_string().contains("400"),
        "excessive hop count was not rejected: {error}"
    );
    running.task.abort();
    Ok(())
}

async fn hold_upstream(upgrade: axum::extract::WebSocketUpgrade) -> axum::response::Response {
    upgrade.on_upgrade(|_socket| async { std::future::pending::<()>().await })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downstream_cancel_releases_relay_capacity() -> Result<()> {
    let held =
        listen(axum::Router::new().route("/transport/v1/ws", axum::routing::get(hold_upstream)))
            .await?;
    let (_relay, running) = start_relay(endpoint(
        format!("ws{}{}", &held.url[4..], "/transport/v1/ws"),
        None,
    ))
    .await?;
    let url = format!("ws{}{}", &running.url[4..], "/transport/v1/ws");
    let mut sockets = Vec::new();
    for _ in 0..64 {
        let mut request = url.as_str().into_client_request()?;
        request
            .headers_mut()
            .insert("authorization", format!("Bearer {TOKEN}").parse()?);
        let (socket, _) = tokio_tungstenite::connect_async(request).await?;
        sockets.push(socket);
    }
    let mut full = url.as_str().into_client_request()?;
    full.headers_mut()
        .insert("authorization", format!("Bearer {TOKEN}").parse()?);
    let error = tokio_tungstenite::connect_async(full).await.unwrap_err();
    anyhow::ensure!(
        error.to_string().contains("503"),
        "full relay did not refuse capacity: {error}"
    );
    drop(sockets.swap_remove(0));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut retry = url.as_str().into_client_request()?;
    retry
        .headers_mut()
        .insert("authorization", format!("Bearer {TOKEN}").parse()?);
    let (socket, _) = tokio_tungstenite::connect_async(retry).await?;
    drop(socket);
    drop(sockets);
    running.task.abort();
    held.task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn websocket_relay_forwards_over_every_implemented_upstream_carrier() -> Result<()> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rays_network::{quic, tls};
    use rcgen::{CertificateParams, KeyPair, SanType};
    use std::net::{IpAddr, SocketAddr, UdpSocket};
    use tokio_util::sync::CancellationToken;

    let (private, public) = crypto::keypair()?;
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(&private)?,
            allow_private_targets: true,
            max_carriers: 64,
            max_flows: 64,
        },
        Arc::new(Access {
            pubkey: public.clone(),
        }),
    )?;
    let exit_http = listen(server.router()).await?;
    let mut certificate_params = CertificateParams::new(vec!["localhost".into()])?;
    certificate_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let certificate_key = KeyPair::generate()?;
    let certificate = certificate_params.self_signed(&certificate_key)?;
    let certificate_der = certificate.der().to_vec();
    let certificate_pin = STANDARD.encode(&certificate_der);
    let private_key_der = certificate_key.serialize_der();
    let tls_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let tls_address = tls_listener.local_addr()?;
    let tls_cancel = CancellationToken::new();
    let tls_task = {
        let server = server.clone();
        let cancel = tls_cancel.clone();
        let cert = certificate_der.clone();
        let key = private_key_der.clone();
        tokio::spawn(async move { tls::serve(tls_listener, server, cert, key, cancel).await })
    };
    let quic_listener = quic::Listener::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        certificate_der.clone(),
        private_key_der.clone(),
    )?;
    let quic_address = quic_listener.address()?;
    let quic_cancel = CancellationToken::new();
    let quic_task = {
        let server = server.clone();
        let cancel = quic_cancel.clone();
        tokio::spawn(async move { quic_listener.run(server, cancel).await })
    };

    let upstreams = [
        endpoint(format!("{}{}", exit_http.url, "/transport/v1/ws"), None),
        Endpoint {
            id: "polling-exit".into(),
            url: format!("{}{}", exit_http.url, "/transport/v1/poll"),
            transport: Transport::HttpsPolling,
            certificate_der: None,
            ingress_token: None,
        },
        Endpoint {
            id: "tls-exit".into(),
            url: format!("tls://localhost:{}", tls_address.port()),
            transport: Transport::Tls,
            certificate_der: Some(certificate_pin.clone()),
            ingress_token: None,
        },
        Endpoint {
            id: "quic-exit".into(),
            url: format!("quic://localhost:{}", quic_address.port()),
            transport: Transport::Quic,
            certificate_der: Some(certificate_pin),
            ingress_token: None,
        },
    ];
    let (target, echo_task) = echo_server().await?;
    let mut relay_tasks = Vec::new();
    let mut relays = Vec::new();
    for (index, upstream) in upstreams.into_iter().enumerate() {
        let relay = Relay::new(Config {
            upstream,
            ingress_token: format!("{TOKEN}-{index:04}-independent-ingress-secret"),
        })?;
        let ingress = listen(relay.router()).await?;
        let relay_endpoint = Endpoint {
            id: format!("relay-{index}"),
            url: format!("ws{}{}", &ingress.url[4..], "/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: Some(format!("{TOKEN}-{index:04}-independent-ingress-secret")),
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: format!("mixed carrier relay {index}"),
            server_public_key: public.clone(),
            device_private_key: private.clone(),
            tunnel_token: DEVICE_TOKEN.into(),
            endpoints: vec![relay_endpoint],
            manual_endpoint: None,
            policy: None,
        };
        verify_tunnel(profile, target).await?;
        // The egress must still enforce the configured Noise exit identity.
        let (_, wrong_private) = crypto::keypair()?;
        let wrong_profile = Profile {
            secret: false,
            version: 1,
            name: format!("wrong exit key {index}"),
            server_public_key: wrong_private,
            device_private_key: private.clone(),
            tunnel_token: DEVICE_TOKEN.into(),
            endpoints: vec![Endpoint {
                id: format!("relay-{index}"),
                url: format!("ws{}{}", &ingress.url[4..], "/transport/v1/ws"),
                transport: Transport::Websocket,
                certificate_der: None,
                ingress_token: Some(format!("{TOKEN}-{index:04}-independent-ingress-secret")),
            }],
            manual_endpoint: None,
            policy: None,
        };
        anyhow::ensure!(
            verify_tunnel(wrong_profile, target).await.is_err(),
            "wrong exit Noise key was accepted over carrier {index}"
        );
        relay.shutdown();
        relay_tasks.push(ingress.task);
        relays.push(relay);
    }
    for relay in &relays {
        relay.shutdown();
    }
    for task in relay_tasks {
        task.abort();
    }
    server.shutdown();
    tls_cancel.cancel();
    quic_cancel.cancel();
    timeout(Duration::from_secs(5), tls_task).await???;
    timeout(Duration::from_secs(5), quic_task).await???;
    exit_http.task.abort();
    echo_task.abort();
    let tls_rebound = TcpListener::bind(tls_address).await?;
    drop(tls_rebound);
    let quic_rebound = UdpSocket::bind(quic_address)?;
    drop(quic_rebound);
    Ok(())
}
