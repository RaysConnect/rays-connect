use anyhow::{ensure, Result};
use axum::{routing::post, Router};
use rays_network::{carrier, client, Endpoint, Profile, Transport};
use std::time::Duration;
use tokio::{net::TcpListener, time::timeout};

#[tokio::test]
async fn oversized_poll_open_response_is_rejected() -> Result<()> {
    // An ingress must not make the client buffer an unrestricted HTTP body.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let app = Router::new().route("/open", post(|| async { vec![b'x'; 1024 * 1024] }));
    let task = tokio::spawn(async move { axum::serve(listener, app).await });
    let endpoint = Endpoint {
        id: "oversized".into(),
        url: format!("http://{address}"),
        transport: Transport::HttpsPolling,
        certificate_der: None,
        ingress_token: None,
    };
    let result = timeout(Duration::from_secs(2), carrier::connect(&endpoint)).await?;
    task.abort();
    ensure!(result.is_err(), "oversized carrier open body accepted");
    Ok(())
}

#[tokio::test]
async fn dropping_client_during_measurement_releases_listener() -> Result<()> {
    // The peer accepts TCP but never answers a WebSocket handshake, keeping the
    // measurement in flight while the client owner goes away.
    let stalled = TcpListener::bind("127.0.0.1:0").await?;
    let endpoint_address = stalled.local_addr()?;
    let profile = Profile {
        secret: false,
        version: 1,
        name: "cancel measurement".into(),
        server_public_key: "11".repeat(32),
        device_private_key: "22".repeat(32),
        tunnel_token: "x".repeat(40),
        endpoints: vec![Endpoint {
            id: "stalled".into(),
            url: format!("ws://{endpoint_address}/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        }],
        manual_endpoint: None,
        policy: None,
    };
    let handle = client::start(profile, "127.0.0.1:0".parse()?).await?;
    let address = handle.status.borrow().socks_address.clone().unwrap();
    let (_pending, _) = timeout(Duration::from_secs(2), stalled.accept()).await??;
    drop(handle);
    timeout(Duration::from_secs(1), async {
        loop {
            if let Ok(listener) = TcpListener::bind(&address).await {
                drop(listener);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopping_client_closes_idle_socks_flow_and_listener() -> Result<()> {
    use anyhow::anyhow;
    use async_trait::async_trait;
    use rays_network::{crypto, AccessControl, DeviceIdentity, Server, ServerConfig};
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::Arc,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    const TOKEN: &str = "idle-flow-shutdown-device-token-0123456789";
    struct Access {
        public_key: String,
    }
    #[async_trait]
    impl AccessControl for Access {
        async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
            if token != TOKEN {
                return Err(anyhow!("invalid test token"));
            }
            Ok(DeviceIdentity {
                id: "idle-device".into(),
                public_key: self.public_key.clone(),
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

    let (device_private, device_public) = crypto::keypair()?;
    let (server_private, server_public) = crypto::keypair()?;
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(server_private)?,
            allow_private_targets: true,
            max_carriers: 8,
            max_flows: 8,
        },
        Arc::new(Access {
            public_key: device_public,
        }),
    )?;
    let ws_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let ws_address = ws_listener.local_addr()?;
    let router = server.router();
    let ws_task = tokio::spawn(async move { axum::serve(ws_listener, router).await });
    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let echo_address = echo_listener.local_addr()?;
    let echo_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    let profile = Profile {
        secret: false,
        version: 1,
        name: "idle SOCKS cancellation".into(),
        server_public_key: server_public,
        device_private_key: device_private,
        tunnel_token: TOKEN.into(),
        endpoints: vec![Endpoint {
            id: "test-ws".into(),
            url: format!("ws://{ws_address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        }],
        manual_endpoint: Some("test-ws".into()),
        policy: None,
    };
    let client = client::start(profile, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let status = client.status.clone();
    let socks_address: SocketAddr = status.borrow().socks_address.as_deref().unwrap().parse()?;
    let mut socks = TcpStream::connect(socks_address).await?;
    socks.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    socks.read_exact(&mut method).await?;
    ensure!(method == [5, 0], "SOCKS method negotiation failed");
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    request.extend_from_slice(&echo_address.port().to_be_bytes());
    socks.write_all(&request).await?;
    let mut reply = [0; 10];
    timeout(Duration::from_secs(5), socks.read_exact(&mut reply)).await??;
    ensure!(reply[1] == 0, "idle target flow did not open");

    timeout(Duration::from_secs(3), client.stop()).await??;
    let mut byte = [0; 1];
    let closed = timeout(Duration::from_secs(2), socks.read(&mut byte)).await?;
    ensure!(
        matches!(closed, Ok(0) | Err(_)),
        "SOCKS socket remained open after client stop"
    );
    timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(listener) = TcpListener::bind(socks_address).await {
                drop(listener);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    server.shutdown();
    ws_task.abort();
    echo_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_shutdown_during_pending_lease_releases_without_publishing_flow() -> Result<()> {
    use anyhow::anyhow;
    use async_trait::async_trait;
    use rays_network::{crypto, AccessControl, DeviceIdentity, Server, ServerConfig};
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::{oneshot, Notify},
    };

    const TOKEN: &str = "pending-lease-shutdown-device-token-012345";
    struct Access {
        public_key: String,
        entered: Notify,
        release_lease: tokio::sync::Mutex<Option<oneshot::Receiver<()>>>,
        released: AtomicUsize,
    }
    #[async_trait]
    impl AccessControl for Access {
        async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
            if token != TOKEN {
                return Err(anyhow!("invalid test token"));
            }
            Ok(DeviceIdentity {
                id: "pending-device".into(),
                public_key: self.public_key.clone(),
            })
        }
        async fn lease(&self, _: &str, _: &str) -> Result<()> {
            self.entered.notify_one();
            if let Some(gate) = self.release_lease.lock().await.take() {
                let _ = gate.await;
            }
            Ok(())
        }
        async fn charge(&self, _: &str, _: usize) -> Result<()> {
            Ok(())
        }
        async fn release(&self, _: &str) {
            self.released.fetch_add(1, Ordering::SeqCst);
        }
    }

    let (device_private, device_public) = crypto::keypair()?;
    let (server_private, server_public) = crypto::keypair()?;
    let (lease_tx, lease_rx) = oneshot::channel();
    let access = Arc::new(Access {
        public_key: device_public,
        entered: Notify::new(),
        release_lease: tokio::sync::Mutex::new(Some(lease_rx)),
        released: AtomicUsize::new(0),
    });
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(server_private)?,
            allow_private_targets: true,
            max_carriers: 4,
            max_flows: 1,
        },
        access.clone(),
    )?;
    let ws_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let ws_address = ws_listener.local_addr()?;
    let router = server.router();
    let ws_task = tokio::spawn(async move { axum::serve(ws_listener, router).await });
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_address = target_listener.local_addr()?;
    let profile = Profile {
        secret: false,
        version: 1,
        name: "pending lease shutdown".into(),
        server_public_key: server_public,
        device_private_key: device_private,
        tunnel_token: TOKEN.into(),
        endpoints: vec![Endpoint {
            id: "test-ws".into(),
            url: format!("ws://{ws_address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        }],
        manual_endpoint: Some("test-ws".into()),
        policy: None,
    };
    let client = client::start(profile, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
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
    socks.write_all(&[5, 1, 0, 1, 127, 0, 0, 1]).await?;
    socks
        .write_all(&target_address.port().to_be_bytes())
        .await?;

    timeout(Duration::from_secs(5), access.entered.notified()).await?;
    server.shutdown();
    // Keep AccessControl::lease in flight across the flow-map drain, then let
    // its durable mutation complete and verify create_flow performs rollback.
    let _ = lease_tx.send(());
    timeout(Duration::from_secs(3), async {
        while access.released.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    ensure!(
        access.released.load(Ordering::SeqCst) == 1,
        "lease released more than once"
    );
    ensure!(
        timeout(Duration::from_millis(100), target_listener.accept())
            .await
            .is_err(),
        "target dial occurred after shutdown"
    );
    client.stop().await?;
    ws_task.abort();
    let _ = ws_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_orders_flow_release_after_inflight_lease_refresh() -> Result<()> {
    use anyhow::anyhow;
    use async_trait::async_trait;
    use rays_network::{crypto, AccessControl, DeviceIdentity, Server, ServerConfig};
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::{oneshot, Notify},
    };

    const TOKEN: &str = "refresh-lease-shutdown-device-token-012345";
    struct Access {
        public_key: String,
        lease_calls: AtomicUsize,
        sequence: AtomicUsize,
        refresh_order: AtomicUsize,
        release_order: AtomicUsize,
        refresh_entered: Notify,
        refresh_gate: tokio::sync::Mutex<Option<oneshot::Receiver<()>>>,
    }
    #[async_trait]
    impl AccessControl for Access {
        async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
            if token != TOKEN {
                return Err(anyhow!("invalid test token"));
            }
            Ok(DeviceIdentity {
                id: "refresh-device".into(),
                public_key: self.public_key.clone(),
            })
        }
        async fn lease(&self, _: &str, _: &str) -> Result<()> {
            if self.lease_calls.fetch_add(1, Ordering::SeqCst) == 1 {
                self.refresh_entered.notify_one();
                if let Some(gate) = self.refresh_gate.lock().await.take() {
                    let _ = gate.await;
                }
                self.refresh_order.store(
                    self.sequence.fetch_add(1, Ordering::SeqCst) + 1,
                    Ordering::SeqCst,
                );
            }
            Ok(())
        }
        async fn charge(&self, _: &str, _: usize) -> Result<()> {
            Ok(())
        }
        async fn release(&self, _: &str) {
            self.release_order.store(
                self.sequence.fetch_add(1, Ordering::SeqCst) + 1,
                Ordering::SeqCst,
            );
        }
    }

    let (device_private, device_public) = crypto::keypair()?;
    let (server_private, server_public) = crypto::keypair()?;
    let (refresh_tx, refresh_rx) = oneshot::channel();
    let access = Arc::new(Access {
        public_key: device_public,
        lease_calls: AtomicUsize::new(0),
        sequence: AtomicUsize::new(0),
        refresh_order: AtomicUsize::new(0),
        release_order: AtomicUsize::new(0),
        refresh_entered: Notify::new(),
        refresh_gate: tokio::sync::Mutex::new(Some(refresh_rx)),
    });
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(server_private)?,
            allow_private_targets: true,
            max_carriers: 4,
            max_flows: 1,
        },
        access.clone(),
    )?;
    let ws_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let ws_address = ws_listener.local_addr()?;
    let router = server.router();
    let ws_task = tokio::spawn(async move { axum::serve(ws_listener, router).await });
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_address = target_listener.local_addr()?;
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target_listener.accept().await?;
        tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
        anyhow::Ok(())
    });
    let profile = Profile {
        secret: false,
        version: 1,
        name: "refresh lease shutdown".into(),
        server_public_key: server_public,
        device_private_key: device_private,
        tunnel_token: TOKEN.into(),
        endpoints: vec![Endpoint {
            id: "test-ws".into(),
            url: format!("ws://{ws_address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        }],
        manual_endpoint: Some("test-ws".into()),
        policy: None,
    };
    let client = client::start(profile, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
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
    socks.write_all(&[5, 1, 0, 1, 127, 0, 0, 1]).await?;
    socks
        .write_all(&target_address.port().to_be_bytes())
        .await?;

    timeout(Duration::from_secs(5), access.refresh_entered.notified()).await?;
    server.shutdown();
    // Shutdown must wait for this in-flight durable lease refresh before it
    // releases the flow, or this late refresh can recreate an unowned lease.
    tokio::task::yield_now().await;
    ensure!(
        access.release_order.load(Ordering::SeqCst) == 0,
        "lease released while refresh remained in flight"
    );
    let _ = refresh_tx.send(());
    timeout(Duration::from_secs(3), async {
        while access.release_order.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    ensure!(
        access.release_order.load(Ordering::SeqCst) > access.refresh_order.load(Ordering::SeqCst),
        "flow lease was released before the refresh completed"
    );
    client.stop().await?;
    ws_task.abort();
    let _ = ws_task.await;
    target_task.abort();
    let _ = target_task.await;
    Ok(())
}
