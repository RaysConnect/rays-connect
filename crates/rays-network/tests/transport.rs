use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use rays_network::wire::Frame;
use rays_network::{
    carrier::{self, Link, MAX_RECORD},
    crypto::{self, Cipher},
    AccessControl, Endpoint, Profile, Server, ServerConfig, Transport,
};
use rays_network::{client::start, server::DeviceIdentity};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "integration-test-token-0123456789";

#[tokio::test]
async fn cold_streaming_probe_allows_slow_but_working_handshake() -> Result<()> {
    let (server, private, public, _) = start_server().await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let base = format!("http://{}", listener.local_addr()?);
    let destination = server.base.trim_start_matches("http://").to_owned();
    let relay = tokio::spawn(async move {
        let (mut downstream, _) = listener.accept().await?;
        tokio::time::sleep(Duration::from_millis(3500)).await;
        let mut upstream = TcpStream::connect(destination).await?;
        let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
        Result::<()>::Ok(())
    });
    let p = profile(&private, &public, &base, Transport::Websocket);
    let latency = rays_network::client::probe_profile(&p).await?;
    anyhow::ensure!(latency >= Duration::from_millis(3500));
    relay.abort();
    server.stop().await;
    Ok(())
}

// Regression coverage for the transport audit findings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_resume_at_full_download_window_makes_progress() -> Result<()> {
    let (server, private, public, _) = start_server().await?;
    let good = profile(&private, &public, &server.base, Transport::Websocket);
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = target.local_addr()?;
    let budget = rays_network::wire::REPLAY_BUDGET;
    let writer = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await?;
        stream.write_all(&vec![0x5a; budget + 1024]).await?;
        stream.shutdown().await?;
        Result::<()>::Ok(())
    });
    let mut first = manual_session(
        &good.endpoints[0],
        &private,
        &public,
        Frame::Open {
            host: address.ip().to_string(),
            port: address.port(),
        },
    )
    .await?;
    let mut received = 0;
    // Target TCP reads need not align to CHUNK. A full replay window may have
    // less than CHUNK free, rather than containing exactly REPLAY_BUDGET bytes.
    loop {
        match timeout(Duration::from_millis(250), receive_frame(&mut first)).await {
            Err(_) => break,
            Ok(Err(error)) => return Err(error.context("filling replay window")),
            Ok(Ok(Frame::Data { offset, bytes })) => {
                anyhow::ensure!(offset == received as u64, "offset gap");
                received += bytes.len();
            }
            Ok(Ok(Frame::Ping)) => send_frame(&mut first, &Frame::Pong).await?,
            _ => {}
        }
    }
    anyhow::ensure!(
        received > budget - rays_network::wire::CHUNK && received <= budget,
        "replay window was not full: {received}"
    );
    let (id, secret) = (first.id.clone(), first.secret.clone());
    drop(first);
    let mut resumed = manual_session(
        &good.endpoints[0],
        &private,
        &public,
        Frame::Resume {
            id,
            secret,
            received: received as u64,
        },
    )
    .await?;
    let result = timeout(Duration::from_secs(2), async {
        loop {
            match receive_frame(&mut resumed).await? {
                Frame::Data { offset, bytes } => {
                    anyhow::ensure!(
                        offset == received as u64 && bytes.iter().all(|b| *b == 0x5a),
                        "resume data mismatch"
                    );
                    received += bytes.len();
                    if received == budget + 1024 {
                        return Ok::<_, anyhow::Error>(());
                    }
                    anyhow::ensure!(received < budget + 1024, "excess resumed bytes");
                }
                Frame::Ping => send_frame(&mut resumed, &Frame::Pong).await?,
                _ => {}
            }
        }
    })
    .await;
    drop(resumed);
    writer.await??;
    server.stop().await;
    result.context("download stalled after Resume acknowledged the full replay window")??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_silent_websocket_peer_triggers_reconnect() -> Result<()> {
    use std::sync::atomic::AtomicBool;
    let (server, private, public, _) = start_server().await?;
    let (echo, echo_cancel, echo_task) = start_echo().await?;
    let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let proxy_address = proxy.local_addr()?;
    let origin: SocketAddr = server.base.trim_start_matches("http://").parse()?;
    let muted = Arc::new(AtomicBool::new(false));
    let connections = Arc::new(AtomicUsize::new(0));
    let proxy_muted = muted.clone();
    let proxy_connections = connections.clone();
    let proxy_task = tokio::spawn(async move {
        while let Ok((downstream, _)) = proxy.accept().await {
            proxy_connections.fetch_add(1, Ordering::SeqCst);
            let muted = proxy_muted.clone();
            tokio::spawn(async move {
                let upstream = TcpStream::connect(origin).await?;
                let (mut dr, mut dw) = downstream.into_split();
                let (mut ur, mut uw) = upstream.into_split();
                let forward = tokio::io::copy(&mut dr, &mut uw);
                let receive = async {
                    let mut bytes = [0u8; 32768];
                    loop {
                        let n = ur.read(&mut bytes).await?;
                        if n == 0 {
                            break;
                        }
                        if !muted.load(Ordering::SeqCst) {
                            dw.write_all(&bytes[..n]).await?;
                        }
                    }
                    Ok::<_, std::io::Error>(())
                };
                tokio::select! { _ = forward => {}, _ = receive => {} }
                Ok::<_, anyhow::Error>(())
            });
        }
    });
    let mut pinned = profile(
        &private,
        &public,
        &format!("http://{proxy_address}"),
        Transport::Websocket,
    );
    // Exclude the independent 30-second endpoint probes from reconnect counts.
    pinned.manual_endpoint = Some("local".into());
    let client = start(pinned, "127.0.0.1:0".parse()?).await?;
    let address = client
        .status
        .borrow()
        .socks_address
        .as_ref()
        .unwrap()
        .parse()?;
    let mut socket = socks_connect(address, echo).await?;
    socket.write_all(b"alive").await?;
    let mut reply = [0; 5];
    timeout(Duration::from_secs(5), socket.read_exact(&mut reply)).await??;
    anyhow::ensure!(&reply == b"alive", "control transfer failed");
    let initial = connections.load(Ordering::SeqCst);
    muted.store(true, Ordering::SeqCst);
    // Recovery can first reuse a multiplexed carrier while its independent
    // inactivity watchdog is pending. Count the flow recovery transition, not
    // new TCP connections: a new logical stream need not open a new socket.
    let mut status = client.status.clone();
    let recovery_started = timeout(Duration::from_secs(38), async {
        loop {
            if status.borrow_and_update().state == "reconnecting" {
                break;
            }
            status.changed().await?;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await;
    let attempts = connections.load(Ordering::SeqCst) - initial;
    eprintln!(
        "Downstream silence: new carrier attempts={attempts}, status={}",
        client.status.borrow().state
    );
    muted.store(false, Ordering::SeqCst);
    socket.write_all(b"recovered").await?;
    let mut recovered = [0; 9];
    let recovery = timeout(Duration::from_secs(12), socket.read_exact(&mut recovered)).await;
    drop(socket);
    client.stop().await?;
    proxy_task.abort();
    echo_cancel.cancel();
    let _ = echo_task.await;
    server.stop().await;
    recovery_started
        .context("35-second receive deadline was repeatedly canceled by heartbeat ticks")??;
    recovery.context("original TCP flow did not recover after silence ended")??;
    anyhow::ensure!(&recovered == b"recovered", "recovered flow corrupted bytes");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bulk_transfer_resumes_after_midstream_carrier_disconnect() -> Result<()> {
    let (server, private, public, access) = start_server().await?;
    let (echo, echo_cancel, echo_task) = start_echo().await?;
    let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = proxy.local_addr()?;
    let origin: SocketAddr = server.base.trim_start_matches("http://").parse()?;
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = connections.clone();
    let proxy_task = tokio::spawn(async move {
        while let Ok((downstream, _)) = proxy.accept().await {
            let first = counter.fetch_add(1, Ordering::SeqCst) == 0;
            tokio::spawn(async move {
                let upstream = TcpStream::connect(origin).await?;
                let (mut dr, mut dw) = downstream.into_split();
                let (mut ur, mut uw) = upstream.into_split();
                let upload = tokio::io::copy(&mut dr, &mut uw);
                let download = async {
                    let mut bytes = [0u8; 4096];
                    let mut forwarded = 0;
                    loop {
                        let n = ur.read(&mut bytes).await?;
                        if n == 0 {
                            break;
                        }
                        dw.write_all(&bytes[..n]).await?;
                        forwarded += n;
                        if first && forwarded >= 128 * 1024 {
                            break;
                        }
                    }
                    Ok::<_, std::io::Error>(())
                };
                tokio::select! { _ = upload => {}, _ = download => {} }
                Ok::<_, anyhow::Error>(())
            });
        }
    });
    let mut pinned = profile(
        &private,
        &public,
        &format!("http://{address}"),
        Transport::Websocket,
    );
    pinned.manual_endpoint = Some("local".into());
    let client = start(pinned, "127.0.0.1:0".parse()?).await?;
    let socks = client
        .status
        .borrow()
        .socks_address
        .as_ref()
        .unwrap()
        .parse()?;
    let socket = socks_connect(socks, echo).await?;
    let (mut read, mut write) = socket.into_split();
    let payload: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let transfer = timeout(Duration::from_secs(15), async {
        let upload = async {
            write.write_all(&payload).await?;
            write.shutdown().await
        };
        let download = async {
            let mut received = vec![0; payload.len()];
            read.read_exact(&mut received).await?;
            anyhow::ensure!(received == payload, "resumed bulk payload mismatch");
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(
            async { upload.await.map_err(anyhow::Error::from) },
            download
        )?;
        Ok::<_, anyhow::Error>(())
    })
    .await;
    client.stop().await?;
    proxy_task.abort();
    echo_cancel.cancel();
    let _ = echo_task.await;
    server.stop().await;
    transfer.context("bulk replay stalled after carrier disconnect")??;
    anyhow::ensure!(
        connections.load(Ordering::SeqCst) >= 2,
        "test did not reconnect"
    );
    anyhow::ensure!(
        access.charged.load(Ordering::SeqCst) == payload.len() * 2,
        "replay changed byte accounting"
    );
    Ok(())
}

struct TestAccess {
    public_key: String,
    charged: AtomicUsize,
}
#[async_trait]
impl AccessControl for TestAccess {
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
        if token != TOKEN {
            return Err(anyhow!("bad token"));
        }
        Ok(DeviceIdentity {
            id: "test-device".into(),
            public_key: self.public_key.clone(),
        })
    }
    async fn lease(&self, _device: &str, _id: &str) -> Result<()> {
        Ok(())
    }
    async fn charge(&self, _device: &str, bytes: usize) -> Result<()> {
        self.charged.fetch_add(bytes, Ordering::Relaxed);
        Ok(())
    }
    async fn release(&self, _id: &str) {}
}

struct TestServer {
    server: Server,
    base: String,
    task: JoinHandle<()>,
}
impl TestServer {
    async fn stop(self) {
        self.server.shutdown();
        self.task.abort();
        let _ = self.task.await;
    }
}

async fn start_server() -> Result<(TestServer, String, String, Arc<TestAccess>)> {
    start_server_with_limits(64, 64).await
}
async fn start_server_with_limits(
    max_carriers: usize,
    max_flows: usize,
) -> Result<(TestServer, String, String, Arc<TestAccess>)> {
    let (private_key, public_key) = crypto::keypair()?;
    let access = Arc::new(TestAccess {
        public_key: public_key.clone(),
        charged: AtomicUsize::new(0),
    });
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(&private_key)?,
            allow_private_targets: true,
            max_carriers,
            max_flows,
        },
        access.clone(),
    )?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let serving = server.clone();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, serving.router()).await;
    });
    Ok((
        TestServer {
            server,
            base: format!("http://{address}"),
            task,
        },
        private_key,
        public_key,
        access,
    ))
}

async fn start_echo() -> Result<(SocketAddr, CancellationToken, JoinHandle<()>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = c.cancelled() => break,
                accepted = listener.accept() => if let Ok((mut stream, _)) = accepted {
                    tokio::spawn(async move { let (mut r, mut w) = stream.split(); let _ = tokio::io::copy(&mut r, &mut w).await; });
                } else { break }
            }
        }
    });
    Ok((address, cancel, task))
}

fn profile(private_key: &str, public_key: &str, base: &str, transport: Transport) -> Profile {
    let url = match transport {
        Transport::Websocket => format!("ws{}", &base[4..]) + "/transport/v1/ws",
        Transport::HttpsPolling => format!("{base}/transport/v1/poll"),
        _ => {
            unreachable!("native carriers use dedicated integration tests")
        }
    };
    Profile {
        secret: false,
        version: 1,
        name: "transport integration".into(),
        server_public_key: public_key.into(),
        device_private_key: private_key.into(),
        tunnel_token: TOKEN.into(),
        endpoints: vec![Endpoint {
            id: "local".into(),
            url,
            transport,
            certificate_der: None,
            ingress_token: None,
        }],
        manual_endpoint: None,
        policy: None,
    }
}

async fn socks_connect(address: SocketAddr, target: SocketAddr) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    stream.read_exact(&mut method).await?;
    anyhow::ensure!(method == [5, 0], "SOCKS auth negotiation failed");
    let ip = match target.ip() {
        IpAddr::V4(ip) => ip,
        _ => unreachable!(),
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0; 10];
    timeout(Duration::from_secs(10), stream.read_exact(&mut reply)).await??;
    anyhow::ensure!(reply[1] == 0, "SOCKS CONNECT failed with code {}", reply[1]);
    Ok(stream)
}

// Media transfers must make progress in both directions beyond every bounded
// carrier queue and the replay window, without waiting for reconnect recovery.
#[tokio::test]
async fn websocket_bulk_bidirectional_transfer_does_not_stall() -> Result<()> {
    let (server, private, public, access) = start_server().await?;
    let (echo, cancel, task) = start_echo().await?;
    let client = start(
        profile(&private, &public, &server.base, Transport::Websocket),
        "127.0.0.1:0".parse()?,
    )
    .await?;
    let address = client
        .status
        .borrow()
        .socks_address
        .as_ref()
        .unwrap()
        .parse()?;
    let socket = socks_connect(address, echo).await?;
    let payload: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let (mut read, mut write) = socket.into_split();
    let begin = std::time::Instant::now();
    let downloaded = AtomicUsize::new(0);
    let transfer = timeout(Duration::from_secs(15), async {
        let upload = async {
            write.write_all(&payload).await?;
            write.shutdown().await
        };
        let download = async {
            let mut received = vec![0; payload.len()];
            let mut offset = 0;
            while offset < received.len() {
                let n = read.read(&mut received[offset..]).await?;
                anyhow::ensure!(n > 0, "early EOF at {offset}");
                offset += n;
                downloaded.store(offset, Ordering::Relaxed);
            }
            anyhow::ensure!(received == payload, "bulk payload corrupted");
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(async { Ok::<_, anyhow::Error>(upload.await?) }, download)
    })
    .await;
    eprintln!("4 MiB bidirectional WebSocket transfer elapsed: {:?}, downloaded={}, charged={}, state={:?}", begin.elapsed(), downloaded.load(Ordering::Relaxed), access.charged.load(Ordering::Relaxed), client.status.borrow().state);
    client.stop().await?;
    cancel.cancel();
    task.await?;
    server.stop().await;
    transfer.context("bulk transfer stalled")??;
    assert_eq!(access.charged.load(Ordering::Relaxed), payload.len() * 2);
    Ok(())
}

async fn exercise_socks(profile: Profile, echo: SocketAddr) -> Result<()> {
    let handle = start(profile.clone(), "127.0.0.1:0".parse()?).await?;
    let address: SocketAddr = handle
        .status
        .borrow()
        .socks_address
        .as_deref()
        .unwrap()
        .parse()?;
    let second_handle = start(profile, "127.0.0.1:0".parse()?).await?;
    let second_address: SocketAddr = second_handle
        .status
        .borrow()
        .socks_address
        .as_deref()
        .unwrap()
        .parse()?;
    let mut a = socks_connect(address, echo).await?;
    let mut b = socks_connect(second_address, echo).await?;
    for (socket, payload) in [
        (&mut a, b"first-client".as_slice()),
        (&mut b, b"second-client".as_slice()),
    ] {
        socket.write_all(payload).await?;
        let mut received = vec![0; payload.len()];
        timeout(Duration::from_secs(10), socket.read_exact(&mut received)).await??;
        anyhow::ensure!(received == payload, "echo mismatch");
    }
    handle.stop().await?;
    second_handle.stop().await?;
    Ok(())
}

struct ManualSession {
    link: Link,
    cipher: Cipher,
    id: String,
    secret: String,
}
async fn send_frame(session: &mut ManualSession, frame: &Frame) -> Result<()> {
    session
        .link
        .send(session.cipher.encrypt(&frame.encode()?)?)
        .await
}
async fn receive_frame(session: &mut ManualSession) -> Result<Frame> {
    let bytes = timeout(Duration::from_secs(10), session.link.recv()).await??;
    Frame::decode(&session.cipher.decrypt(&bytes)?)
}
async fn expect_carrier_closed(session: &mut ManualSession) -> Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            anyhow::bail!("stale carrier remained active");
        }
        match timeout(remaining, receive_frame(session)).await {
            Ok(Err(_)) => return Ok(()),
            Ok(Ok(_)) => {}
            Err(_) => anyhow::bail!("stale carrier remained active"),
        }
    }
}
async fn manual_session(
    endpoint: &Endpoint,
    private_key: &str,
    public_key: &str,
    request: Frame,
) -> Result<ManualSession> {
    let mut link = carrier::connect(endpoint).await?;
    let mut hs = crypto::client_handshake(private_key, public_key)?;
    let mut buffer = vec![0; MAX_RECORD];
    let n = hs.write_message(&[], &mut buffer)?;
    link.send(buffer[..n].to_vec()).await?;
    let response = timeout(Duration::from_secs(10), link.recv()).await??;
    hs.read_message(&response, &mut buffer)?;
    let mut session = ManualSession {
        link,
        cipher: Cipher::new(hs.into_stateless_transport_mode()?),
        id: String::new(),
        secret: String::new(),
    };
    send_frame(
        &mut session,
        &Frame::Auth {
            token: TOKEN.into(),
        },
    )
    .await?;
    send_frame(&mut session, &request).await?;
    match receive_frame(&mut session).await? {
        Frame::Opened { id, secret } => {
            session.id = id;
            session.secret = secret;
        }
        Frame::Resumed { .. } => {}
        frame => anyhow::bail!("unexpected initial frame: {frame:?}"),
    }
    if matches!(request, Frame::Open { .. }) {
        match receive_frame(&mut session).await? {
            Frame::Resumed { .. } => {}
            frame => anyhow::bail!("missing initial resume state: {frame:?}"),
        }
    }
    Ok(session)
}

async fn exercise_resume(
    endpoint: &Endpoint,
    private_key: &str,
    public_key: &str,
    echo: SocketAddr,
) -> Result<()> {
    let mut first = manual_session(
        endpoint,
        private_key,
        public_key,
        Frame::Open {
            host: echo.ip().to_string(),
            port: echo.port(),
        },
    )
    .await
    .context("opening original flow")?;
    let id = first.id.clone();
    let secret = first.secret.clone();
    let payload = b"resume-preserves-unacked-download".to_vec();
    send_frame(
        &mut first,
        &Frame::Data {
            offset: 0,
            bytes: payload.clone(),
        },
    )
    .await
    .context("opening original flow")?;
    let mut got_data = false;
    for _ in 0..8 {
        match receive_frame(&mut first)
            .await
            .context("waiting for initial echo")?
        {
            Frame::Data { bytes, .. } => {
                anyhow::ensure!(bytes == payload, "initial carrier echo mismatch");
                got_data = true;
                break;
            }
            Frame::Ack { .. } | Frame::Ping | Frame::Pong => {}
            frame => anyhow::bail!("unexpected frame before resume: {frame:?}"),
        }
    }
    anyhow::ensure!(got_data, "echo did not arrive on initial carrier");
    drop(first);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut resumed = manual_session(
        endpoint,
        private_key,
        public_key,
        Frame::Resume {
            id,
            secret,
            received: 0,
        },
    )
    .await?;
    let mut replayed = false;
    for _ in 0..8 {
        match receive_frame(&mut resumed).await? {
            Frame::Data { offset: 0, bytes } => {
                anyhow::ensure!(bytes == payload, "resumed carrier replay mismatch");
                replayed = true;
                break;
            }
            Frame::Ping | Frame::Pong | Frame::Ack { .. } => {}
            frame => anyhow::bail!("unexpected resumed frame: {frame:?}"),
        }
    }
    anyhow::ensure!(replayed, "unacknowledged download was not replayed");
    send_frame(
        &mut resumed,
        &Frame::Ack {
            offset: payload.len() as u64,
        },
    )
    .await?;
    let next = b"same-tcp-flow-after-resume".to_vec();
    send_frame(
        &mut resumed,
        &Frame::Data {
            offset: payload.len() as u64,
            bytes: next.clone(),
        },
    )
    .await?;
    let mut acked = false;
    let mut echoed = false;
    for _ in 0..8 {
        match receive_frame(&mut resumed).await? {
            Frame::Ack { offset } if offset == (payload.len() + next.len()) as u64 => acked = true,
            Frame::Data { offset, bytes } if offset == payload.len() as u64 => {
                anyhow::ensure!(bytes == next, "post-resume echo mismatch");
                echoed = true;
            }
            Frame::Ping | Frame::Pong => {}
            frame => anyhow::bail!("unexpected post-resume frame: {frame:?}"),
        }
        if acked && echoed {
            break;
        }
    }
    anyhow::ensure!(
        acked && echoed,
        "resumed session did not continue the same TCP flow"
    );
    drop(resumed);
    Ok(())
}

async fn stale_carrier_frames_do_not_mutate_resumed_flow(
    endpoint: &Endpoint,
    private_key: &str,
    public_key: &str,
    echo: SocketAddr,
) -> Result<()> {
    let mut first = manual_session(
        endpoint,
        private_key,
        public_key,
        Frame::Open {
            host: echo.ip().to_string(),
            port: echo.port(),
        },
    )
    .await?;
    let id = first.id.clone();
    let secret = first.secret.clone();
    let original = b"survives-carrier-replacement";
    send_frame(
        &mut first,
        &Frame::Data {
            offset: 0,
            bytes: original.to_vec(),
        },
    )
    .await?;
    let mut got_echo = false;
    for _ in 0..8 {
        match receive_frame(&mut first)
            .await
            .context("waiting for initial echo")?
        {
            Frame::Data { offset: 0, bytes } => {
                anyhow::ensure!(bytes == original, "initial echo mismatch");
                got_echo = true;
                break;
            }
            Frame::Ack { .. } | Frame::Ping | Frame::Pong => {}
            frame => anyhow::bail!("unexpected initial frame: {frame:?}"),
        }
    }
    anyhow::ensure!(got_echo, "initial echo did not arrive");

    let mut second = manual_session(
        endpoint,
        private_key,
        public_key,
        Frame::Resume {
            id: id.clone(),
            secret: secret.clone(),
            received: 0,
        },
    )
    .await
    .context("first resume")?;
    second.id = id.clone();
    second.secret = secret.clone();
    send_frame(
        &mut first,
        &Frame::Ack {
            offset: original.len() as u64,
        },
    )
    .await
    .context("sending stale ACK")?;
    expect_carrier_closed(&mut first)
        .await
        .context("waiting for stale ACK carrier rejection")?;

    let mut third = manual_session(
        endpoint,
        private_key,
        public_key,
        Frame::Resume {
            id: id.clone(),
            secret: secret.clone(),
            received: 0,
        },
    )
    .await
    .context("second resume after stale ACK")?;
    third.id = id.clone();
    third.secret = secret.clone();
    match receive_frame(&mut third)
        .await
        .context("receiving replay after stale ACK")?
    {
        Frame::Data { offset: 0, bytes } => {
            anyhow::ensure!(bytes == original, "stale ACK removed unacknowledged replay");
        }
        frame => anyhow::bail!("stale ACK did not preserve replay: {frame:?}"),
    }
    send_frame(
        &mut second,
        &Frame::Fin {
            offset: original.len() as u64,
        },
    )
    .await
    .context("sending stale FIN")?;
    expect_carrier_closed(&mut second)
        .await
        .context("waiting for stale FIN carrier rejection")?;

    let mut fourth = manual_session(
        endpoint,
        private_key,
        public_key,
        Frame::Resume {
            id,
            secret,
            received: original.len() as u64,
        },
    )
    .await
    .context("third resume after stale FIN")?;
    let next = b"upload-after-stale-FIN";
    send_frame(
        &mut fourth,
        &Frame::Data {
            offset: original.len() as u64,
            bytes: next.to_vec(),
        },
    )
    .await?;
    let mut acked = false;
    for _ in 0..8 {
        match receive_frame(&mut fourth)
            .await
            .context("waiting for upload after stale FIN")?
        {
            Frame::Ack { offset } if offset == (original.len() + next.len()) as u64 => acked = true,
            Frame::Data { offset, bytes } if offset == original.len() as u64 => {
                anyhow::ensure!(bytes == next, "post-resume echo mismatch");
            }
            Frame::Ping | Frame::Pong | Frame::Ack { .. } => {}
            frame => anyhow::bail!("unexpected frame after stale FIN: {frame:?}"),
        }
        if acked {
            break;
        }
    }
    anyhow::ensure!(acked, "stale FIN prevented resumed upload");
    drop((first, second, third, fourth));
    Ok(())
}

async fn duplicate_frames_after_fin_are_idempotent(
    endpoint: &Endpoint,
    private_key: &str,
    public_key: &str,
    echo: SocketAddr,
) -> Result<()> {
    let mut session = manual_session(
        endpoint,
        private_key,
        public_key,
        Frame::Open {
            host: echo.ip().to_string(),
            port: echo.port(),
        },
    )
    .await?;
    let payload = b"duplicate-before-fin";
    send_frame(
        &mut session,
        &Frame::Data {
            offset: 0,
            bytes: payload.to_vec(),
        },
    )
    .await?;
    let mut upload_acked = false;
    for _ in 0..8 {
        match receive_frame(&mut session).await? {
            Frame::Ack { offset } if offset == payload.len() as u64 => {
                upload_acked = true;
                break;
            }
            Frame::Data { .. } | Frame::Ping | Frame::Pong | Frame::Ack { .. } => {}
            frame => anyhow::bail!("unexpected initial upload frame: {frame:?}"),
        }
    }
    anyhow::ensure!(upload_acked, "upload was not acknowledged");
    send_frame(
        &mut session,
        &Frame::Fin {
            offset: payload.len() as u64,
        },
    )
    .await?;
    send_frame(
        &mut session,
        &Frame::Data {
            offset: 0,
            bytes: payload.to_vec(),
        },
    )
    .await?;
    send_frame(
        &mut session,
        &Frame::Fin {
            offset: payload.len() as u64,
        },
    )
    .await?;
    let mut duplicate_acked = false;
    let mut remote_fin = false;
    for _ in 0..12 {
        match receive_frame(&mut session).await? {
            Frame::Ack { offset } if offset == payload.len() as u64 => duplicate_acked = true,
            Frame::Fin { offset } if offset == payload.len() as u64 => remote_fin = true,
            Frame::Data { .. } | Frame::Ack { .. } | Frame::Ping | Frame::Pong => {}
            frame => anyhow::bail!("unexpected duplicate frame response: {frame:?}"),
        }
        if duplicate_acked && remote_fin {
            break;
        }
    }
    anyhow::ensure!(
        duplicate_acked,
        "duplicate DATA after FIN was not acknowledged"
    );
    anyhow::ensure!(remote_fin, "repeated FIN prevented remote half-close");
    drop(session);
    Ok(())
}

async fn download_backpressure_stops_at_replay_budget(
    endpoint: &Endpoint,
    private_key: &str,
    public_key: &str,
) -> Result<()> {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = target.local_addr()?;
    let payload = vec![0x5a; rays_network::wire::REPLAY_BUDGET + 64 * 1024];
    let target_payload = payload.clone();
    let writer = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await?;
        stream.write_all(&target_payload).await?;
        stream.shutdown().await?;
        Result::<()>::Ok(())
    });
    let mut session = manual_session(
        endpoint,
        private_key,
        public_key,
        Frame::Open {
            host: target_addr.ip().to_string(),
            port: target_addr.port(),
        },
    )
    .await?;
    let budget = rays_network::wire::REPLAY_BUDGET;
    let mut received = 0usize;
    let mut blocked_until = tokio::time::Instant::now() + Duration::from_millis(250);
    loop {
        let remaining = blocked_until.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, receive_frame(&mut session)).await {
            Err(_) => break,
            Ok(Ok(Frame::Data { offset, bytes })) => {
                anyhow::ensure!(offset == received as u64, "download offset gap");
                anyhow::ensure!(bytes.iter().all(|byte| *byte == 0x5a), "payload corruption");
                received += bytes.len();
                anyhow::ensure!(
                    received <= budget,
                    "download exceeded replay budget before ACK"
                );
                blocked_until = tokio::time::Instant::now() + Duration::from_millis(250);
            }
            Ok(Ok(Frame::Ping | Frame::Pong | Frame::Ack { .. })) => {}
            Ok(Ok(frame)) => anyhow::bail!("unexpected frame before ACK: {frame:?}"),
            Ok(Err(error)) => anyhow::bail!("carrier closed at replay budget: {error:#}"),
        }
    }
    anyhow::ensure!(
        received >= budget - 2 * rays_network::wire::CHUNK,
        "download stalled before replay budget: {received} bytes"
    );
    send_frame(
        &mut session,
        &Frame::Ack {
            offset: received as u64,
        },
    )
    .await?;
    while received < payload.len() {
        match receive_frame(&mut session).await? {
            Frame::Data { offset, bytes } => {
                anyhow::ensure!(offset == received as u64, "download offset gap after ACK");
                anyhow::ensure!(bytes.iter().all(|byte| *byte == 0x5a), "payload corruption");
                received += bytes.len();
            }
            Frame::Ping | Frame::Pong | Frame::Ack { .. } => {}
            frame => anyhow::bail!("unexpected frame after replay ACK: {frame:?}"),
        }
    }
    anyhow::ensure!(received == payload.len(), "download bytes missing");
    timeout(Duration::from_secs(5), writer).await???;
    drop(session);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_and_polling_carry_socks_and_resume_sessions() -> Result<()> {
    let (server, private_key, public_key, access) = start_server().await?;
    let (echo, echo_cancel, echo_task) = start_echo().await?;
    for transport in [Transport::Websocket, Transport::HttpsPolling] {
        let good = profile(&private_key, &public_key, &server.base, transport);
        exercise_socks(good.clone(), echo)
            .await
            .context("SOCKS integration")?;
        stale_carrier_frames_do_not_mutate_resumed_flow(
            &good.endpoints[0],
            &private_key,
            &public_key,
            echo,
        )
        .await
        .context("stale carrier generation regression")?;
        duplicate_frames_after_fin_are_idempotent(
            &good.endpoints[0],
            &private_key,
            &public_key,
            echo,
        )
        .await
        .context("duplicate frames after FIN regression")?;
        download_backpressure_stops_at_replay_budget(&good.endpoints[0], &private_key, &public_key)
            .await
            .context("download replay backpressure regression")?;
        let wrong_key = profile(&crypto::keypair()?.0, &public_key, &server.base, transport);
        let handle = start(wrong_key, "127.0.0.1:0".parse()?).await?;
        let address: SocketAddr = handle
            .status
            .borrow()
            .socks_address
            .as_deref()
            .unwrap()
            .parse()?;
        let mut socket: TcpStream = TcpStream::connect(address).await?;
        socket.write_all(&[5, 1, 0]).await?;
        let mut method = [0; 2];
        socket.read_exact(&mut method).await?;
        socket.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80]).await?;
        let mut reply = [0; 10];
        timeout(Duration::from_secs(10), socket.read_exact(&mut reply)).await??;
        anyhow::ensure!(reply[1] != 0, "wrong client key was accepted");
        handle.stop().await?;
        let endpoint = &good.endpoints[0];
        let before = access.charged.load(Ordering::Relaxed);
        exercise_resume(endpoint, &private_key, &public_key, echo).await?;
        let after = access.charged.load(Ordering::Relaxed);
        anyhow::ensure!(
            after - before
                == 2 * (b"resume-preserves-unacked-download".len()
                    + b"same-tcp-flow-after-resume".len()),
            "resume recharged replayed bytes"
        );
    }
    echo_cancel.cancel();
    let _ = echo_task.await;
    server.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_bulk_transfers_leave_interactive_requests_responsive() -> Result<()> {
    parallel_bulk_and_interactive(Transport::Websocket).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batched_polling_preserves_parallel_bulk_and_interactive_traffic() -> Result<()> {
    parallel_bulk_and_interactive(Transport::HttpsPolling).await
}

async fn parallel_bulk_and_interactive(transport: Transport) -> Result<()> {
    let (server, private, public, _) = start_server_with_limits(4, 128).await?;
    let (echo, stop, echo_task) = start_echo().await?;
    let client = start(
        profile(&private, &public, &server.base, transport),
        "127.0.0.1:0".parse()?,
    )
    .await?;
    let address = client
        .status
        .borrow()
        .socks_address
        .as_ref()
        .unwrap()
        .parse()?;
    let barrier = Arc::new(tokio::sync::Barrier::new(65));
    let mut transfers = tokio::task::JoinSet::new();
    for id in 0..64u8 {
        let barrier = barrier.clone();
        transfers.spawn(async move {
            let socket = socks_connect(address, echo).await?;
            let (mut read, mut write) = socket.into_split();
            barrier.wait().await;
            let upload = async {
                for _ in 0..32 {
                    write.write_all(&[id; 16384]).await?;
                }
                write.shutdown().await?;
                Ok::<_, anyhow::Error>(())
            };
            let download = async {
                let mut chunk = [0; 16384];
                for _ in 0..32 {
                    read.read_exact(&mut chunk).await?;
                    anyhow::ensure!(chunk == [id; 16384], "parallel flow corrupted");
                }
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(upload, download)?;
            Ok::<_, anyhow::Error>(())
        });
    }
    let result = timeout(Duration::from_secs(25), async {
        barrier.wait().await;
        for _ in 0..20 {
            timeout(Duration::from_secs(2), async {
                let mut socket = socks_connect(address, echo).await?;
                socket.write_all(b"interactive").await?;
                let mut reply = [0; 11];
                socket.read_exact(&mut reply).await?;
                anyhow::ensure!(&reply == b"interactive", "interactive response corrupted");
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("interactive request starved by bulk transfers")??;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        while let Some(result) = transfers.join_next().await {
            result??;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await;
    transfers.abort_all();
    client.stop().await?;
    server.stop().await;
    stop.cancel();
    echo_task.abort();
    result??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multiplex_holds_three_hundred_flows_with_two_carrier_slots() -> Result<()> {
    let (server, private, public, _) = start_server_with_limits(2, 400).await?;
    let (echo, stop, echo_task) = start_echo().await?;
    let client = rays_network::client::start(
        profile(&private, &public, &server.base, Transport::Websocket),
        "127.0.0.1:0".parse()?,
    )
    .await?;
    let address = client
        .status
        .borrow()
        .socks_address
        .clone()
        .unwrap()
        .parse()?;
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..300u32 {
        tasks.spawn(async move {
            let mut socket = socks_connect(address, echo).await?;
            let payload = i.to_be_bytes();
            socket.write_all(&payload).await?;
            let mut reply = [0; 4];
            socket.read_exact(&mut reply).await?;
            anyhow::ensure!(reply == payload, "multiplex stream crossed data");
            Ok::<_, anyhow::Error>(socket)
        });
    }
    let held = timeout(Duration::from_secs(20), async {
        let mut held = Vec::new();
        while let Some(result) = tasks.join_next().await {
            held.push(result??);
        }
        Ok::<_, anyhow::Error>(held)
    })
    .await??;
    anyhow::ensure!(held.len() == 300, "did not retain every connection");
    let capacity = server.server.capacity_snapshot().await;
    anyhow::ensure!(
        capacity.retained_flows == 300 && capacity.active_carriers <= 2,
        "connections were not multiplexed: {capacity:?}"
    );
    anyhow::ensure!(
        capacity.replay_bytes_reserved <= 32 * 1024 * 1024
            && capacity.upload_bytes_reserved <= 8 * 1024 * 1024,
        "aggregate byte budget exceeded"
    );
    drop(held);
    client.stop().await?;
    server.stop().await;
    stop.cancel();
    echo_task.abort();
    Ok(())
}
