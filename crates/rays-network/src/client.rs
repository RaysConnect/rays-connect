use crate::{
    buffer_budget::{self, Buffer},
    carrier::{self, Link},
    crypto::{self, Cipher},
    profile::{Endpoint, Profile},
    routing::RoutingRules,
    wire::{Frame, CHUNK, REPLAY_BUDGET},
};
use anyhow::{anyhow, bail, ensure, Result};
use serde::Serialize;
use std::{
    collections::{HashMap, VecDeque},
    net::{SocketAddr, ToSocketAddrs},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{watch, Mutex, Semaphore},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
mod probe;
pub use probe::{probe_transports, ProbeOptions, ProbeReport, TransportMeasurement};
#[derive(Clone, Debug, Serialize)]
pub struct ClientStatus {
    pub state: String,
    pub endpoint: Option<String>,
    pub active_flows: usize,
    pub socks_address: Option<String>,
    pub error: Option<String>,
}
impl Default for ClientStatus {
    fn default() -> Self {
        Self {
            state: "disconnected".into(),
            endpoint: None,
            active_flows: 0,
            socks_address: None,
            error: None,
        }
    }
}

/// Recovery belongs to a logical flow. A single retry must not advertise that
/// every other established TCP flow has lost its connection.
#[derive(Default)]
struct FlowCounts {
    established: usize,
    recovering: usize,
    recovery_attempts: u64,
}
struct FlowActivity {
    counts: Arc<std::sync::Mutex<FlowCounts>>,
    status: watch::Sender<ClientStatus>,
    recovering: bool,
}
impl FlowActivity {
    fn new(pool: &CarrierPool, status: &watch::Sender<ClientStatus>) -> Self {
        pool.activity
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .established += 1;
        Self {
            counts: pool.activity.clone(),
            status: status.clone(),
            recovering: false,
        }
    }
    fn recovery(&mut self, recovering: bool) {
        if self.recovering == recovering {
            return;
        }
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        if recovering {
            counts.recovering += 1;
            counts.recovery_attempts = counts.recovery_attempts.saturating_add(1);
        } else {
            counts.recovering = counts.recovering.saturating_sub(1);
        }
        self.recovering = recovering;
        self.status.send_modify(|v| {
            v.state = if counts.recovering == counts.established {
                "reconnecting"
            } else {
                "connected"
            }
            .into();
        });
    }
}
impl Drop for FlowActivity {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        counts.established = counts.established.saturating_sub(1);
        if self.recovering {
            counts.recovering = counts.recovering.saturating_sub(1);
        }
        self.status.send_modify(|v| {
            v.state = if counts.established == 0 {
                "ready"
            } else if counts.recovering == counts.established {
                "reconnecting"
            } else {
                "connected"
            }
            .into();
        });
    }
}

/// ACKs cannot be read while a bounded download is waiting on the local app.
/// Exclude that local backpressure from the upload path's progress allowance.
struct UploadProgress {
    deadline: tokio::time::Instant,
    paused: Option<tokio::time::Instant>,
}
impl UploadProgress {
    fn new() -> Self {
        Self {
            deadline: tokio::time::Instant::now() + Duration::from_secs(15),
            paused: None,
        }
    }
    fn progress(&mut self) {
        self.deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        self.paused = None;
    }
    fn local_backpressure(&mut self, blocked: bool, now: tokio::time::Instant) {
        if blocked {
            self.paused.get_or_insert(now);
        } else if let Some(start) = self.paused.take() {
            self.deadline += now - start;
        }
    }
}
pub struct ClientHandle {
    pub cancel: CancellationToken,
    pub status: watch::Receiver<ClientStatus>,
    task: Option<JoinHandle<Result<()>>>,
}
impl ClientHandle {
    pub async fn stop(mut self) -> Result<()> {
        self.cancel.cancel();
        self.task.take().expect("client task present").await?
    }
    pub async fn wait(mut self) -> Result<()> {
        self.task.take().expect("client task present").await?
    }
}
impl Drop for ClientHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
pub async fn start(profile: Profile, address: SocketAddr) -> Result<ClientHandle> {
    start_inner(profile, address, None, RoutingRules::default()).await
}
/// Start the SOCKS client with explicit local direct-route rules.
pub async fn start_with_routing(
    profile: Profile,
    address: SocketAddr,
    routing: RoutingRules,
) -> Result<ClientHandle> {
    start_inner(profile, address, None, routing).await
}
type PolicyCheckpointSink = Arc<dyn Fn(&Profile) -> Result<()> + Send + Sync>;

/// Persist verified policy before it becomes eligible for new connections.
/// Returning an error retains the previous policy until its expiry.
pub async fn start_with_checkpoint(
    profile: Profile,
    address: SocketAddr,
    checkpoint: impl Fn(&Profile) -> Result<()> + Send + Sync + 'static,
) -> Result<ClientHandle> {
    start_inner(
        profile,
        address,
        Some(Arc::new(checkpoint)),
        RoutingRules::default(),
    )
    .await
}
/// Start with policy checkpointing and client-local direct-route rules.
pub async fn start_with_checkpoint_and_routing(
    profile: Profile,
    address: SocketAddr,
    routing: RoutingRules,
    checkpoint: impl Fn(&Profile) -> Result<()> + Send + Sync + 'static,
) -> Result<ClientHandle> {
    start_inner(profile, address, Some(Arc::new(checkpoint)), routing).await
}
async fn persist_policy(
    profile: &Profile,
    checkpoint: &Option<PolicyCheckpointSink>,
) -> Result<()> {
    if profile.policy.is_some() {
        if let Some(checkpoint) = checkpoint {
            let profile = profile.clone();
            let checkpoint = checkpoint.clone();
            tokio::task::spawn_blocking(move || checkpoint(&profile)).await??;
        }
    }
    Ok(())
}
async fn start_inner(
    profile: Profile,
    address: SocketAddr,
    checkpoint: Option<PolicyCheckpointSink>,
    routing: RoutingRules,
) -> Result<ClientHandle> {
    profile.validate()?;
    routing.validate()?;
    let profile = if profile.policy.is_some() && profile.ensure_policy_current().is_err() {
        profile.refresh_policy().await?
    } else {
        profile
    };
    persist_policy(&profile, &checkpoint).await?;
    ensure!(
        address.ip().is_loopback(),
        "SOCKS listener must be loopback"
    );
    let listener = TcpListener::bind(address).await?;
    let bound = listener.local_addr()?;
    let cancel = CancellationToken::new();
    let (status, rx) = watch::channel(ClientStatus {
        state: "measuring".into(),
        socks_address: Some(bound.to_string()),
        ..Default::default()
    });
    let c = cancel.clone();
    let task = tokio::spawn(run_listener(
        Arc::new(profile),
        listener,
        c,
        status,
        checkpoint,
        Arc::new(routing),
    ));
    Ok(ClientHandle {
        cancel,
        status: rx,
        task: Some(task),
    })
}
pub async fn run_socks(
    profile: Profile,
    address: SocketAddr,
    cancel: CancellationToken,
) -> Result<()> {
    run_socks_with_routing(profile, address, cancel, RoutingRules::default()).await
}

pub async fn run_socks_with_routing(
    profile: Profile,
    address: SocketAddr,
    cancel: CancellationToken,
    routing: RoutingRules,
) -> Result<()> {
    let mut h = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        started = start_with_routing(profile, address, routing) => started?,
    };
    tokio::select! {
        _ = cancel.cancelled() => h.stop().await,
        r = h.task.as_mut().expect("client task present") => r?,
    }
}
async fn run_listener(
    profile: Arc<Profile>,
    listener: TcpListener,
    cancel: CancellationToken,
    status: watch::Sender<ClientStatus>,
    checkpoint: Option<PolicyCheckpointSink>,
    routing: Arc<RoutingRules>,
) -> Result<()> {
    let pool = Arc::new(CarrierPool::new(cancel.clone()));
    status.send_modify(|v| v.state = "measuring".into());
    let (selected, mut qualified) = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        measured = qualify_candidates(&profile, &pool) => measured,
    };
    let mut profile = Arc::new(selected);
    // Cold selection retained the measured stream. A second congestion
    // window must never gate readiness.
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(endpoint) = profile
        .selected_endpoints()
        .first()
        .filter(|e| qualified && !e.transport.is_polling())
        .copied()
    {
        if pool.existing(endpoint).await.is_some() {
            let pool = pool.clone();
            let profile = profile.clone();
            let endpoint = endpoint.clone();
            tasks.spawn(async move {
                let _ = timeout(
                    Duration::from_secs(15),
                    pool.session_at(&profile, &endpoint, 1),
                )
                .await;
            });
        }
    }
    report_qualification(&status, &profile, qualified);
    let (profile_updates, profile_rx) = watch::channel(profile.clone());
    let limit = Arc::new(Semaphore::new(2048));
    let upload_budget = Arc::new(Semaphore::new(8 * 1024 * 1024 / CHUNK));
    let mut measurements = tokio::task::JoinSet::new();
    let next_check =
        |up| tokio::time::Instant::now() + Duration::from_secs(if up { 30 } else { 3 });
    let mut due = next_check(qualified);
    loop {
        tokio::select! {
         _=cancel.cancelled()=>break,
         done=tasks.join_next(),if !tasks.is_empty()=>{let _=done;},
         _ = tokio::time::sleep_until(due), if measurements.is_empty() => {
             let candidate = profile.clone();
             let checkpoint = checkpoint.clone();
             let pool = pool.clone();
             measurements.spawn(async move {
                 let refreshed = if candidate.policy_refresh_due()? {
                     let refreshed = candidate.refresh_policy().await?;
                     persist_policy(&refreshed, &checkpoint).await?;
                     refreshed
                 } else { candidate.as_ref().clone() };
                 Ok::<_, anyhow::Error>(qualify_candidates(&refreshed, &pool).await)
             });
         },
         result = measurements.join_next(), if !measurements.is_empty() => {
             match result {
                 Some(Ok(Ok((measured, reachable)))) => {
                     qualified = reachable;
                     profile = Arc::new(measured);
                     profile_updates.send_replace(profile.clone());
                     report_qualification(&status, &profile, qualified);
                 },
                 Some(Ok(Err(_))) => {
                     if profile.ensure_policy_current().is_err() {
                         qualified = false;
                         report_qualification(&status, &profile, false);
                     }
                     status.send_modify(|v| v.error = Some("policy_refresh_failed".into()));
                 },
                 _ => {},
             }
             due = next_check(qualified);
         },
         connection = async {
             // Stop accepting at capacity. The OS backlog provides bounded
             // admission waiting instead of silently resetting accepted sockets.
             let permit = limit.clone().acquire_owned().await?;
             let (socket, _) = crate::accept::retry(|| listener.accept()).await?;
             Ok::<_,anyhow::Error>((socket,permit))
         } => {
             let (socket, permit) = connection?;
             let p = profile_rx.clone();
             let s = status.clone();
             let c = cancel.clone();
             let r = routing.clone();
             let pool = pool.clone();
             let budget = upload_budget.clone();
             tasks.spawn(async move {
                 let _permit = permit;
                 s.send_modify(|v| v.active_flows += 1);
                 let operation = serve_socks(socket, p, s.clone(), r, pool, budget, None);
                 let r = tokio::select! {
                     _ = c.cancelled() => Ok(()),
                     result = operation => result,
                 };
                 s.send_modify(|v| {
                     v.active_flows = v.active_flows.saturating_sub(1);
                     if v.state != "reconnecting" {
                         if r.is_err() { v.error = Some("connection_failed".into()); }
                         if v.active_flows == 0 { v.state = "ready".into(); }
                     }
                 });
             });
         }
        }
    }
    measurements.abort_all();
    while measurements.join_next().await.is_some() {}
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    status.send_modify(|v| {
        v.state = "disconnected".into();
        v.active_flows = 0;
    });
    Ok(())
}
fn report_qualification(status: &watch::Sender<ClientStatus>, profile: &Profile, qualified: bool) {
    status.send_modify(|v| {
        if qualified {
            if v.active_flows == 0 || matches!(v.state.as_str(), "measuring" | "reconnecting") {
                v.state = "ready".into();
                v.endpoint = profile.selected_endpoints().first().map(|e| e.id.clone());
            }
            if matches!(
                v.error.as_deref(),
                Some("policy_refresh_failed" | "no_healthy_transport")
            ) {
                v.error = None;
            }
        } else {
            v.state = "reconnecting".into();
            v.endpoint = None;
            v.error = Some("no_healthy_transport".into());
        }
    });
}

async fn serve_socks(
    mut socket: TcpStream,
    profiles: watch::Receiver<Arc<Profile>>,
    status: watch::Sender<ClientStatus>,
    routing: Arc<RoutingRules>,
    pool: Arc<CarrierPool>,
    upload_budget: Arc<Semaphore>,
    check: Option<&crate::health::ExitCheck>,
) -> Result<()> {
    let profile = profiles.borrow().clone();
    let (host, port, command) =
        timeout(Duration::from_secs(10), socks_request(&mut socket)).await??;
    if let Some(check) = check {
        // The short-lived adapter for an explicit HTTPS test is limited to
        // that one CONNECT destination, even if a different local app connects.
        ensure!(
            command == 1 && check.matches_target(&host, port),
            "unexpected probe target"
        );
    }
    if let Err(error) = profile.ensure_policy_current() {
        let _ = socket.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Err(error);
    }
    if command == 3 {
        let client_ip = socket.peer_addr()?.ip();
        if !host.eq_ignore_ascii_case("localhost")
            && !host.parse::<std::net::IpAddr>().is_ok_and(|declared| {
                declared.is_unspecified() || declared.to_canonical() == client_ip.to_canonical()
            })
        {
            socket.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            bail!("UDP association must belong to the control peer");
        }
        return Box::pin(serve_udp(socket, port, &profile, &status, &routing, &pool)).await;
    }
    if check.is_none() && routing.matches_host(&host) {
        let direct = timeout(Duration::from_secs(15), connect_direct(&host, port)).await;
        let mut upstream = match direct {
            Ok(Ok(stream)) => stream,
            _ => {
                let _ = socket.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                bail!("direct connection failed")
            }
        };
        socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        socket.set_nodelay(true)?;
        upstream.set_nodelay(true)?;
        status.send_modify(|v| {
            v.state = "connected_direct".into();
            v.endpoint = None;
            v.error = None;
        });
        let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await?;
        return Ok(());
    }
    // Setup and recovery contain large TLS/Noise futures. Allocate them only
    // while needed instead of retaining their storage in every idle flow task.
    let opened = Box::pin(open_session(&profile, &host, port, &pool)).await;
    let (mut session, id, secret, endpoint) = match opened {
        Ok(v) => v,
        Err(e) => {
            let _ = socket.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(e);
        }
    };
    let mut flow_endpoint = endpoint.clone();
    let mut response_checked = false;
    let mut response_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut response_probe: Option<
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>,
    > = None;
    let mut transfer_sample = crate::adaptive::TransferSample::default();
    let mut request_started = None::<Instant>;
    let mut first_byte_delay = None::<Duration>;
    let mut resumed_flow = false;
    let mut activity = FlowActivity::new(&pool, &status);
    socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    socket.set_nodelay(true)?;
    status.send_modify(|v| {
        v.state = "connected".into();
        v.endpoint = Some(endpoint);
        v.error = None;
    });
    let (reader, mut writer) = socket.into_split();
    let mut pending: VecDeque<(u64, Arc<Buffer>)> = VecDeque::new();
    let mut uploaded = 0u64;
    let mut downloaded = 0u64;
    let mut acknowledged = 0u64;
    let mut upload_progress = UploadProgress::new();
    let mut up_fin = false;
    let mut down_fin = false;
    let mut sent = 0u64;
    let mut sent_fin = false;
    let mut download_ack_at = None;
    let mut advertised_download = 0;
    let mut pong_pending = false;
    let mut ping_pending = false;
    let mut outstanding_pings = 0usize;
    // One bounded local write, polled alongside carrier output. A slow local
    // consumer must not prevent the upload pump from draining its queues.
    let mut download_chunk: Vec<u8> = Vec::new();
    let mut download_position = 0usize;
    let mut local_write_started = Instant::now();
    let mut download_deadline = tokio::time::Instant::now();
    let mut ping = tokio::time::interval(Duration::from_secs(10));
    loop {
        if up_fin && down_fin && acknowledged == uploaded && sent_fin && download_ack_at.is_none() {
            // Link::drop cancels the writer, even with a final ACK or FIN still
            // queued. The local socket is already closed in both directions.
            // Bound cleanup so a lost peer cannot keep this flow alive.
            let _ = timeout(
                Duration::from_secs(2),
                session.flush_close(outstanding_pings),
            )
            .await;
            return Ok(());
        }
        let outgoing = session.link.tx.clone();
        upload_progress.local_backpressure(!download_chunk.is_empty(), tokio::time::Instant::now());
        let now = tokio::time::Instant::now();
        let ack_ready = download_ack_at.is_some_and(|deadline| deadline <= now);
        let has_output =
            ack_ready || pong_pending || ping_pending || sent < uploaded || (up_fin && !sent_fin);
        let event: Result<Option<Frame>> = tokio::select! {
            _ = tokio::time::sleep_until(download_ack_at.unwrap_or(now)),
                if download_ack_at.is_some() && !ack_ready => Ok(None),
            _=tokio::time::sleep_until(download_deadline), if !download_chunk.is_empty()=>bail!("local download consumer stalled"),
            _=tokio::time::sleep_until(upload_progress.deadline), if uploaded > acknowledged && download_chunk.is_empty() => Err(anyhow!("upload acknowledgement stalled")),
            _ = tokio::time::sleep_until(response_deadline),
                if session.peer.is_some() && !response_checked && response_probe.is_none()
                    && uploaded > 0 && !down_fin && download_chunk.is_empty() => {
                response_checked = true;
                if let Some(peer) = session.peer.clone().filter(|_| profiles.borrow().endpoints.iter()
                    .any(|e| e.id == flow_endpoint && e.transport != crate::Transport::HttpsPolling)) {
                    response_probe = Some(Box::pin(probe_carrier(peer)));
                }
                Ok(None)
            },
            checked = async { response_probe.as_mut().expect("active health probe").await },
                if response_probe.is_some() && download_chunk.is_empty() => {
                response_probe = None;
                checked.map(|_| None)
            },
            // Reserving capacity is cancellation-safe. Encrypt only after the
            // permit wins so a canceled branch cannot consume a Noise nonce.
            permit = outgoing.reserve(), if has_output => {
                match permit {
                    Err(_) => Err(anyhow!("carrier closed")),
                    Ok(permit) => {
                        let frame = if ack_ready {
                            download_ack_at = None;
                            advertised_download = downloaded;
                            Frame::Ack { offset: downloaded }
                        } else if pong_pending {
                            pong_pending = false;
                            Frame::Pong
                        } else if ping_pending {
                            ping_pending = false;
                            outstanding_pings += 1;
                            Frame::Ping
                        } else if sent < uploaded {
                            request_started.get_or_insert_with(Instant::now);
                            let (offset, bytes) = pending.iter().find(|(o,b)| *o + b.len() as u64 > sent)
                                .ok_or_else(|| anyhow!("upload replay gap"))?;
                            let start = (sent - offset) as usize;
                            let end = (start + session.link.write_chunk).min(bytes.len());
                            let bytes = bytes[start..end].to_vec();
                            let offset = sent;
                            sent += bytes.len() as u64;
                            Frame::Data { offset, bytes }
                        } else {
                            sent_fin = true;
                            Frame::Fin { offset: uploaded }
                        };
                        permit.send(session.cipher.encrypt(&frame.encode()?)?);
                        Ok(None)
                    }
                }
            },
            next = buffer_budget::read(&reader, &upload_budget),
                if !up_fin && uploaded - acknowledged <= (REPLAY_BUDGET - CHUNK) as u64 => {
                let bytes = next?;
                let n = bytes.len();
                if n == 0 { up_fin = true; }
                else {
                    if uploaded == acknowledged {
                        upload_progress.progress();
                        response_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                        response_checked = false;
                        response_probe = None;
                    }
                    pending.push_back((uploaded, bytes));
                    uploaded += n as u64;
                }
                Ok(None)
            },
            written = writer.write(&download_chunk[download_position..]), if !download_chunk.is_empty() => {
                let n = written?;
                if local_write_started.elapsed() > Duration::from_millis(100) { transfer_sample.backpressure(); }
                ensure!(n > 0, "local download socket closed");
                download_position += n;
                download_deadline=tokio::time::Instant::now()+Duration::from_secs(30);
                downloaded += n as u64;
                if download_position == download_chunk.len() {
                    download_chunk = Vec::new();
                    download_position = 0;
                    // A cumulative ACK retires multiple records from the peer's
                    // replay window. Flush small tails even if no more data arrives.
                    let now = tokio::time::Instant::now();
                    if advertised_download == 0 || downloaded - advertised_download >= 4 * CHUNK as u64 {
                        download_ack_at = Some(now);
                    } else {
                        download_ack_at.get_or_insert(now + Duration::from_millis(15));
                    }
                }
                Ok(None)
            },
            _ = ping.tick() => { ping_pending = true; Ok(None) },
            frame = session.recv(), if download_chunk.is_empty() => frame.map(Some),
        };
        match event {
            Ok(Some(Frame::Data { offset, bytes })) => {
                ensure!(
                    !bytes.is_empty() && bytes.len() <= CHUNK,
                    "invalid download chunk"
                );
                ensure!(offset <= downloaded, "download gap");
                let end = offset
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| anyhow!("offset overflow"))?;
                ensure!(!down_fin || end <= downloaded, "download already closed");
                if end > downloaded {
                    response_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                    response_checked = false;
                    response_probe = None;
                    let now = Instant::now();
                    if let Some(start) = request_started {
                        first_byte_delay.get_or_insert(now.duration_since(start));
                    }
                    transfer_sample.received((end - downloaded) as usize, now);
                    if !resumed_flow {
                        if let (Some(first), Some((elapsed, bytes))) =
                            (first_byte_delay, transfer_sample.checkpoint())
                        {
                            pool.performance.lock().unwrap().record(
                                &flow_endpoint,
                                first,
                                elapsed,
                                bytes,
                                true,
                                now,
                            );
                        }
                    }
                    download_chunk = bytes[(downloaded - offset) as usize..].to_vec();
                    local_write_started = Instant::now();
                    download_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
                } else {
                    download_ack_at = Some(tokio::time::Instant::now());
                }
            }
            Ok(Some(Frame::Ack { offset })) => {
                ensure!(
                    offset >= acknowledged && offset <= sent,
                    "invalid upload acknowledgement"
                );
                if offset > acknowledged {
                    upload_progress.progress();
                    response_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                    response_checked = false;
                    response_probe = None;
                }
                acknowledged = offset;
                while pending
                    .front()
                    .is_some_and(|(o, b)| o + b.len() as u64 <= offset)
                {
                    pending.pop_front();
                }
            }
            Ok(Some(Frame::Fin { offset })) => {
                ensure!(offset == downloaded, "invalid download final offset");
                writer.shutdown().await?;
                down_fin = true;
                if downloaded > advertised_download {
                    download_ack_at = Some(tokio::time::Instant::now());
                }
                if !resumed_flow {
                    if let (Some(first), Some((elapsed, bytes))) =
                        (first_byte_delay, transfer_sample.sample())
                    {
                        pool.performance.lock().unwrap().record(
                            &flow_endpoint,
                            first,
                            elapsed,
                            bytes,
                            true,
                            Instant::now(),
                        );
                    }
                }
            }
            Ok(Some(Frame::Ping)) => pong_pending = true,
            Ok(Some(Frame::Resumed { uploaded: offset })) => {
                ensure!(offset <= uploaded, "invalid resume acknowledgement");
            }
            Ok(Some(Frame::Pong)) => outstanding_pings = outstanding_pings.saturating_sub(1),
            Ok(None) => {}
            Ok(Some(Frame::Error { code })) => bail!("remote rejected flow: {code}"),
            Ok(Some(_)) => bail!("unexpected frame"),
            Err(error) => {
                // A failed stream does not terminate unrelated sessions. Resume only this flow.
                crate::diagnostics::record(
                    0,
                    if error.to_string() == "upload acknowledgement stalled" {
                        "flow_upload_progress_stalled"
                    } else if error.to_string() == "warm carrier unresponsive" {
                        // Even a single or manually selected endpoint can resume
                        // on a fresh carrier. Avoid reusing the silent generation.
                        if let Some(peer) = &session.peer {
                            peer.drain();
                        }
                        "flow_progress_carrier_unresponsive"
                    } else {
                        "flow_receive_failed"
                    },
                );
                pool.performance
                    .lock()
                    .unwrap()
                    .failed(&flow_endpoint, Instant::now());
                resumed_flow = true;
                activity.recovery(true);
                let (resumed, remote_uploaded, resumed_endpoint) = Box::pin(resume_with_retry(
                    &profiles,
                    &id,
                    &secret,
                    downloaded,
                    acknowledged,
                    uploaded,
                    &status,
                    &pool,
                ))
                .await?;
                session = resumed;
                response_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                response_checked = false;
                response_probe = None;
                activity.recovery(false);
                crate::diagnostics::record(0, "flow_resumed");
                flow_endpoint = resumed_endpoint;
                upload_progress.progress();
                // Resume requested exactly the bytes already written locally.
                // Discard any unwritten suffix from the old carrier; the new
                // carrier will replay it, preserving a single receive cursor.
                download_chunk = Vec::new();
                download_position = 0;
                // Replay through the normal duplex pump, not a send-only loop
                // that blocks the resumed peer's DATA and ACKs.
                acknowledged = remote_uploaded;
                sent = remote_uploaded;
                while pending
                    .front()
                    .is_some_and(|(o, b)| o + b.len() as u64 <= acknowledged)
                {
                    pending.pop_front();
                }
                sent_fin = false;
                download_ack_at = Some(tokio::time::Instant::now());
                pong_pending = false;
                ping_pending = false;
                outstanding_pings = 0;
            }
        }
    }
}
// Streaming endpoints share up to two authenticated carriers per running client;
// polling endpoints use up to four carriers to limit head-of-line blocking.
// Old servers retain the v1 path; capability failures are cached for this run.
struct PoolEntry {
    peer: Option<crate::multiplex::Client>,
    retry_after: Instant,
    failed: bool,
}
struct CarrierPool {
    activity: Arc<std::sync::Mutex<FlowCounts>>,
    performance: std::sync::Mutex<crate::adaptive::Performance>,
    polling_cursor: std::sync::atomic::AtomicUsize,
    last_cold_probe: Mutex<Instant>,
    cold_seen: Mutex<std::collections::HashSet<String>>,
    stalled_until: Mutex<HashMap<String, Instant>>,
    peers: Mutex<HashMap<String, Arc<Mutex<Option<PoolEntry>>>>>,
    cancel: CancellationToken,
}
impl CarrierPool {
    fn new(cancel: CancellationToken) -> Self {
        Self {
            activity: Arc::new(std::sync::Mutex::new(FlowCounts::default())),
            performance: std::sync::Mutex::new(crate::adaptive::Performance::default()),
            polling_cursor: std::sync::atomic::AtomicUsize::new(0),
            last_cold_probe: Mutex::new(Instant::now()),
            cold_seen: Mutex::new(Default::default()),
            stalled_until: Mutex::new(HashMap::new()),
            peers: Mutex::new(HashMap::new()),
            cancel,
        }
    }
    async fn stalled(&self, endpoint: &Endpoint) -> bool {
        let Ok(key) = serde_json::to_string(endpoint) else {
            return false;
        };
        let mut stalled = self.stalled_until.lock().await;
        stalled.retain(|_, until| *until > Instant::now());
        stalled.contains_key(&key)
    }

    async fn defer_stalled(&self, endpoint: &Endpoint) {
        let Ok(key) = serde_json::to_string(endpoint) else {
            return;
        };
        let mut stalled = self.stalled_until.lock().await;
        stalled.retain(|_, until| *until > Instant::now());
        if stalled.len() < 64 || stalled.contains_key(&key) {
            stalled.insert(key, Instant::now() + Duration::from_secs(10));
        }
    }
    async fn existing(&self, endpoint: &Endpoint) -> Option<crate::multiplex::Client> {
        let key = serde_json::to_string(endpoint).ok()?;
        let peers = self.peers.lock().await;
        let count = if endpoint.transport.is_polling() {
            4
        } else {
            2
        };
        for shard in 0..count {
            let extra;
            let candidate = if shard == 0 {
                &key
            } else {
                extra = format!("{key}#carrier-{shard}");
                &extra
            };
            if let Some(slot) = peers.get(candidate) {
                if let Ok(entry) = slot.try_lock() {
                    if let Some(peer) = entry
                        .as_ref()
                        .and_then(|entry| entry.peer.as_ref())
                        .filter(|peer| !peer.is_closed())
                    {
                        return Some(peer.clone());
                    }
                }
            }
        }
        None
    }

    async fn probe_existing(&self, endpoint: &Endpoint) -> Result<Duration> {
        let peer = self
            .existing(endpoint)
            .await
            .ok_or_else(|| anyhow!("no live carrier"))?;
        let begin = Instant::now();
        let result = timeout(Duration::from_secs(3), async {
            let mut session = Session {
                link: peer.open().await?,
                pending_headers: None,
                cipher: Cipher::multiplexed(),
                peer: None,
                // The outer timeout bounds the entire probe, including open.
                receive_deadline: tokio::time::Instant::now() + Duration::from_secs(35),
            };
            session.send(&Frame::Probe).await?;
            ensure!(matches!(session.recv().await?, Frame::Pong), "probe failed");
            Ok::<_, anyhow::Error>(begin.elapsed())
        })
        .await;
        if result.is_err() {
            // A silent peer can still be TCP-open. The next qualification
            // must use another shard or reconnect to the same approved host.
            // A prompt rejection (e.g. no healthy exit) is not a timeout.
            peer.drain();
            crate::diagnostics::record(0, "carrier_probe_timeout");
        }
        result?
    }

    async fn setup_budget(&self, profile: &Profile, endpoint: &Endpoint) -> Duration {
        if profile.manual_endpoint.is_none() {
            for other in profile.selected_endpoints() {
                if other.id != endpoint.id
                    && !self.stalled(other).await
                    && self.existing(other).await.is_some()
                {
                    // A carrier can stay TCP-open while no longer forwarding.
                    // Do not spend the application's whole connect timeout on
                    // it when another authenticated carrier is already warm.
                    return Duration::from_secs(2);
                }
            }
        }
        Duration::from_secs(30)
    }

    async fn preferred_endpoints<'a>(&self, profile: &'a Profile) -> Vec<&'a Endpoint> {
        let endpoints = profile.selected_endpoints();
        let preferred = endpoints.first().map(|e| e.transport);
        let mut ranked = Vec::with_capacity(endpoints.len());
        let now = Instant::now();
        for (index, endpoint) in endpoints.into_iter().enumerate() {
            let warm = self.existing(endpoint).await.is_some();
            ranked.push((
                profile.manual_endpoint.is_none()
                    && (self.stalled(endpoint).await
                        || !self.performance.lock().unwrap().eligible(&endpoint.id, now)),
                carrier_reuse_rank(endpoint.transport, preferred, warm),
                index,
                endpoint,
            ));
        }
        // Reuse within the measured preferred transport class. A warm polling
        // fallback must not permanently prevent recovery to qualified streaming.
        // Keep both setup-stall and performance cooldowns; manual pins still have one candidate.
        ranked.sort_by_key(|(cooldown, rank, index, _)| (*cooldown, *rank, *index));
        ranked
            .into_iter()
            .map(|(_, _, _, endpoint)| endpoint)
            .collect()
    }

    async fn session(&self, profile: &Profile, endpoint: &Endpoint) -> Result<Session> {
        let polling = endpoint.transport.is_polling();
        let shard = self
            .polling_cursor
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            % if polling { 4 } else { 2 };
        // Only use an additional streaming carrier when it is already warm.
        // A reconnect must not make an interactive request pay a second cold
        // handshake while the base carrier is healthy.
        let shard = if !polling {
            let base = serde_json::to_string(endpoint)?;
            let peers = self.peers.lock().await;
            [shard, 1 - shard]
                .into_iter()
                .find(|candidate| {
                    let key = if *candidate == 0 {
                        base.clone()
                    } else {
                        format!("{base}#carrier-{candidate}")
                    };
                    peers.get(&key).is_some_and(|slot| {
                        slot.try_lock().is_ok_and(|entry| {
                            entry.as_ref().is_some_and(|entry| {
                                entry.peer.as_ref().is_some_and(|peer| !peer.is_closed())
                            })
                        })
                    })
                })
                .unwrap_or(0)
        } else {
            shard
        };
        self.session_at(profile, endpoint, shard).await
    }

    // Send the request immediately, then check that this particular carrier
    // can return HTTP/2 headers. Endpoint probes may use a different shard.
    // This deadline doesn't include the destination dial or any user data.
    async fn open_request(
        &self,
        profile: &Profile,
        endpoint: &Endpoint,
        request: &Frame,
    ) -> Result<Session> {
        let mut retried = false;
        loop {
            let mut session = self.session(profile, endpoint).await?;
            session.send(request).await?;
            if let Some(headers) = session.pending_headers.take() {
                match timeout(Duration::from_secs(3), headers).await {
                    Ok(accepted) => accepted?, // A prompt refusal is not a stall.
                    Err(_) => {
                        if let Some(peer) = &session.peer {
                            peer.drain();
                        }
                        crate::diagnostics::record(0, "carrier_headers_timeout");
                        ensure!(!retried, "carrier setup stalled");
                        retried = true;
                        continue;
                    }
                }
            }
            return Ok(session);
        }
    }

    async fn session_at(
        &self,
        profile: &Profile,
        endpoint: &Endpoint,
        shard: usize,
    ) -> Result<Session> {
        profile.ensure_policy_current()?;
        // A TCP-open carrier can stop forwarding while its heartbeat is still
        // pending. Share the short cooldown across flows, preserving existing
        // streams and explicit manual pins. Do not repeat a setup timeout for
        // every new browser connection during the recovery interval.
        ensure!(
            profile.manual_endpoint.is_some() || !self.stalled(endpoint).await,
            "carrier setup recently stalled"
        );
        let endpoint_key = serde_json::to_string(endpoint)?;
        let mut key = endpoint_key.clone();
        if shard != 0 {
            // Independent congestion windows isolate concurrent downloads from
            // packet loss on another carrier. Keep the pool small and bounded.
            key.push_str(&format!("#carrier-{shard}"));
        }
        // Only the short map lookup is shared across endpoints. An unreachable
        // ingress must not hold up streams opening on a healthy fallback.
        let (slot, has_fallback) = {
            let mut peers = self.peers.lock().await;
            peers.retain(|_, slot| {
                Arc::strong_count(slot) > 1
                    || slot.try_lock().is_ok_and(|entry| {
                        entry.as_ref().is_some_and(|entry| match &entry.peer {
                            Some(peer) => !peer.is_closed(),
                            None => Instant::now() < entry.retry_after,
                        })
                    })
            });
            let has_fallback = profile.selected_endpoints().into_iter().any(|candidate| {
                let Ok(candidate_key) = serde_json::to_string(candidate) else {
                    return false;
                };
                candidate_key != endpoint_key
                    && peers.get(&candidate_key).is_some_and(|slot| {
                        slot.try_lock().is_ok_and(|entry| {
                            entry.as_ref().is_some_and(|entry| {
                                entry.peer.as_ref().is_some_and(|peer| !peer.is_closed())
                            })
                        })
                    })
            });
            (
                peers
                    .entry(key)
                    .or_insert_with(|| Arc::new(Mutex::new(None)))
                    .clone(),
                has_fallback,
            )
        };
        let peer = {
            let mut entry = if has_fallback {
                // One caller negotiates this ingress; others can immediately
                // try another approved endpoint instead of joining its timeout.
                slot.try_lock()
                    .map_err(|_| anyhow!("carrier negotiation in progress"))?
            } else {
                slot.lock().await
            };
            let stale = entry.as_ref().is_none_or(|entry| match &entry.peer {
                Some(peer) => peer.is_closed(),
                None => Instant::now() >= entry.retry_after,
            });
            if stale {
                // Single-flight + short shared failure backoff prevents every
                // retained flow from repeating failed TLS/Noise handshakes.
                let opened = timeout(Duration::from_secs(15), async {
                    let mut session = authenticate(profile, endpoint).await?;
                    let negotiated = timeout(Duration::from_secs(5), async {
                        session.send(&Frame::Multiplex).await?;
                        ensure!(
                            matches!(session.recv().await?, Frame::MultiplexReady),
                            "multiplex unavailable"
                        );
                        Ok::<_, anyhow::Error>(())
                    })
                    .await;
                    if matches!(negotiated, Ok(Ok(()))) {
                        Ok(Some(
                            crate::multiplex::Client::start(
                                session.link,
                                session.cipher,
                                &self.cancel,
                            )
                            .await?,
                        ))
                    } else {
                        Ok::<_, anyhow::Error>(None)
                    }
                })
                .await;
                let (peer, failed, delay) = match opened {
                    Ok(Ok(peer)) => (peer, false, Duration::from_secs(60)),
                    _ => (
                        None,
                        true,
                        Duration::from_millis(2_000 + rand::random::<u8>() as u64),
                    ),
                };
                *entry = Some(PoolEntry {
                    peer,
                    failed,
                    retry_after: Instant::now() + delay,
                });
            }
            let entry = entry.as_ref().expect("negotiated pool entry");
            ensure!(!entry.failed, "carrier temporarily unavailable");
            entry.peer.clone()
        };
        if let Some(peer) = peer {
            let (link, headers) =
                timeout(Duration::from_secs(30), peer.open_with_headers()).await??;
            Ok(Session {
                link,
                pending_headers: (!endpoint.transport.is_polling()).then_some(headers),
                cipher: Cipher::multiplexed(),
                peer: Some(peer),
                receive_deadline: tokio::time::Instant::now() + Duration::from_secs(35),
            })
        } else {
            timeout(Duration::from_secs(15), authenticate(profile, endpoint)).await?
        }
    }
}
// Slow streaming flows probe the exact carrier shard without opening a
// destination or consuming another Worker upgrade.
async fn probe_carrier_reply(peer: &crate::multiplex::Client) -> Result<()> {
    timeout(Duration::from_secs(1), async {
        let mut probe = Session {
            pending_headers: None,
            link: peer.open().await?,
            cipher: Cipher::multiplexed(),
            peer: None,
            receive_deadline: tokio::time::Instant::now() + Duration::from_secs(1),
        };
        probe.send(&Frame::Probe).await?;
        ensure!(
            matches!(probe.recv().await?, Frame::Pong),
            "carrier probe rejected"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}
async fn probe_carrier(peer: crate::multiplex::Client) -> Result<()> {
    let received = peer.received_bytes();
    let replied = probe_carrier_reply(&peer).await.is_ok();
    // A congested streaming carrier may deliver DATA before its probe reply.
    // Preserve that progressing carrier just as the H2 heartbeat does; one late
    // probe must not send every flow into simultaneous recovery.
    let progressing = !peer.is_closed() && peer.received_bytes() != received;
    if !replied && progressing {
        crate::diagnostics::record(0, "health_probe_carrier_progressing");
    }
    ensure!(replied || progressing, "warm carrier unresponsive");
    Ok(())
}
async fn carrier_health_failure(peer: Option<crate::multiplex::Client>) -> Result<Frame> {
    if let Some(peer) = peer {
        tokio::time::sleep(Duration::from_secs(2)).await;
        probe_carrier(peer).await?;
    }
    // Responsive carriers retain the destination's normal deadline.
    std::future::pending::<Result<Frame>>().await
}

struct Session {
    link: Link,
    pending_headers: Option<tokio::sync::oneshot::Receiver<()>>,
    cipher: Cipher,
    peer: Option<crate::multiplex::Client>,
    receive_deadline: tokio::time::Instant,
}
impl Session {
    async fn flush_close(&mut self, mut earlier_pings: usize) -> Result<()> {
        // PING follows all prior frames on this stream. Only its matching PONG
        // confirms the peer processed the final cumulative ACK and upload FIN.
        self.send(&Frame::Ping).await?;
        loop {
            match self.recv().await? {
                Frame::Pong if earlier_pings == 0 => return Ok(()),
                Frame::Pong => earlier_pings -= 1,
                Frame::Ping => self.send(&Frame::Pong).await?,
                Frame::Ack { .. } => {}
                _ => bail!("unexpected frame during shutdown"),
            }
        }
    }

    async fn recv_open_reply(&mut self, check_carrier: bool) -> Result<Frame> {
        let peer = self.peer.clone().filter(|_| check_carrier);
        tokio::select! {
            biased;
            reply = self.recv() => reply,
            failed = carrier_health_failure(peer) => failed,
        }
    }
    async fn send(&mut self, f: &Frame) -> Result<()> {
        self.link.send(self.cipher.encrypt(&f.encode()?)?).await
    }
    async fn recv(&mut self) -> Result<Frame> {
        let b = tokio::time::timeout_at(self.receive_deadline, self.link.recv()).await??;
        let frame = Frame::decode(&self.cipher.decrypt(&b)?)?;
        self.receive_deadline = tokio::time::Instant::now() + Duration::from_secs(35);
        Ok(frame)
    }
}

async fn resolve_target(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    if crate::mac_egress::has_context() {
        return crate::mac_egress::resolve(host, port).await;
    }
    static DNS_LOOKUPS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let limiter = DNS_LOOKUPS
        .get_or_init(|| Arc::new(Semaphore::new(16)))
        .clone();
    let permit = timeout(Duration::from_secs(5), limiter.acquire_owned()).await??;
    let host = host.to_owned();
    let lookup = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        (host.as_str(), port)
            .to_socket_addrs()
            .map(|addresses| addresses.take(16).collect::<Vec<_>>())
    });
    let addresses = timeout(Duration::from_secs(10), lookup).await???;
    ensure!(!addresses.is_empty(), "destination did not resolve");
    Ok(addresses)
}

async fn connect_direct(host: &str, port: u16) -> Result<TcpStream> {
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    if crate::mac_egress::has_context() {
        return crate::mac_egress::connect_tcp(host, port).await;
    }
    let addresses = resolve_target(host, port).await?;
    let mut last_error = None;
    for address in addresses {
        match timeout(Duration::from_secs(5), TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => {
                last_error = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "direct connection timed out",
                ))
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| std::io::Error::other("direct connection failed"))
        .into())
}

async fn open_datagram_session(profile: &Profile, pool: &CarrierPool) -> Result<(Session, String)> {
    for endpoint in pool.preferred_endpoints(profile).await {
        let budget = pool.setup_budget(profile, endpoint).await;
        let attempt = async {
            let mut session = pool
                .open_request(profile, endpoint, &Frame::OpenDatagram)
                .await?;
            ensure!(
                matches!(
                    timeout(Duration::from_secs(10), session.recv()).await??,
                    Frame::DatagramReady
                ),
                "UDP rejected"
            );
            Ok::<_, anyhow::Error>((session, endpoint.id.clone()))
        };
        let attempt = if budget < Duration::from_secs(30) {
            match timeout(budget, attempt).await {
                Ok(result) => result,
                Err(_) => {
                    pool.performance
                        .lock()
                        .unwrap()
                        .failed(&endpoint.id, Instant::now());
                    pool.defer_stalled(endpoint).await;
                    Err(anyhow!("warm carrier setup stalled"))
                }
            }
        } else {
            attempt.await
        };
        if let Ok(session) = attempt {
            return Ok(session);
        }
    }
    bail!("no datagram carrier")
}

async fn authenticate(profile: &Profile, endpoint: &Endpoint) -> Result<Session> {
    let mut link = carrier::connect(endpoint).await?;
    let mut handshake =
        crypto::client_handshake(&profile.device_private_key, &profile.server_public_key)?;
    let mut b = vec![0; 60_024];
    let n = handshake.write_message(&[], &mut b)?;
    link.send(b[..n].to_vec()).await?;
    let reply = timeout(Duration::from_secs(10), link.recv()).await??;
    handshake.read_message(&reply, &mut b)?;
    let mut s = Session {
        link,
        pending_headers: None,
        cipher: Cipher::new(handshake.into_stateless_transport_mode()?),
        peer: None,
        receive_deadline: tokio::time::Instant::now() + Duration::from_secs(35),
    };
    s.send(&Frame::Auth {
        token: profile.tunnel_token.clone(),
    })
    .await?;
    Ok(s)
}
async fn open_session(
    profile: &Profile,
    host: &str,
    port: u16,
    pool: &CarrierPool,
) -> Result<(Session, String, String, String)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut first = true;
    loop {
        let mut rejected = false;
        let attempt = open_session_once(profile, host, port, pool, &mut rejected);
        let result = if first {
            attempt.await
        } else {
            tokio::time::timeout_at(deadline, attempt)
                .await
                .map_err(|_| anyhow!("endpoint recovery deadline elapsed"))?
        };
        if result.is_ok()
            || rejected
            || profile.manual_endpoint.is_some()
            || tokio::time::Instant::now() >= deadline
        {
            return result;
        }
        if first {
            crate::diagnostics::record(0, "flow_setup_waiting_for_recovery");
        }
        first = false;
        // A radio handoff can leave every carrier in shared failure backoff.
        // Keep the new application's socket open while that backoff expires,
        // without another handshake per caller or retries of a remote rejection.
        tokio::time::sleep_until(
            (tokio::time::Instant::now() + Duration::from_millis(200)).min(deadline),
        )
        .await;
    }
}
async fn open_session_once(
    profile: &Profile,
    host: &str,
    port: u16,
    pool: &CarrierPool,
    rejected: &mut bool,
) -> Result<(Session, String, String, String)> {
    for endpoint in pool.preferred_endpoints(profile).await {
        let budget = pool.setup_budget(profile, endpoint).await;
        let fast_fallback = budget < Duration::from_secs(30);
        let setup_deadline = tokio::time::Instant::now() + budget;
        let attempt = async {
            let request = Frame::Open {
                host: host.into(),
                port,
            };
            let setup = pool.open_request(profile, endpoint, &request);
            let mut s = if fast_fallback {
                tokio::time::timeout_at(setup_deadline, setup)
                    .await
                    .map_err(|_| anyhow!("warm carrier setup stalled"))??
            } else {
                setup.await?
            };
            // A streaming peer has accepted this logical stream. Keep the
            // destination's deadline while that same peer answers probes.
            // Timing out the whole Open at two seconds would cancel the probe
            // before it starts and duplicate a slow dial on another route.
            let check_carrier =
                fast_fallback && s.peer.is_some() && !endpoint.transport.is_polling();
            let reply = if fast_fallback && !check_carrier {
                tokio::time::timeout_at(setup_deadline, s.recv())
                    .await
                    .map_err(|_| anyhow!("warm carrier setup stalled"))?
            } else {
                timeout(Duration::from_secs(30), s.recv_open_reply(check_carrier)).await?
            };
            let reply = match reply {
                Ok(reply) => reply,
                Err(error) => {
                    // Older servers close only the logical stream on target
                    // refusal. A live multiplex peer distinguishes that from
                    // loss of the carrier; do not keep retrying the destination.
                    if error.to_string() != "warm carrier unresponsive" {
                        *rejected |= match &s.peer {
                            Some(peer) => probe_carrier_reply(peer).await.is_ok(),
                            None => true,
                        };
                    }
                    return Err(error);
                }
            };
            match reply {
                Frame::Opened { id, secret } => Ok((s, id, secret, endpoint.id.clone())),
                _ => {
                    *rejected = true;
                    bail!("open rejected");
                }
            }
        }
        .await;
        if attempt.as_ref().is_err_and(|error| {
            matches!(
                error.to_string().as_str(),
                "warm carrier unresponsive" | "warm carrier setup stalled"
            )
        }) {
            crate::diagnostics::record(0, "flow_setup_carrier_unresponsive");
            pool.performance
                .lock()
                .unwrap()
                .failed(&endpoint.id, Instant::now());
            pool.defer_stalled(endpoint).await;
        }
        if let Ok(v) = attempt {
            return Ok(v);
        }
    }
    bail!("no authorized endpoint available")
}
#[allow(clippy::too_many_arguments)]
async fn resume_with_retry(
    profiles: &watch::Receiver<Arc<Profile>>,
    id: &str,
    secret: &str,
    received: u64,
    acknowledged: u64,
    uploaded: u64,
    status: &watch::Sender<ClientStatus>,
    pool: &CarrierPool,
) -> Result<(Session, u64, String)> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(25) {
        let profile = profiles.borrow().clone();
        profile.ensure_policy_current()?;
        for endpoint in pool.preferred_endpoints(&profile).await {
            let attempt = timeout(
                Duration::from_secs(25)
                    .saturating_sub(start.elapsed())
                    .min(Duration::from_secs(5)),
                async {
                    let mut s = pool.session(&profile, endpoint).await?;
                    s.send(&Frame::Resume {
                        id: id.into(),
                        secret: secret.into(),
                        received,
                    })
                    .await?;
                    let remote_uploaded = match timeout(Duration::from_secs(5), s.recv()).await?? {
                        Frame::Resumed {
                            uploaded: remote_uploaded,
                        } => {
                            ensure!(
                                remote_uploaded >= acknowledged && remote_uploaded <= uploaded,
                                "invalid resume offset"
                            );
                            remote_uploaded
                        }
                        _ => bail!("resume rejected"),
                    };
                    Ok::<_, anyhow::Error>((s, remote_uploaded))
                },
            )
            .await;
            if let Ok(Ok(s)) = attempt {
                status.send_modify(|v| {
                    v.endpoint = Some(endpoint.id.clone());
                });
                return Ok((s.0, s.1, endpoint.id.clone()));
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    bail!("session resumption expired")
}
async fn socks_request(s: &mut TcpStream) -> Result<(String, u16, u8)> {
    let mut greeting = [0; 2];
    s.read_exact(&mut greeting).await?;
    ensure!(
        greeting[0] == 5 && greeting[1] > 0,
        "invalid SOCKS greeting"
    );
    let mut methods = vec![0; greeting[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 255]).await?;
        bail!("unsupported authentication")
    };
    s.write_all(&[5, 0]).await?;
    let mut header = [0; 4];
    s.read_exact(&mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        bail!("only CONNECT and UDP ASSOCIATE are available")
    }
    let host = match header[3] {
        1 => {
            let mut b = [0; 4];
            s.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        4 => {
            let mut b = [0; 16];
            s.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        3 => {
            let n = s.read_u8().await? as usize;
            ensure!(n > 0, "empty hostname");
            let mut b = vec![0; n];
            s.read_exact(&mut b).await?;
            String::from_utf8(b)?
        }
        _ => bail!("invalid address type"),
    };
    let port = s.read_u16().await?;
    // Consume a well-formed request before rejecting BIND. Closing a Windows
    // socket with unread request bytes can reset it and discard the reply.
    if !matches!(header[1], 1 | 3) {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        bail!("only CONNECT and UDP ASSOCIATE are available")
    }
    ensure!(port != 0 || header[1] == 3, "invalid port");
    Ok((host, port, header[1]))
}

async fn serve_udp(
    mut control: TcpStream,
    source_port: u16,
    profile: &Profile,
    status: &watch::Sender<ClientStatus>,
    routing: &RoutingRules,
    pool: &CarrierPool,
) -> Result<()> {
    let peer = control.peer_addr()?;
    let bind = if peer.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let socket = tokio::net::UdpSocket::bind(bind).await?;
    // Tunnel-only associations need just the local relay. Never allocate
    // wildcard sockets or direct receive buffers unless a bypass is configured.
    let (direct_v4, direct_v6) = if routing.bypass.is_empty() {
        (None, None)
    } else {
        #[cfg(any(target_os = "macos", target_os = "linux", windows))]
        let pair = (
            crate::mac_egress::udp_socket(true).await?,
            crate::mac_egress::udp_socket(false).await.ok(),
        );
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        let pair = (
            tokio::net::UdpSocket::bind("0.0.0.0:0").await?,
            tokio::net::UdpSocket::bind("[::]:0").await.ok(),
        );
        (Some(pair.0), pair.1)
    };
    let mut session: Option<(Session, String)> = None;
    if routing.bypass.is_empty() {
        match timeout(
            Duration::from_secs(20),
            open_datagram_session(profile, pool),
        )
        .await
        {
            Ok(Ok(opened)) => session = Some(opened),
            _ => {
                control.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                bail!("no datagram carrier")
            }
        }
    }
    let address = socket.local_addr()?;
    let mut response = vec![5, 0, 0];
    encode_address(address, &mut response);
    control.write_all(&response).await?;
    status.send_modify(|v| match &session {
        Some((_, endpoint)) => {
            v.state = "connected".into();
            v.endpoint = Some(endpoint.clone());
        }
        None => {
            v.state = "connected_udp".into();
            v.endpoint = None;
        }
    });
    let mut owner = (source_port != 0).then(|| SocketAddr::new(peer.ip(), source_port));
    let mut direct_peers: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut buffer = vec![0; CHUNK + 300];
    let mut direct_v4_buffer = vec![0; if direct_v4.is_some() { CHUNK + 300 } else { 0 }];
    let mut direct_v6_buffer = vec![0; if direct_v6.is_some() { CHUNK + 300 } else { 0 }];
    let mut tcp = [0; 1];
    let mut heartbeat = tokio::time::interval(Duration::from_secs(10));
    loop {
        tokio::select! {
            read=control.read(&mut tcp)=>{let _=read?;break},
            received=socket.recv_from(&mut buffer)=>{
                let(n,from)=received?;
                if owner == Some(from) || (owner.is_none() && from.ip()==peer.ip()) {
                    let Ok((host,port,bytes))=decode_udp(&buffer[..n]) else { continue; };
                    owner=Some(from);
                    if routing.matches_host(&host) {
                        let targets = match timeout(Duration::from_secs(5), resolve_target(&host,port)).await {
                            Ok(Ok(targets)) => targets,
                            _ => continue,
                        };
                        let now=Instant::now();
                        direct_peers.retain(|_,expires| *expires>now);
                        let mut sent_to = None;
                        for target in targets {
                            if !direct_peers.contains_key(&target) && direct_peers.len()>=256 { break; }
                            let direct = if target.is_ipv4() { &direct_v4 } else { &direct_v6 };
                            let Some(direct) = direct else { continue; };
                            let sent = direct.send_to(&bytes, target).await;
                            if sent.is_ok() { sent_to=Some(target); break; }
                        }
                        if let Some(target)=sent_to { direct_peers.insert(target,now+Duration::from_secs(60)); }
                    } else {
                        if session.is_none() {
                            let opened=timeout(Duration::from_secs(20),open_datagram_session(profile, pool)).await;
                            match opened {
                                Ok(Ok(opened))=>{
                                    let endpoint=opened.1.clone();
                                    session=Some(opened);
                                    status.send_modify(|v|{v.endpoint=Some(endpoint);v.state="connected".into();});
                                },
                                _=>bail!("tunnel datagram connection failed"),
                            }
                        }
                        if let Some((upstream,_))=session.as_mut() {
                            upstream.send(&Frame::Datagram{host,port,bytes}).await?;
                        }
                    }
                }
            },
            received=async {
                match direct_v4.as_ref() {
                    Some(v4)=>v4.recv_from(&mut direct_v4_buffer).await,
                    None=>std::future::pending().await,
                }
            }=>{
                let(n,from)=received?;
                if direct_peers.get(&from).is_some_and(|expires| *expires>Instant::now()) {
                    if let Some(owner)=owner {
                        let mut out=vec![0,0,0];
                        encode_address(from,&mut out);
                        out.extend_from_slice(&direct_v4_buffer[..n]);
                        let _=socket.send_to(&out,owner).await;
                    }
                }
            },
            received=async {
                match direct_v6.as_ref() {
                    Some(v6)=>v6.recv_from(&mut direct_v6_buffer).await.map(Some),
                    None=>std::future::pending().await,
                }
            }=>{
                let Some((n,from))=received? else { continue; };
                if direct_peers.get(&from).is_some_and(|expires| *expires>Instant::now()) {
                    if let Some(owner)=owner {
                        let mut out=vec![0,0,0];
                        encode_address(from,&mut out);
                        out.extend_from_slice(&direct_v6_buffer[..n]);
                        let _=socket.send_to(&out,owner).await;
                    }
                }
            },
            _=heartbeat.tick(),if session.is_some()=>{
                if let Some((upstream,_))=session.as_mut(){upstream.send(&Frame::Ping).await?;}
            },
            frame=async { match session.as_mut() { Some((upstream,_))=>upstream.recv().await.map(Some),None=>std::future::pending().await } }=>{
                match frame? {
                    Some(Frame::Datagram{host,port,bytes})=>if let Some(owner)=owner{let ip:std::net::IpAddr=host.parse()?;let mut out=vec![0,0,0];encode_address(SocketAddr::new(ip,port),&mut out);out.extend_from_slice(&bytes);socket.send_to(&out,owner).await?;},
                    Some(Frame::Ping)=>if let Some((upstream,_))=session.as_mut(){upstream.send(&Frame::Pong).await?;},
                    Some(Frame::Pong)=>{},
                    Some(_)=>bail!("unexpected datagram frame"),
                    None=>{}
                }
            }
        }
    }
    if let Some((mut session, _)) = session {
        let _ = session.send(&Frame::Fin { offset: 0 }).await;
    }
    Ok(())
}
pub(crate) fn encode_address(address: SocketAddr, out: &mut Vec<u8>) {
    match address.ip() {
        std::net::IpAddr::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&address.port().to_be_bytes());
}
pub(crate) fn decode_udp(b: &[u8]) -> Result<(String, u16, Vec<u8>)> {
    ensure!(
        b.len() >= 7 && b[0..3] == [0, 0, 0],
        "fragmented or invalid SOCKS datagram"
    );
    let (host, offset) = match b[3] {
        1 => {
            ensure!(b.len() >= 10, "short IPv4 datagram");
            (
                std::net::Ipv4Addr::new(b[4], b[5], b[6], b[7]).to_string(),
                8,
            )
        }
        4 => {
            ensure!(b.len() >= 22, "short IPv6 datagram");
            let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&b[4..20])?);
            (ip.to_string(), 20)
        }
        3 => {
            let n = b[4] as usize;
            ensure!(n > 0 && b.len() >= 7 + n, "short hostname datagram");
            (String::from_utf8(b[5..5 + n].to_vec())?, 5 + n)
        }
        _ => bail!("invalid address"),
    };
    let port = u16::from_be_bytes(b[offset..offset + 2].try_into()?);
    let bytes = &b[offset + 2..];
    ensure!(
        port != 0 && !bytes.is_empty() && bytes.len() <= CHUNK,
        "invalid datagram payload"
    );
    Ok((host, port, bytes.to_vec()))
}

async fn probe_endpoint(profile: &Profile, endpoint: &Endpoint) -> Result<Duration> {
    let begin = Instant::now();
    // Cold probes include DNS, TLS, path qualification and Noise authentication.
    // Keep established-carrier probes short, but do not discard a working cold
    // transport simply because its initial setup takes more than three seconds.
    let budget = if endpoint.transport.is_polling() {
        16
    } else {
        10
    };
    timeout(Duration::from_secs(budget), async {
        let mut session = authenticate(profile, endpoint).await?;
        session.send(&Frame::Probe).await?;
        ensure!(matches!(session.recv().await?, Frame::Pong), "probe failed");
        Ok::<_, anyhow::Error>(begin.elapsed())
    })
    .await?
}

/// Measure authenticated reachability without opening a target or consuming a lease.
/// Honors the manual transport pin and never substitutes another exit identity.
pub async fn probe_profile(profile: &Profile) -> Result<Duration> {
    profile.validate()?;
    profile.ensure_policy_current()?;
    let best = race_candidates(profile, None, true)
        .await
        .into_iter()
        .map(|(_, elapsed)| elapsed)
        .filter(|&elapsed| elapsed != Duration::MAX)
        .min()
        .ok_or_else(|| anyhow!("no authenticated server transport is reachable"))?;
    profile.ensure_policy_current()?;
    Ok(best)
}

async fn score_candidate(
    profile: &Profile,
    endpoint: &Endpoint,
    pool: Option<&CarrierPool>,
) -> (String, Duration) {
    let score = async {
        if let Some(pool) = pool {
            if let Ok(elapsed) = pool.probe_existing(endpoint).await {
                return Ok(elapsed);
            }
            let begin = Instant::now();
            // Reuse the authenticated carrier instead of repeating the
            // upgrade and handshake for the first application request.
            let budget = if endpoint.transport.is_polling() {
                16
            } else {
                10
            };
            return timeout(Duration::from_secs(budget), async {
                let mut session = pool.session_at(profile, endpoint, 0).await?;
                session.send(&Frame::Probe).await?;
                ensure!(matches!(session.recv().await?, Frame::Pong), "probe failed");
                Ok::<_, anyhow::Error>(begin.elapsed())
            })
            .await?;
        }
        probe_endpoint(profile, endpoint).await
    }
    .await
    .unwrap_or(Duration::MAX);
    (endpoint.id.clone(), score)
}

/// Race only signed/profile-approved carriers. Four silent first choices must
/// not monopolize all negotiation slots. Stagger further groups while no reply
/// arrives, never exceeding the 16-endpoint profile cap. No application data
/// or target CONNECT is sent in parallel.
async fn race_candidates(
    profile: &Profile,
    pool: Option<&CarrierPool>,
    stop_early: bool,
) -> Vec<(String, Duration)> {
    use futures_util::{stream::FuturesUnordered, StreamExt};
    use tokio::time::{sleep_until, Instant};
    const STEP: Duration = Duration::from_millis(250);
    let mut candidates = profile.selected_endpoints();
    candidates.sort_by_key(|e| e.transport.is_polling());
    let mut pending = VecDeque::from(candidates);
    let mut running = FuturesUnordered::new();
    let mut scores = Vec::new();
    let start = Instant::now();
    let mut deadline = start + Duration::from_secs(20);
    let mut next_batch = start + STEP;
    let polling_at = start + Duration::from_millis(1250);
    let mut polling_started = false;
    let mut limit = 4;
    let mut qualified = false;
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let mut wake = deadline;
        while let Some(endpoint) = pending.front() {
            if endpoint.transport.is_polling() {
                if qualified {
                    pending.clear();
                    break;
                }
                // Do not pay for provider polling when streaming works. Start
                // it early when streaming is silent or has already failed.
                if !polling_started && !running.is_empty() && now < polling_at {
                    wake = wake.min(polling_at);
                    break;
                }
                polling_started = true;
            }
            if running.len() >= limit {
                if !qualified || !stop_early {
                    wake = wake.min(next_batch);
                }
                break;
            }
            let endpoint = pending.pop_front().expect("nonempty pending queue");
            running.push(score_candidate(profile, endpoint, pool));
        }
        if running.is_empty() {
            break;
        }
        tokio::select! {
            result = running.next() => {
                let Some(observation) = result else { break; };
                if observation.1 != Duration::MAX && !qualified {
                    qualified = true;
                    if stop_early { deadline = deadline.min(Instant::now() + STEP); }
                }
                if let Some(pool) = pool {
                    if profile.endpoints.iter().any(|e| e.id == observation.0 && !e.transport.is_polling()) {
                        pool.cold_seen.lock().await.insert(observation.0.clone());
                    }
                }
                scores.push(observation);
            }
            _ = sleep_until(wake) => {
                if wake >= next_batch {
                    limit += 4;
                    next_batch = Instant::now() + STEP;
                }
            }
        }
    }
    scores
}
#[cfg(test)]
async fn measure_candidates(profile: &Profile, pool: &CarrierPool) -> Profile {
    qualify_candidates(profile, pool).await.0
}

async fn qualify_candidates(profile: &Profile, pool: &CarrierPool) -> (Profile, bool) {
    let (mut selected, qualified) = measure_candidates_latency(profile, pool).await;
    if !qualified || profile.manual_endpoint.is_some() {
        return (selected, qualified);
    }
    let mut all: Vec<String> = selected.endpoints.iter().map(|e| e.id.clone()).collect();
    if let Some(current) = profile.endpoints.first() {
        if let Some(index) = all.iter().position(|id| id == &current.id) {
            let id = all.remove(index);
            all.insert(0, id);
        }
    }
    let mut streaming = Vec::new();
    // Bulk sampling must never warm a silent route or delay initial readiness.
    for id in &all {
        if let Some(endpoint) = selected
            .endpoints
            .iter()
            .find(|e| &e.id == id && !e.transport.is_polling())
        {
            if pool.existing(endpoint).await.is_some() {
                streaming.push(id.clone());
            }
        }
    }
    if streaming.len() < 2 {
        return (selected, qualified);
    }
    let comparisons = {
        let mut performance = pool.performance.lock().unwrap();
        performance.retain(&all);
        use std::hash::{Hash, Hasher};
        for endpoint in &selected.endpoints {
            if let Ok(bytes) = serde_json::to_vec(endpoint) {
                let mut fingerprint = std::collections::hash_map::DefaultHasher::new();
                bytes.hash(&mut fingerprint);
                performance.version(&endpoint.id, fingerprint.finish());
            }
        }
        performance
            .comparison(&streaming, Instant::now())
            .unwrap_or_default()
    };
    // Sequential bounded samples avoid competing with each other for the same bandwidth.
    // Only streaming transports are sampled; polling keeps passive observations and ping fallback.
    for id in comparisons {
        if let Some(endpoint) = selected.endpoints.iter().find(|e| e.id == id) {
            let result = timeout(
                Duration::from_secs(6),
                performance_probe(&selected, endpoint, pool),
            )
            .await;
            let mut performance = pool.performance.lock().unwrap();
            match result {
                Ok(Ok(Some((first, elapsed)))) => performance.record(
                    &id,
                    first,
                    elapsed,
                    crate::adaptive::PROBE_BYTES,
                    false,
                    Instant::now(),
                ),
                Ok(Ok(None)) => {} // busy or older server: retain normal transport selection
                _ if selected.endpoints.first().is_some_and(|e| e.id == id) => {
                    performance.failed(&id, Instant::now())
                }
                _ => performance.cooldown(&id, Instant::now()),
            }
        }
    }
    let preference = {
        let mut performance = pool.performance.lock().unwrap();
        let now = Instant::now();
        let preferred = performance.preferred(now);
        let current = preferred
            .as_deref()
            .or_else(|| selected.endpoints.first().map(|e| e.id.as_str()));
        let mut ranking = all.clone();
        if let Some(index) = current.and_then(|id| ranking.iter().position(|key| key == id)) {
            let id = ranking.remove(index);
            ranking.insert(0, id);
        }
        performance.choose(&ranking, now).or(preferred)
    };
    if let Some(id) = preference {
        if let Some(index) = selected.endpoints.iter().position(|e| e.id == id) {
            if index != 0 {
                selected.endpoints.swap(0, index);
                crate::diagnostics::record(0, "performance_endpoint_selected");
            }
        }
    }
    (selected, qualified)
}

async fn performance_probe(
    profile: &Profile,
    endpoint: &Endpoint,
    pool: &CarrierPool,
) -> Result<Option<(Duration, Duration)>> {
    let mut session = pool.session_at(profile, endpoint, 0).await?;
    let begin = Instant::now();
    session.send(&Frame::PerformanceProbe).await?;
    let ready = session.recv().await;
    match ready {
        Ok(Frame::PerformanceReady { bytes }) if bytes as usize == crate::adaptive::PROBE_BYTES => {
        }
        Ok(Frame::Error { code }) if code == "performance_busy" => {
            crate::diagnostics::record(0, "performance_probe_limited");
            return Ok(None);
        }
        _ => {
            // Extension rejection on an isolated stream must not cool down an otherwise healthy v1 carrier.
            if pool.probe_existing(endpoint).await.is_ok() {
                pool.performance
                    .lock()
                    .unwrap()
                    .unsupported(&endpoint.id, Instant::now());
                crate::diagnostics::record(0, "performance_probe_unsupported");
                return Ok(None);
            }
            bail!("performance negotiation failed");
        }
    }
    let mut received = 0usize;
    let mut first = None;
    loop {
        match session.recv().await? {
            Frame::Data { offset, bytes } => {
                ensure!(
                    offset == received as u64 && !bytes.is_empty() && bytes.len() <= CHUNK,
                    "invalid performance data"
                );
                received = received
                    .checked_add(bytes.len())
                    .ok_or_else(|| anyhow!("performance overflow"))?;
                ensure!(
                    received <= crate::adaptive::PROBE_BYTES,
                    "performance response too large"
                );
                first.get_or_insert_with(|| begin.elapsed());
            }
            Frame::Fin { offset } => {
                ensure!(
                    received == crate::adaptive::PROBE_BYTES && offset == received as u64,
                    "incomplete performance sample"
                );
                let first = first.ok_or_else(|| anyhow!("empty performance sample"))?;
                let transfer = begin
                    .elapsed()
                    .saturating_sub(first)
                    .max(Duration::from_micros(1));
                session.send(&Frame::Ack { offset }).await?;
                ensure!(
                    matches!(session.recv().await?, Frame::Pong),
                    "performance receipt not confirmed"
                );
                crate::diagnostics::record(0, "performance_probe_completed");
                return Ok(Some((first, transfer)));
            }
            _ => bail!("unexpected performance response"),
        }
    }
}

async fn measure_candidates_latency(profile: &Profile, pool: &CarrierPool) -> (Profile, bool) {
    use futures_util::{stream, StreamExt};
    if profile.manual_endpoint.is_some() {
        let valid = race_candidates(profile, Some(pool), true)
            .await
            .into_iter()
            .any(|(_, elapsed)| elapsed != Duration::MAX);
        return (
            profile.clone(),
            valid && profile.ensure_policy_current().is_ok(),
        );
    }
    let cold_age = pool.last_cold_probe.lock().await.elapsed();
    let seen = {
        let mut seen = pool.cold_seen.lock().await;
        if cold_age >= Duration::from_secs(15 * 60) {
            seen.clear();
        }
        seen.retain(|id| profile.endpoints.iter().any(|e| &e.id == id));
        seen.clone()
    };
    // An outer deadline can cancel later candidates before their inner timeout.
    // Keep those candidates pending; a single warm carrier must not hide them.
    let incomplete = profile
        .endpoints
        .iter()
        .any(|e| e.transport != crate::Transport::HttpsPolling && !seen.contains(&e.id));
    let mut warm_scores = Vec::new();
    // A healthy authenticated streaming carrier can be measured without a
    // new provider invocation. Requalify cold alternatives every 15 minutes,
    // or immediately when all warm carriers fail. Healthy polling fallbacks
    // recheck streaming at a bounded five-minute cadence.
    if pool.last_cold_probe.lock().await.elapsed() < Duration::from_secs(15 * 60) {
        let warm = profile
            .endpoints
            .iter()
            .enumerate()
            .filter(|(_, endpoint)| !endpoint.transport.is_polling())
            .map(|(index, endpoint)| async move {
                pool.probe_existing(endpoint)
                    .await
                    .ok()
                    .map(|latency| (index, latency))
            })
            .collect::<Vec<_>>();
        let live: Vec<_> = stream::iter(warm)
            .buffer_unordered(4)
            .filter_map(std::future::ready)
            .collect()
            .await;
        warm_scores.extend(
            live.iter()
                .map(|(index, latency)| (profile.endpoints[*index].id.clone(), *latency)),
        );
        if let Some(&(best, best_latency)) = live
            .iter()
            .min_by_key(|(_, latency)| *latency)
            .filter(|_| !incomplete)
        {
            let keep = live
                .iter()
                .find(|(index, _)| *index == 0)
                .is_some_and(|(_, current)| keep_current_endpoint(*current, best_latency));
            let mut selected = profile.clone();
            if !keep {
                selected.endpoints.swap(0, best);
            }
            return (selected, profile.ensure_policy_current().is_ok());
        }
    }
    // A healthy polling fallback must not spend new Worker upgrades testing
    // blocked streaming paths every 30 seconds. Failed carriers bypass this
    // quiet period; actual flow establishment still tries signed alternatives.
    if !incomplete && pool.last_cold_probe.lock().await.elapsed() < Duration::from_secs(300) {
        for (index, endpoint) in profile
            .endpoints
            .iter()
            .enumerate()
            .filter(|(_, e)| e.transport.is_polling())
        {
            if pool.probe_existing(endpoint).await.is_ok() {
                let mut selected = profile.clone();
                selected.endpoints.swap(0, index);
                return (selected, profile.ensure_policy_current().is_ok());
            }
        }
    }
    *pool.last_cold_probe.lock().await = Instant::now();
    let mut scores = warm_scores;
    // Use the current staggered race; completed observations advance the pending sweep.
    // Once a working carrier is warm, spend the next bounded round on routes
    // whose prior staggered race was cancelled, rather than letting that same
    // fast carrier cancel every later alternative. Never delay first readiness.
    let mut discovery = profile.clone();
    let continuing_sweep = incomplete && !scores.is_empty();
    if continuing_sweep {
        discovery.endpoints.retain(|endpoint| {
            !endpoint.transport.is_polling()
                && !seen.contains(&endpoint.id)
                && !scores.iter().any(|(id, _)| id == &endpoint.id)
        });
    }
    let observed = if discovery.endpoints.is_empty() {
        Vec::new()
    } else {
        race_candidates(&discovery, Some(pool), !continuing_sweep).await
    };
    for (id, elapsed) in observed {
        if profile
            .endpoints
            .iter()
            .any(|e| e.id == id && !e.transport.is_polling())
        {
            pool.cold_seen.lock().await.insert(id.clone());
        }
        if let Some(existing) = scores.iter_mut().find(|(key, _)| *key == id) {
            if elapsed != Duration::MAX {
                existing.1 = elapsed;
            }
        } else {
            scores.push((id, elapsed));
        }
    }
    let mut selected = profile.clone();
    selected.endpoints.sort_by_key(|endpoint| {
        let latency = scores
            .iter()
            .find(|(id, _)| id == &endpoint.id)
            .map(|(_, s)| *s)
            .unwrap_or(Duration::MAX);
        endpoint_rank(endpoint.transport, latency)
    });
    if let (Some(current), Some(best)) = (profile.endpoints.first(), selected.endpoints.first()) {
        let current_score = scores
            .iter()
            .find(|(id, _)| id == &current.id)
            .map(|(_, score)| *score)
            .unwrap_or(Duration::MAX);
        let best_score = scores
            .iter()
            .find(|(id, _)| id == &best.id)
            .map(|(_, score)| *score)
            .unwrap_or(Duration::MAX);
        if endpoint_rank(current.transport, current_score).0
            == endpoint_rank(best.transport, best_score).0
            && keep_current_endpoint(current_score, best_score)
        {
            if let Some(index) = selected
                .endpoints
                .iter()
                .position(|endpoint| endpoint.id == current.id)
            {
                selected.endpoints.swap(0, index);
            }
        }
    }
    let valid = scores.iter().any(|(_, elapsed)| *elapsed != Duration::MAX);
    (selected, valid && profile.ensure_policy_current().is_ok())
}
// Polling sends one record per HTTP round trip. A short handshake does not
// measure bulk throughput: use it as a fallback while a streaming carrier is
// reachable. Failed carriers still rank behind every reachable carrier.
fn endpoint_rank(transport: crate::profile::Transport, latency: Duration) -> (u8, Duration) {
    let tier = if latency == Duration::MAX {
        2
    } else if transport.is_polling() {
        1
    } else {
        0
    };
    (tier, latency)
}
fn carrier_reuse_rank(
    transport: crate::Transport,
    preferred: Option<crate::Transport>,
    warm: bool,
) -> u8 {
    let polling = transport.is_polling();
    let preferred_polling = preferred.is_some_and(crate::Transport::is_polling);
    if !polling && warm {
        0
    } else if !preferred_polling {
        if !polling {
            1
        } else if warm {
            2
        } else {
            3
        }
    } else if polling {
        if warm {
            1
        } else {
            2
        }
    } else {
        3
    }
}
fn keep_current_endpoint(current: Duration, best: Duration) -> bool {
    if best == Duration::MAX {
        return true;
    }
    current <= best.saturating_add((best / 100 * 15).max(Duration::from_millis(10)))
}
#[cfg(test)]
mod selection_tests {
    use super::*;
    #[test]
    fn one_recovering_flow_does_not_disconnect_healthy_flows() {
        let pool = CarrierPool::new(CancellationToken::new());
        let (status, current) = watch::channel(ClientStatus::default());
        let healthy = FlowActivity::new(&pool, &status);
        let mut recovering = FlowActivity::new(&pool, &status);
        recovering.recovery(true);
        assert_eq!(current.borrow().state, "connected");
        drop(healthy);
        assert_eq!(current.borrow().state, "reconnecting");
        recovering.recovery(false);
        assert_eq!(current.borrow().state, "connected");
        recovering.recovery(true);
        drop(recovering);
        assert_eq!(current.borrow().state, "ready");
        assert_eq!(pool.activity.lock().unwrap().recovering, 0);
        assert_eq!(pool.activity.lock().unwrap().recovery_attempts, 2);
    }

    #[test]
    fn local_download_backpressure_preserves_upload_ack_allowance() {
        let mut progress = UploadProgress::new();
        let deadline = progress.deadline;
        let blocked = deadline - Duration::from_secs(14);
        progress.local_backpressure(true, blocked);
        progress.local_backpressure(true, blocked + Duration::from_secs(5));
        // A browser pausing consumption for 20 seconds cannot drain queued
        // ACKs. It must still have its remaining 14-second progress budget.
        let released = blocked + Duration::from_secs(20);
        progress.local_backpressure(false, released);
        assert_eq!(progress.deadline, deadline + Duration::from_secs(20));
        assert_eq!(progress.deadline - released, Duration::from_secs(14));
        progress.local_backpressure(false, released + Duration::from_secs(1));
        assert_eq!(progress.deadline, deadline + Duration::from_secs(20));
        progress.progress();
        assert!(progress.paused.is_none());
    }

    #[test]
    fn warm_polling_cannot_pin_client_after_streaming_recovers() {
        use crate::Transport::*;
        assert!(
            carrier_reuse_rank(Websocket, Some(Websocket), false)
                < carrier_reuse_rank(HttpsPolling, Some(Websocket), true)
        );
        assert!(
            carrier_reuse_rank(Websocket, Some(HttpsPolling), true)
                < carrier_reuse_rank(HttpsPolling, Some(HttpsPolling), true)
        );
    }
    #[test]
    fn streaming_precedes_polling_but_unreachable_streaming_still_falls_back() {
        use crate::profile::Transport::*;
        assert!(
            endpoint_rank(Websocket, Duration::from_millis(400))
                < endpoint_rank(HttpsPolling, Duration::from_millis(50))
        );
        assert!(
            endpoint_rank(HttpsPolling, Duration::from_millis(50))
                < endpoint_rank(Websocket, Duration::MAX)
        );
        assert!(
            endpoint_rank(Tls, Duration::from_millis(50))
                < endpoint_rank(Quic, Duration::from_millis(100))
        );
    }
    #[test]
    fn endpoint_hysteresis_resists_jitter_but_replaces_failed_or_slow_ingress() {
        assert!(keep_current_endpoint(
            Duration::from_millis(45),
            Duration::from_millis(40)
        ));
        assert!(keep_current_endpoint(
            Duration::from_millis(112),
            Duration::from_millis(100)
        ));
        assert!(!keep_current_endpoint(
            Duration::from_millis(200),
            Duration::from_millis(40)
        ));
        assert!(!keep_current_endpoint(
            Duration::MAX,
            Duration::from_millis(40)
        ));
        assert!(keep_current_endpoint(Duration::MAX, Duration::MAX));
    }
}

#[cfg(test)]
mod long_lived_stream_tests {
    use super::*;
    use crate::{
        profile::{Endpoint, Transport},
        server::{AccessControl, DeviceIdentity, Server, ServerConfig},
    };
    use async_trait::async_trait;
    use axum::serve;
    use futures_util::{SinkExt, StreamExt};
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::{TcpListener, TcpStream},
        sync::{oneshot, watch},
    };
    use tokio_tungstenite::{accept_async, client_async, tungstenite::Message};

    struct TestAccess {
        public_key: String,
    }

    #[async_trait]
    impl AccessControl for TestAccess {
        async fn authenticate(&self, _token: &str) -> Result<DeviceIdentity> {
            Ok(DeviceIdentity {
                id: "stream-test-device".into(),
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

    #[derive(Clone)]
    struct FaultProxy {
        address: SocketAddr,
        active: Arc<Mutex<Vec<watch::Sender<bool>>>>,
        pause: watch::Sender<bool>,
    }

    impl FaultProxy {
        fn break_active_carriers(&self) {
            for close in self.active.lock().unwrap().iter() {
                let _ = close.send(true);
            }
        }
    }

    async fn start_fault_proxy(upstream: SocketAddr) -> std::io::Result<FaultProxy> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let active = Arc::new(Mutex::new(Vec::new()));
        let registry = active.clone();
        let (pause, _) = watch::channel(false);
        let paused = pause.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let Ok(mut server) = TcpStream::connect(upstream).await else {
                    continue;
                };
                client.set_nodelay(true).unwrap();
                server.set_nodelay(true).unwrap();
                let (close, mut closed) = watch::channel(false);
                {
                    let mut registry = registry.lock().unwrap();
                    registry.retain(|sender: &watch::Sender<bool>| sender.receiver_count() > 0);
                    registry.push(close);
                }
                let mut paused = paused.subscribe();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = closed.changed() => {},
                        _ = paused.changed() => { std::future::pending::<()>().await; },
                        _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {},
                    }
                });
            }
        });
        Ok(FaultProxy {
            address,
            active,
            pause,
        })
    }

    async fn socks_connect(proxy: SocketAddr, target: SocketAddr) -> Result<TcpStream> {
        let mut stream = TcpStream::connect(proxy).await?;
        stream.set_nodelay(true)?;
        stream.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).await?;
        ensure!(greeting == [5, 0], "SOCKS greeting failed");
        let ip = match target.ip() {
            IpAddr::V4(address) => address.octets().to_vec(),
            _ => bail!("test requires IPv4 loopback"),
        };
        stream.write_all(&[5, 1, 0, 1]).await?;
        stream.write_all(&ip).await?;
        stream.write_u16(target.port()).await?;
        let mut reply = [0; 10];
        stream.read_exact(&mut reply).await?;
        ensure!(reply[1] == 0, "SOCKS CONNECT failed");
        Ok(stream)
    }

    async fn read_http_headers(reader: &mut BufReader<TcpStream>) -> Result<()> {
        let mut line = Vec::new();
        let mut total = 0;
        loop {
            line.clear();
            let read = reader.read_until(b'\n', &mut line).await?;
            ensure!(read > 0, "SSE response closed before headers");
            total += read;
            ensure!(total <= 16 * 1024, "SSE response headers are too large");
            if line == b"\r\n" {
                return Ok(());
            }
        }
    }

    #[tokio::test]
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    async fn paused_local_download_does_not_recover_a_healthy_upload() -> Result<()> {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 8,
                max_flows: 8,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { serve(ingress, router).await });
        let profile = Profile {
            secret: false,
            version: 1,
            name: "paused local reader".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![Endpoint {
                id: "healthy".into(),
                url: format!("ws://{address}/transport/v1/ws"),
                transport: Transport::Websocket,
                certificate_der: None,
                ingress_token: None,
            }],
            manual_endpoint: None,
            policy: None,
        };
        let pool = Arc::new(CarrierPool::new(CancellationToken::new()));
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let target_address = target.local_addr()?;
        let echo = tokio::spawn(async move {
            let (socket, _) = target.accept().await.unwrap();
            socket2::SockRef::from(&socket)
                .set_send_buffer_size(16 * 1024)
                .unwrap();
            socket2::SockRef::from(&socket)
                .set_recv_buffer_size(16 * 1024)
                .unwrap();
            let (mut r, mut w) = socket.into_split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_address = proxy.local_addr()?;
        let (_profiles, rx) = watch::channel(Arc::new(profile));
        let (status, current) = watch::channel(ClientStatus::default());
        let serving_pool = pool.clone();
        let flow = tokio::spawn(async move {
            let (socket, _) = proxy.accept().await?;
            socket2::SockRef::from(&socket).set_send_buffer_size(16 * 1024)?;
            serve_socks(
                socket,
                rx,
                status,
                Arc::new(RoutingRules::default()),
                serving_pool,
                Arc::new(Semaphore::new(8 * 1024 * 1024 / CHUNK)),
                None,
            )
            .await
        });
        let client = socks_connect(proxy_address, target_address).await?;
        socket2::SockRef::from(&client).set_recv_buffer_size(32 * 1024)?;
        let payload = vec![0x51u8; 8 * 1024 * 1024];
        let (mut reader, mut writer) = client.into_split();
        let sent = payload.clone();
        let upload = tokio::spawn(async move { writer.write_all(&sent).await });
        // Fill the local receive window and keep it paused past the ACK
        // watchdog, but below the separate 30-second local-consumer deadline.
        tokio::time::sleep(Duration::from_secs(18)).await;
        assert!(
            !flow.is_finished(),
            "a paced local reader must not close the flow"
        );
        assert_eq!(current.borrow().state, "connected");
        assert_eq!(pool.activity.lock().unwrap().recovering, 0);
        assert_eq!(pool.activity.lock().unwrap().recovery_attempts, 0);
        let mut received = vec![0; payload.len()];
        timeout(Duration::from_secs(20), reader.read_exact(&mut received)).await??;
        upload.await??;
        assert_eq!(received, payload);
        assert_eq!(pool.activity.lock().unwrap().recovery_attempts, 0);
        pool.cancel.cancel();
        server.shutdown();
        flow.abort();
        echo.abort();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn new_connections_wait_for_transient_carrier_backoff() -> Result<()> {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 8,
                max_flows: 8,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { serve(ingress, router).await });
        let endpoint = Endpoint {
            id: "recovering".into(),
            url: format!("ws://{address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "radio recovery".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![endpoint.clone()],
            manual_endpoint: None,
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        pool.peers.lock().await.insert(
            serde_json::to_string(&endpoint)?,
            Arc::new(tokio::sync::Mutex::new(Some(PoolEntry {
                peer: None,
                failed: true,
                retry_after: Instant::now() + Duration::from_secs(1),
            }))),
        );
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let begin = Instant::now();
        let opened = timeout(
            Duration::from_secs(3),
            open_session(&profile, "127.0.0.1", target.local_addr()?.port(), &pool),
        )
        .await??;
        assert_eq!(opened.3, endpoint.id);
        assert!(begin.elapsed() >= Duration::from_millis(800));
        assert_eq!(server.capacity_snapshot().await.admitted_flows, 1);
        pool.cancel.cancel();
        server.shutdown();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn remote_open_rejection_is_not_retried_during_recovery_grace() -> Result<()> {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        // A closed local TCP port is not a deterministic 1s fixture: Winsock
        // may spend ~2s before reporting connection refusal. Reject the lease
        // immediately at the authenticated peer and count actual Open attempts.
        struct RejectAccess {
            public_key: String,
            attempts: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl AccessControl for RejectAccess {
            async fn authenticate(&self, _token: &str) -> Result<DeviceIdentity> {
                Ok(DeviceIdentity {
                    id: "rejection-test-device".into(),
                    public_key: self.public_key.clone(),
                })
            }
            async fn lease(&self, _device: &str, _id: &str) -> Result<()> {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                bail!("synthetic peer rejected open")
            }
            async fn charge(&self, _device: &str, _bytes: usize) -> Result<()> {
                Ok(())
            }
            async fn release(&self, _id: &str) {}
        }
        let attempts = Arc::new(AtomicUsize::new(0));
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 8,
                max_flows: 8,
            },
            Arc::new(RejectAccess {
                public_key: device_public,
                attempts: attempts.clone(),
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { serve(ingress, router).await });
        let endpoint = Endpoint {
            id: "recovering".into(),
            url: format!("ws://{address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "radio recovery".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![endpoint.clone()],
            manual_endpoint: None,
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        let port = 443;
        let opened = timeout(
            Duration::from_secs(1),
            open_session(&profile, "127.0.0.1", port, &pool),
        )
        .await?;
        assert!(opened.is_err(), "refused destination unexpectedly opened");
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "remote rejection must not be retried"
        );
        assert_eq!(server.capacity_snapshot().await.admitted_flows, 0);
        pool.cancel.cancel();
        server.shutdown();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn delayed_health_reply_preserves_a_progressing_carrier() -> Result<()> {
        let parent = CancellationToken::new();
        let (link, mut outgoing, incoming, _) = Link::channels();
        let (relay, server_io) = tokio::io::duplex(CHUNK * 8);
        let (mut reader, mut writer) = tokio::io::split(relay);
        let upload = tokio::spawn(async move {
            while let Some(bytes) = outgoing.recv().await {
                writer.write_all(&bytes).await?;
            }
            Ok::<_, anyhow::Error>(())
        });
        let download = tokio::spawn(async move {
            let mut bytes = vec![0; CHUNK];
            loop {
                let n = reader.read(&mut bytes).await?;
                if n == 0 {
                    break;
                }
                incoming
                    .send(Ok(bytes[..n].to_vec()))
                    .await
                    .map_err(|_| anyhow!("test peer closed"))?;
            }
            Ok::<_, anyhow::Error>(())
        });
        let stopped = parent.clone();
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await?;
            while let Some(request) = connection.accept().await {
                let (request, response) = request?;
                let mut stream = crate::multiplex::accept(request, response, &stopped)?;
                tokio::spawn(async move {
                    while let Ok(bytes) = stream.recv().await {
                        if matches!(Frame::decode(&bytes), Ok(Frame::Probe)) {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            break;
                        }
                        if stream.send(bytes).await.is_err() {
                            break;
                        }
                    }
                });
            }
            Ok::<_, anyhow::Error>(())
        });
        let peer = crate::multiplex::Client::start(link, Cipher::multiplexed(), &parent).await?;
        let mut stream = peer.open().await?;
        let echo = tokio::spawn(async move {
            for i in 0..15u8 {
                stream.send(vec![i; 32]).await?;
                ensure!(
                    stream.recv().await? == vec![i; 32],
                    "progressing stream corrupted"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok::<_, anyhow::Error>(())
        });
        probe_carrier(peer.clone()).await?;
        assert!(!peer.is_closed());
        echo.await??;
        parent.cancel();
        upload.abort();
        download.abort();
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn quiet_destination_does_not_trigger_first_response_recovery() -> Result<()> {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { serve(ingress, router).await });
        let fault = start_fault_proxy(address).await?;
        let slow = Endpoint {
            id: "stalled-upload".into(),
            url: format!("ws://{}/transport/v1/ws", fault.address),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let good = Endpoint {
            id: "upload-recovery".into(),
            url: format!("ws://{address}/transport/v1/ws"),
            ..slow.clone()
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "upload progress".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![slow.clone(), good.clone()],
            manual_endpoint: None,
            policy: None,
        };
        let pool = Arc::new(CarrierPool::new(CancellationToken::new()));
        drop(pool.session_at(&profile, &slow, 0).await?);
        drop(pool.session_at(&profile, &good, 0).await?);
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let target_address = target.local_addr()?;
        let echo = tokio::spawn(async move {
            let (socket, _) = target.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(4)).await;
            let (mut r, mut w) = socket.into_split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_address = proxy.local_addr()?;
        let (_profiles, rx) = watch::channel(Arc::new(profile));
        let (status, status_rx) = watch::channel(ClientStatus::default());
        let serving_pool = pool.clone();
        let flow = tokio::spawn(async move {
            let (socket, _) = proxy.accept().await?;
            serve_socks(
                socket,
                rx,
                status,
                Arc::new(RoutingRules::default()),
                serving_pool,
                Arc::new(Semaphore::new(8 * 1024 * 1024 / CHUNK)),
                None,
            )
            .await
        });
        let mut client = socks_connect(proxy_address, target_address).await?;
        assert_eq!(
            status_rx.borrow().endpoint.as_deref(),
            Some(slow.id.as_str())
        );

        let payload = vec![0x73u8; 128 * 1024];
        client.write_all(&payload).await?;
        let mut reply = vec![0; payload.len()];
        timeout(Duration::from_secs(8), client.read_exact(&mut reply))
            .await
            .map_err(|_| {
                anyhow!("unacknowledged upload stayed on a silent but TCP-open carrier")
            })??;
        assert_eq!(reply, payload);
        assert_eq!(
            status_rx.borrow().endpoint.as_deref(),
            Some(slow.id.as_str())
        );
        assert_eq!(pool.activity.lock().unwrap().recovery_attempts, 0);
        pool.cancel.cancel();
        server.shutdown();
        flow.abort();
        echo.abort();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn first_response_on_a_silent_carrier_recovers_before_tls_timeout() -> Result<()> {
        check_first_response_recovery(false).await
    }

    #[tokio::test]
    async fn single_warm_carrier_recovers_before_tls_timeout() -> Result<()> {
        check_first_response_recovery(true).await
    }

    async fn check_first_response_recovery(single: bool) -> Result<()> {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { serve(ingress, router).await });
        let fault = start_fault_proxy(address).await?;
        let slow = Endpoint {
            id: "stalled-upload".into(),
            url: format!("ws://{}/transport/v1/ws", fault.address),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let good = Endpoint {
            id: "upload-recovery".into(),
            url: format!("ws://{address}/transport/v1/ws"),
            ..slow.clone()
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "upload progress".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: if single {
                vec![slow.clone()]
            } else {
                vec![slow.clone(), good.clone()]
            },
            manual_endpoint: None,
            policy: None,
        };
        let pool = Arc::new(CarrierPool::new(CancellationToken::new()));
        drop(pool.session_at(&profile, &slow, 0).await?);
        if !single {
            drop(pool.session_at(&profile, &good, 0).await?);
        }
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let target_address = target.local_addr()?;
        let echo = tokio::spawn(async move {
            let (socket, _) = target.accept().await.unwrap();
            let (mut r, mut w) = socket.into_split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_address = proxy.local_addr()?;
        let (_profiles, rx) = watch::channel(Arc::new(profile));
        let (status, status_rx) = watch::channel(ClientStatus::default());
        let serving_pool = pool.clone();
        let flow = tokio::spawn(async move {
            let (socket, _) = proxy.accept().await?;
            serve_socks(
                socket,
                rx,
                status,
                Arc::new(RoutingRules::default()),
                serving_pool,
                Arc::new(Semaphore::new(8 * 1024 * 1024 / CHUNK)),
                None,
            )
            .await
        });
        let mut client = socks_connect(proxy_address, target_address).await?;
        assert_eq!(
            status_rx.borrow().endpoint.as_deref(),
            Some(slow.id.as_str())
        );
        fault.pause.send(true)?;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let payload = vec![0x73u8; 128 * 1024];
        client.write_all(&payload).await?;
        let mut reply = vec![0; payload.len()];
        timeout(Duration::from_secs(8), client.read_exact(&mut reply))
            .await
            .map_err(|_| {
                anyhow!("unacknowledged upload stayed on a silent but TCP-open carrier")
            })??;
        assert_eq!(reply, payload);
        assert_eq!(
            status_rx.borrow().endpoint.as_deref(),
            Some(if single {
                slow.id.as_str()
            } else {
                good.id.as_str()
            })
        );
        if single {
            assert_eq!(
                fault.active.lock().unwrap().len(),
                2,
                "expected a fresh carrier"
            );
        }
        pool.cancel.cancel();
        server.shutdown();
        flow.abort();
        echo.abort();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn upload_without_ack_progress_resumes_on_another_still_authorized_carrier() -> Result<()>
    {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { serve(ingress, router).await });
        let fault = start_fault_proxy(address).await?;
        let slow = Endpoint {
            id: "stalled-upload".into(),
            url: format!("ws://{}/transport/v1/ws", fault.address),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let good = Endpoint {
            id: "upload-recovery".into(),
            url: format!("ws://{address}/transport/v1/ws"),
            ..slow.clone()
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "upload progress".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![slow.clone(), good.clone()],
            manual_endpoint: None,
            policy: None,
        };
        let pool = Arc::new(CarrierPool::new(CancellationToken::new()));
        drop(pool.session_at(&profile, &slow, 0).await?);
        drop(pool.session_at(&profile, &good, 0).await?);
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let target_address = target.local_addr()?;
        let echo = tokio::spawn(async move {
            let (socket, _) = target.accept().await.unwrap();
            let (mut r, mut w) = socket.into_split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        let proxy = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_address = proxy.local_addr()?;
        let (_profiles, rx) = watch::channel(Arc::new(profile));
        let (status, status_rx) = watch::channel(ClientStatus::default());
        let serving_pool = pool.clone();
        let flow = tokio::spawn(async move {
            let (socket, _) = proxy.accept().await?;
            serve_socks(
                socket,
                rx,
                status,
                Arc::new(RoutingRules::default()),
                serving_pool,
                Arc::new(Semaphore::new(8 * 1024 * 1024 / CHUNK)),
                None,
            )
            .await
        });
        let mut client = socks_connect(proxy_address, target_address).await?;
        client.write_all(b"before").await?;
        let mut before = [0u8; 6];
        client.read_exact(&mut before).await?;
        assert_eq!(&before, b"before");
        assert_eq!(
            status_rx.borrow().endpoint.as_deref(),
            Some(slow.id.as_str())
        );
        fault.pause.send(true)?;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let payload = vec![0x73u8; 128 * 1024];
        client.write_all(&payload).await?;
        let mut reply = vec![0; payload.len()];
        timeout(Duration::from_secs(8), client.read_exact(&mut reply))
            .await
            .map_err(|_| {
                anyhow!("unacknowledged upload stayed on a silent but TCP-open carrier")
            })??;
        assert_eq!(reply, payload);
        assert_eq!(
            status_rx.borrow().endpoint.as_deref(),
            Some(good.id.as_str())
        );
        // Cross the replay and carrier windows on the resumed SSH-like duplex stream.
        let payload = vec![0x39u8; 8 * 1024 * 1024];
        let mut reply = vec![0; payload.len()];
        let (mut reader, mut writer) = client.into_split();
        timeout(Duration::from_secs(15), async {
            tokio::try_join!(writer.write_all(&payload), reader.read_exact(&mut reply))?;
            Ok::<_, std::io::Error>(())
        })
        .await??;
        assert_eq!(reply, payload);
        pool.cancel.cancel();
        server.shutdown();
        flow.abort();
        echo.abort();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn warm_carrier_must_not_hide_unfinished_discovery() -> Result<()> {
        use crate::{Server, ServerConfig, Transport};
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { axum::serve(ingress, router).await });
        let blackhole = TcpListener::bind("127.0.0.1:0").await?;
        let blocked_address = blackhole.local_addr()?;
        let blocked = tokio::spawn(async move {
            let mut sockets = Vec::new();
            while let Ok((socket, _)) = blackhole.accept().await {
                sockets.push(socket);
            }
        });
        let delayed = TcpListener::bind("127.0.0.1:0").await?;
        let delayed_address = delayed.local_addr()?;
        let connects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = connects.clone();
        let proxy = tokio::spawn(async move {
            while let Ok((mut socket, _)) = delayed.accept().await {
                count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    if let Ok(mut upstream) = TcpStream::connect(address).await {
                        let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
                    }
                });
            }
        });
        let good = Endpoint {
            id: "late-good".into(),
            url: format!("ws://{delayed_address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let mut endpoints: Vec<_> = (0..4)
            .map(|i| Endpoint {
                id: format!("blocked-{i}"),
                url: format!("ws://{blocked_address}/transport/v1/ws"),
                ..good.clone()
            })
            .collect();
        endpoints.push(good.clone());
        endpoints.insert(
            0,
            Endpoint {
                id: "warm-first".into(),
                url: format!("ws://{address}/transport/v1/ws"),
                ..good.clone()
            },
        );
        let profile = Profile {
            secret: false,
            version: 1,
            name: "cold sweep".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints,
            manual_endpoint: None,
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        let first = timeout(
            Duration::from_secs(1),
            measure_candidates_latency(&profile, &pool),
        )
        .await;
        let _ = first;
        assert!(
            !pool.cold_seen.lock().await.contains(&good.id),
            "later route must remain pending when it did not finish"
        );
        let (next, _) = timeout(
            Duration::from_secs(12),
            measure_candidates_latency(&profile, &pool),
        )
        .await?;
        assert!(
            pool.existing(&good).await.is_some(),
            "request-saving warm reuse hid an untested alternative"
        );
        let before = connects.load(std::sync::atomic::Ordering::Relaxed);
        let (reused, _) = timeout(
            Duration::from_secs(2),
            measure_candidates_latency(&next, &pool),
        )
        .await?;
        assert_eq!(reused.endpoints[0].id, next.endpoints[0].id);
        assert_eq!(
            connects.load(std::sync::atomic::Ordering::Relaxed),
            before,
            "completed sweep opened another carrier"
        );
        pool.cancel.cancel();
        server.shutdown();
        serving.abort();
        proxy.abort();
        blocked.abort();
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_cold_candidates_are_covered_in_the_next_round() -> Result<()> {
        use crate::{Server, ServerConfig, Transport};
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { axum::serve(ingress, router).await });
        let blackhole = TcpListener::bind("127.0.0.1:0").await?;
        let blocked_address = blackhole.local_addr()?;
        let blocked = tokio::spawn(async move {
            let mut sockets = Vec::new();
            while let Ok((socket, _)) = blackhole.accept().await {
                sockets.push(socket);
            }
        });
        let delayed = TcpListener::bind("127.0.0.1:0").await?;
        let delayed_address = delayed.local_addr()?;
        let connects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = connects.clone();
        let proxy = tokio::spawn(async move {
            while let Ok((mut socket, _)) = delayed.accept().await {
                count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    if let Ok(mut upstream) = TcpStream::connect(address).await {
                        let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
                    }
                });
            }
        });
        let good = Endpoint {
            id: "late-good".into(),
            url: format!("ws://{delayed_address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let mut endpoints: Vec<_> = (0..4)
            .map(|i| Endpoint {
                id: format!("blocked-{i}"),
                url: format!("ws://{blocked_address}/transport/v1/ws"),
                ..good.clone()
            })
            .collect();
        endpoints.push(good.clone());
        let profile = Profile {
            secret: false,
            version: 1,
            name: "cold sweep".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints,
            manual_endpoint: None,
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        let first = timeout(
            Duration::from_secs(1),
            measure_candidates_latency(&profile, &pool),
        )
        .await;
        assert!(first.is_err(), "interrupt an in-flight discovery sweep");
        assert!(
            !pool.cold_seen.lock().await.contains(&good.id),
            "cancelled attempt was marked complete"
        );
        let (next, _) = timeout(
            Duration::from_secs(12),
            measure_candidates_latency(&profile, &pool),
        )
        .await?;
        assert_eq!(
            next.endpoints[0].id, good.id,
            "late endpoint remained starved behind first batch"
        );
        let (next, _) = timeout(
            Duration::from_secs(12),
            measure_candidates_latency(&next, &pool),
        )
        .await?;
        let before = connects.load(std::sync::atomic::Ordering::Relaxed);
        let (reused, _) = timeout(
            Duration::from_secs(2),
            measure_candidates_latency(&next, &pool),
        )
        .await?;
        assert_eq!(reused.endpoints[0].id, good.id);
        assert_eq!(
            connects.load(std::sync::atomic::Ordering::Relaxed),
            before,
            "completed sweep opened another carrier"
        );
        pool.cancel.cancel();
        server.shutdown();
        serving.abort();
        proxy.abort();
        blocked.abort();
        Ok(())
    }

    #[tokio::test]
    async fn performance_probe_switches_new_flows_without_closing_existing_streams() -> Result<()> {
        use crate::{Server, ServerConfig, Transport};
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { axum::serve(ingress, router).await });
        let limiter = TcpListener::bind("127.0.0.1:0").await?;
        let limited = limiter.local_addr()?;
        let proxy = tokio::spawn(async move {
            while let Ok((client, _)) = limiter.accept().await {
                let upstream = TcpStream::connect(address).await.unwrap();
                tokio::spawn(async move {
                    let (mut cr, mut cw) = client.into_split();
                    let (mut sr, mut sw) = upstream.into_split();
                    let upload = tokio::io::copy(&mut cr, &mut sw);
                    let download = async {
                        let mut data = vec![0u8; CHUNK];
                        loop {
                            let n = sr.read(&mut data).await?;
                            if n == 0 {
                                break;
                            }
                            if n >= 4096 {
                                tokio::time::sleep(Duration::from_millis(45)).await;
                            }
                            cw.write_all(&data[..n]).await?;
                        }
                        Ok::<_, std::io::Error>(())
                    };
                    tokio::select! { _ = upload => {}, _ = download => {} }
                });
            }
        });
        let slow = Endpoint {
            id: "slow-bulk".into(),
            url: format!("ws://{limited}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let fast = Endpoint {
            id: "fast-bulk".into(),
            url: format!("ws://{address}/transport/v1/ws"),
            ..slow.clone()
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "adaptive integration".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![slow.clone(), fast.clone()],
            manual_endpoint: None,
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let target_address = target.local_addr()?;
        let echo = tokio::spawn(async move {
            let (mut socket, _) = target.accept().await.unwrap();
            let mut bytes = [0u8; 64];
            while let Ok(n) = socket.read(&mut bytes).await {
                if n == 0 {
                    break;
                }
                socket.write_all(&bytes[..n]).await.unwrap();
            }
        });
        let mut pinned = profile.clone();
        pinned.manual_endpoint = Some(slow.id.clone());
        let (mut existing, _, _, _) =
            open_session(&pinned, "127.0.0.1", target_address.port(), &pool).await?;
        drop(pool.session_at(&profile, &fast, 0).await?);
        let measured = timeout(Duration::from_secs(8), measure_candidates(&profile, &pool)).await?;
        assert_eq!(
            measured.endpoints[0].id, fast.id,
            "throughput comparison must replace slow bulk ingress"
        );
        existing
            .send(&Frame::Data {
                offset: 0,
                bytes: b"still alive".to_vec(),
            })
            .await?;
        timeout(Duration::from_secs(2), async {
            loop {
                if let Frame::Data { bytes, .. } = existing.recv().await? {
                    ensure!(bytes == b"still alive", "existing stream corrupted");
                    break;
                }
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        let manual = measure_candidates(&pinned, &pool).await;
        assert_eq!(manual.manual_endpoint.as_deref(), Some(slow.id.as_str()));
        assert_eq!(manual.selected_endpoints()[0].id, slow.id);
        // Probe traffic itself never opens destinations or reserves retained flow leases.
        assert_eq!(server.capacity_snapshot().await.admitted_flows, 1);
        pool.cancel.cancel();
        server.shutdown();
        serving.abort();
        proxy.abort();
        echo.abort();
        Ok(())
    }
    #[tokio::test]
    async fn automatic_mode_preserves_slow_open_on_responsive_carrier() -> Result<()> {
        struct SlowAdmission {
            access: TestAccess,
            opened: Mutex<std::collections::HashSet<String>>,
        }
        #[async_trait]
        impl AccessControl for SlowAdmission {
            async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
                self.access.authenticate(token).await
            }
            async fn lease(&self, _device: &str, id: &str) -> Result<()> {
                let opening = self.opened.lock().unwrap().insert(id.to_owned());
                if opening {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                Ok(())
            }
            async fn charge(&self, _device: &str, _bytes: usize) -> Result<()> {
                Ok(())
            }
            async fn release(&self, _id: &str) {}
        }
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let access = Arc::new(SlowAdmission {
            access: TestAccess {
                public_key: device_public,
            },
            opened: Mutex::default(),
        });
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 8,
                max_flows: 8,
            },
            access.clone(),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { serve(ingress, router).await });
        let profile = Profile {
            secret: false,
            version: 1,
            name: "slow admission".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: ["preferred", "alternate"]
                .into_iter()
                .map(|id| Endpoint {
                    id: id.into(),
                    url: format!("ws://{address}/transport/v1/ws"),
                    transport: Transport::Websocket,
                    certificate_der: None,
                    ingress_token: None,
                })
                .collect(),
            manual_endpoint: None,
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        for endpoint in &profile.endpoints {
            drop(pool.session(&profile, endpoint).await?);
        }
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let opened = timeout(
            Duration::from_secs(7),
            open_session(&profile, "127.0.0.1", target.local_addr()?.port(), &pool),
        )
        .await??;
        assert_eq!(
            access.opened.lock().unwrap().len(),
            1,
            "duplicate remote Open"
        );
        assert_eq!(opened.3, "preferred");
        assert!(!pool.stalled(&profile.endpoints[0]).await);
        pool.cancel.cancel();
        server.shutdown();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn responsive_carrier_preserves_a_slow_destination_open() -> Result<()> {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 8,
                max_flows: 8,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { serve(ingress, router).await });
        let endpoint = Endpoint {
            id: "responsive".into(),
            url: format!("ws://{address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "slow destination".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![endpoint.clone()],
            manual_endpoint: None,
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        let warm = pool.session(&profile, &endpoint).await?;
        let (link, _outgoing, incoming, _cancel) = Link::channels();
        let mut delayed = Session {
            link,
            pending_headers: None,
            cipher: Cipher::multiplexed(),
            peer: warm.peer.clone(),
            receive_deadline: tokio::time::Instant::now() + Duration::from_secs(10),
        };
        let delivery = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(4)).await;
            incoming
                .send(Ok(Cipher::multiplexed().encrypt(
                    &Frame::Opened {
                        id: "single-flow".into(),
                        secret: "local-test-secret".into(),
                    }
                    .encode()?,
                )?))
                .await
                .map_err(|_| anyhow!("reply receiver gone"))
        });
        assert!(
            matches!(timeout(Duration::from_secs(5), delayed.recv_open_reply(true)).await??,
            Frame::Opened { id, .. } if id == "single-flow")
        );
        delivery.await??;
        assert_eq!(
            server.capacity_snapshot().await.admitted_flows,
            0,
            "carrier health must not open a destination or reserve a retained flow"
        );
        pool.cancel.cancel();
        server.shutdown();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn two_silent_warm_carriers_do_not_exhaust_application_connect_timeout() -> Result<()> {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { serve(ingress, router).await });
        let fault = start_fault_proxy(address).await?;
        let fault2 = start_fault_proxy(address).await?;
        let good = Endpoint {
            id: "healthy".into(),
            url: format!("ws://{address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let slow = Endpoint {
            id: "silent".into(),
            url: format!("ws://{}/transport/v1/ws", fault.address),
            ..good.clone()
        };
        let slow2 = Endpoint {
            id: "silent-2".into(),
            url: format!("ws://{}/transport/v1/ws", fault2.address),
            ..good.clone()
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "silent warm ingress".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![slow.clone(), slow2.clone(), good.clone()],
            manual_endpoint: None,
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        drop(pool.session(&profile, &slow).await?);
        drop(pool.session(&profile, &slow2).await?);
        drop(pool.session(&profile, &good).await?);
        fault.pause.send(true)?;
        fault2.pause.send(true)?;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let opened = timeout(
            Duration::from_secs(8),
            open_session(&profile, "127.0.0.1", target.local_addr()?.port(), &pool),
        )
        .await;
        let result = opened.map_err(|_| {
            anyhow!("Auto waited on a silent carrier instead of using its warm alternative")
        })??;
        assert_eq!(result.3, good.id);
        pool.cancel.cancel();
        server.shutdown();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn silent_warm_carrier_falls_back_before_application_connect_timeout() -> Result<()> {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { serve(ingress, router).await });
        let fault = start_fault_proxy(address).await?;
        let good = Endpoint {
            id: "healthy".into(),
            url: format!("ws://{address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let slow = Endpoint {
            id: "silent".into(),
            url: format!("ws://{}/transport/v1/ws", fault.address),
            ..good.clone()
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "silent warm ingress".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![slow.clone(), good.clone()],
            manual_endpoint: None,
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        drop(pool.session(&profile, &slow).await?);
        drop(pool.session(&profile, &good).await?);
        fault.pause.send(true)?;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let target = TcpListener::bind("127.0.0.1:0").await?;
        assert_eq!(
            pool.setup_budget(&profile, &slow).await,
            Duration::from_secs(2)
        );
        let opened = timeout(
            Duration::from_secs(4),
            open_session(&profile, "127.0.0.1", target.local_addr()?.port(), &pool),
        )
        .await;
        let result = opened.map_err(|_| {
            anyhow!("Auto waited on a silent carrier instead of using its warm alternative")
        })??;
        assert_eq!(result.3, good.id);
        for _ in 0..3 {
            let next = timeout(
                Duration::from_secs(1),
                open_session(&profile, "127.0.0.1", target.local_addr()?.port(), &pool),
            )
            .await
            .map_err(|_| anyhow!("each new flow paid the same stalled-carrier timeout"))??;
            assert_eq!(next.3, good.id);
        }
        assert!(pool.stalled(&slow).await);
        let mut manual = profile.clone();
        manual.manual_endpoint = Some(slow.id.clone());
        assert_eq!(
            pool.setup_budget(&manual, &slow).await,
            Duration::from_secs(30)
        );
        assert!(timeout(
            Duration::from_millis(100),
            open_session(&manual, "127.0.0.1", target.local_addr()?.port(), &pool)
        )
        .await
        .is_err());
        // Only the original TCP connection is silent. New handshakes to the
        // same pinned endpoint work, even before the old HTTP/2 heartbeat dies.
        let (_, reachable) = timeout(Duration::from_secs(5), qualify_candidates(&manual, &pool))
            .await
            .map_err(|_| anyhow!("qualification retried the same silent carrier"))?;
        assert!(reachable);
        let recovered = timeout(
            Duration::from_secs(1),
            open_session(&manual, "127.0.0.1", target.local_addr()?.port(), &pool),
        )
        .await??;
        assert_eq!(recovered.3, slow.id);
        // A stalled peer is no longer a viable backup for the last good route.
        assert_eq!(
            pool.setup_budget(&profile, &good).await,
            Duration::from_secs(30)
        );
        // Expiry re-admits the ingress for the normal carrier health checks.
        fault.pause.send(false)?;
        for until in pool.stalled_until.lock().await.values_mut() {
            *until = Instant::now();
        }
        assert!(!pool.stalled(&slow).await);
        assert_eq!(
            pool.preferred_endpoints(&profile).await[0].id,
            good.id,
            "setup cooldown expiry must not erase the independent performance cooldown"
        );
        pool.performance.lock().unwrap().record(
            &slow.id,
            Duration::from_millis(1),
            Duration::from_millis(1),
            crate::adaptive::PROBE_BYTES,
            false,
            Instant::now(),
        );
        assert_eq!(pool.preferred_endpoints(&profile).await[0].id, slow.id);
        pool.cancel.cancel();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn silent_first_group_cannot_starve_later_streaming_or_polling() -> Result<()> {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let address = ingress.local_addr()?;
        let serving = tokio::spawn(async move { serve(ingress, server.router()).await });
        let silent = TcpListener::bind("127.0.0.1:0").await?;
        let blocked = silent.local_addr()?;
        for (transport, url) in [
            (
                Transport::Websocket,
                format!("ws://{address}/transport/v1/ws"),
            ),
            (
                Transport::HttpsPolling,
                format!("http://{address}/transport/v1/poll"),
            ),
        ] {
            let mut endpoints: Vec<_> = (0..8)
                .map(|i| Endpoint {
                    id: format!("silent-{i}"),
                    url: format!("ws://{blocked}/edge-{i}"),
                    transport: Transport::Websocket,
                    certificate_der: None,
                    ingress_token: None,
                })
                .collect();
            endpoints.push(Endpoint {
                id: "last".into(),
                url,
                transport,
                certificate_der: None,
                ingress_token: None,
            });
            let profile = Profile {
                secret: false,
                version: 1,
                name: "staggered qualification".into(),
                server_public_key: public.clone(),
                device_private_key: device_private.clone(),
                tunnel_token: "local-test-token-012345678901234567890123".into(),
                endpoints,
                manual_endpoint: None,
                policy: None,
            };
            let pool = CarrierPool::new(CancellationToken::new());
            let selected =
                timeout(Duration::from_secs(4), measure_candidates(&profile, &pool)).await?;
            assert_eq!(selected.endpoints[0].id, "last");
            timeout(Duration::from_secs(4), probe_profile(&profile)).await??;
            pool.cancel.cancel();
        }
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn auto_qualifies_later_streaming_candidates_before_choosing() -> Result<()> {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 256,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = requests.clone();
        let router = server.router().layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let seen = seen.clone();
                async move {
                    seen.fetch_add(1, Ordering::SeqCst);
                    if request.uri().query() != Some("candidate=2") {
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                    next.run(request).await
                }
            },
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let serving = tokio::spawn(async move { serve(listener, router).await });
        let endpoints = (0..3)
            .map(|index| Endpoint {
                id: format!("candidate-{index}"),
                url: format!("ws://{address}/transport/v1/ws?candidate={index}"),
                transport: Transport::Websocket,
                certificate_der: None,
                ingress_token: None,
            })
            .collect();
        let profile = Profile {
            secret: false,
            version: 1,
            name: "candidate coverage".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints,
            manual_endpoint: None,
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        let selected = measure_candidates(&profile, &pool).await;
        assert_eq!(
            requests.load(Ordering::SeqCst),
            3,
            "Auto must not skip later Worker candidates after the first success"
        );
        assert_eq!(selected.endpoints[0].id, "candidate-2");
        for _ in 0..3 {
            let _ = measure_candidates(&selected, &pool).await;
        }
        assert_eq!(
            requests.load(Ordering::SeqCst),
            3,
            "warm checks must reuse the authenticated carriers"
        );
        pool.cancel.cancel();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn orderly_close_releases_replay_after_carrier_replacement() -> Result<()> {
        run_loopback_reconnect(0, 3, false).await
    }

    /// Explicitly run on a quiet host; resource sampling is performed by the
    /// caller. No installed app, profile, system proxy or adapter is touched.
    #[tokio::test]
    #[ignore = "bounded loopback reconnect/resource acceptance test"]
    async fn loopback_socks_reconnect_soak() -> Result<()> {
        let longevity_seconds: u64 = std::env::var("RAYS_LOOPBACK_SOAK_SECONDS")
            .ok()
            .map(|value| value.parse())
            .transpose()?
            .unwrap_or(0);
        ensure!(
            longevity_seconds <= 1800,
            "loopback soak is bounded to 30 minutes"
        );
        let rounds = if longevity_seconds == 0 {
            24
        } else {
            longevity_seconds as usize
        };
        run_loopback_reconnect(longevity_seconds, rounds, true).await
    }

    async fn run_loopback_reconnect(
        longevity_seconds: u64,
        rounds: usize,
        check_expiry: bool,
    ) -> Result<()> {
        timeout(Duration::from_secs(longevity_seconds + 120), async {
            let (private, public) = crate::crypto::keypair()?;
            let (device_private, device_public) = crate::crypto::keypair()?;
            let server = Server::new(ServerConfig {
                private_key: hex::decode(private)?, allow_private_targets: true,
                max_carriers: 16, max_flows: 512,
            }, Arc::new(TestAccess { public_key: device_public }))?;
            let ingress = TcpListener::bind("127.0.0.1:0").await?;
            let ingress_address = ingress.local_addr()?;
            let router = server.router();
            use axum::serve::ListenerExt;
            let ingress = ingress.tap_io(|socket| { socket.set_nodelay(true).unwrap(); });
            let serving = tokio::spawn(async move { serve(ingress, router).await });
            let fault = start_fault_proxy(ingress_address).await?;
            let target = TcpListener::bind("127.0.0.1:0").await?;
            let target_address = target.local_addr()?;
            let accepted = Arc::new(AtomicUsize::new(0));
            let target_live = Arc::new(AtomicUsize::new(0));
            let seen = accepted.clone();
            let live = target_live.clone();
            let echo = tokio::spawn(async move {
                while let Ok((mut stream, _)) = target.accept().await {
                    stream.set_nodelay(true).unwrap();
                    seen.fetch_add(1, Ordering::SeqCst);
                    let live = live.clone();
                    live.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let (mut reader, mut writer) = stream.split();
                        let _ = tokio::io::copy(&mut reader, &mut writer).await;
                        live.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            });
            let profile = Profile {
                secret: false, version: 1, name: "isolated loopback soak".into(),
                server_public_key: public, device_private_key: device_private,
                tunnel_token: "local-test-token-012345678901234567890123".into(),
                endpoints: vec![Endpoint {
                    id: "ws".into(), url: format!("ws://{}/transport/v1/ws", fault.address),
                    transport: Transport::Websocket, certificate_der: None, ingress_token: None,
                }], manual_endpoint: Some("ws".into()), policy: None,
            };
            let begun = Instant::now();
            for round in 0..rounds {
                if longevity_seconds != 0 && begun.elapsed() >= Duration::from_secs(longevity_seconds) { break; }
                let client = start(profile.clone(), "127.0.0.1:0".parse()?).await?;
                let proxy = client.status.borrow().socks_address.clone().unwrap().parse()?;
                let mut sockets = Vec::new();
                let setup = Instant::now();
                for _ in 0..4 {
                    sockets.push(timeout(Duration::from_secs(5), socks_connect(proxy, target_address)).await??);
                }
                let setup_ms = setup.elapsed().as_secs_f64() * 1000.0;
                let payload = vec![round as u8; 64 * 1024];
                let mut observations = Vec::new();
                for phase in 0..2 {
                    if phase == 1 { fault.break_active_carriers(); }
                    let results = futures_util::future::join_all(sockets.iter_mut().map(|socket| {
                        let payload = &payload;
                        async move {
                            let begin = Instant::now();
                            timeout(Duration::from_secs(5), async {
                                socket.write_all(payload).await?;
                                let mut received = vec![0; payload.len()];
                                socket.read_exact(&mut received).await?;
                                ensure!(received == *payload, "reconnect corrupted payload");
                                Ok::<_, anyhow::Error>(())
                            }).await??;
                            Ok::<_, anyhow::Error>(begin.elapsed().as_secs_f64() * 1000.0)
                        }
                    })).await;
                    for result in results { observations.push(result?); }
                }
                // Complete both FIN directions before stopping the client.
                for mut socket in sockets {
                    timeout(Duration::from_secs(5), async {
                        socket.shutdown().await?;
                        let mut remaining = Vec::new();
                        socket.read_to_end(&mut remaining).await?;
                        ensure!(remaining.is_empty(), "unexpected trailing payload");
                        Ok::<_, anyhow::Error>(())
                    }).await??;
                }
                timeout(Duration::from_secs(3), async {
                    while client.status.borrow().active_flows != 0 {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await?;
                client.stop().await?;
                timeout(Duration::from_secs(3), async {
                    while server.capacity_snapshot().await.active_carriers != 0 || target_live.load(Ordering::SeqCst) != 0 {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await?;
                assert_eq!(accepted.load(Ordering::SeqCst), (round + 1) * 4,
                    "carrier recovery must not redial target sockets");
                let snapshot = server.capacity_snapshot().await;
                assert_eq!(snapshot.replay_bytes_reserved, 0);
                assert_eq!(snapshot.upload_bytes_reserved, 0);
                assert!(snapshot.retained_flows <= (round + 1) * 4);
                println!("SOAK {}", serde_json::json!({"round":round,"elapsed_s":begun.elapsed().as_secs_f64(),
                    "setup_four_ms":setup_ms,"echo_64k_ms":observations,"capacity":snapshot,
                    "targets_live":target_live.load(Ordering::SeqCst),"target_accepts":accepted.load(Ordering::SeqCst)}));
                tokio::time::sleep(if longevity_seconds == 0 { Duration::from_millis(250) } else { Duration::from_secs(2) }).await;
            }
            // Detached flow state intentionally survives 30 seconds for replay;
            // the five-second cleanup tick must eventually return all permits.
            if check_expiry { timeout(Duration::from_secs(37), async {
                loop {
                    let snapshot = server.capacity_snapshot().await;
                    if snapshot.admitted_flows == 0 && snapshot.retained_flows == 0 {
                        println!("SOAK_FINAL {}", serde_json::to_string(&snapshot).unwrap());
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }).await?; }
            server.shutdown(); serving.abort(); echo.abort();
            Ok::<_, anyhow::Error>(())
        }).await?
    }

    #[tokio::test]
    async fn one_upgrade_serves_measurements_and_one_hundred_concurrent_streams() -> Result<()> {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 256,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = requests.clone();
        let router = server.router().layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let seen = seen.clone();
                async move {
                    seen.fetch_add(1, Ordering::SeqCst);
                    next.run(request).await
                }
            },
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let serving = tokio::spawn(async move { serve(listener, router).await });
        let endpoint = Endpoint {
            id: "ws".into(),
            url: format!("ws://{address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "request efficiency".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![
                Endpoint {
                    id: "poll".into(),
                    url: format!("http://{address}/transport/v1/poll"),
                    transport: Transport::HttpsPolling,
                    certificate_der: None,
                    ingress_token: None,
                },
                endpoint.clone(),
            ],
            manual_endpoint: None,
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        let selected = measure_candidates(&profile, &pool).await;
        assert_eq!(selected.endpoints[0].id, "ws");
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "cold measurement should retain its single upgrade and skip polling"
        );
        for _ in 0..3 {
            let _ = measure_candidates(&selected, &pool).await;
        }
        let results = futures_util::future::join_all((0..100).map(|_| async {
            let mut session = pool.session(&selected, &endpoint).await?;
            session.send(&Frame::Probe).await?;
            ensure!(
                matches!(session.recv().await?, Frame::Pong),
                "logical response lost"
            );
            Ok::<_, anyhow::Error>(())
        }))
        .await;
        for result in results {
            result?;
        }
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "logical streams must not create provider requests"
        );
        // A refreshed policy can reorder endpoints. A healthy polling fallback
        // must keep its priority during the quiet period, without probing a
        // newly unreachable streaming endpoint on each measurement tick.
        let polling = selected
            .endpoints
            .iter()
            .find(|e| e.transport == Transport::HttpsPolling)
            .unwrap()
            .clone();
        let mut session = pool.session_at(&selected, &polling, 0).await?;
        session.send(&Frame::Probe).await?;
        ensure!(
            matches!(session.recv().await?, Frame::Pong),
            "polling probe failed"
        );
        drop(session);
        let mut refreshed = selected.clone();
        refreshed
            .endpoints
            .iter_mut()
            .filter(|e| e.transport == Transport::Websocket)
            .for_each(|e| e.url = "ws://127.0.0.1:9/transport/v1/ws".into());
        let measured = timeout(
            Duration::from_millis(200),
            measure_candidates(&refreshed, &pool),
        )
        .await?;
        assert_eq!(measured.endpoints[0].id, polling.id);
        pool.cancel.cancel();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn live_streaming_probe_survives_blocked_new_handshakes() -> Result<()> {
        let (server_private, server_public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(server_private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = ingress.local_addr()?;
        let serving = tokio::spawn(async move { serve(ingress, server.router()).await });
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let proxy_address = proxy.local_addr()?;
        // Forward just the first carrier. Keep listening but never accept
        // subsequent connections, simulating new handshakes timing out.
        let forwarding = tokio::spawn(async move {
            let (mut client, _) = proxy.accept().await?;
            let mut upstream = TcpStream::connect(address).await?;
            let result = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            drop(proxy);
            result
        });
        let websocket = Endpoint {
            id: "streaming".into(),
            url: format!("ws://{proxy_address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let polling = Endpoint {
            id: "polling".into(),
            url: format!("http://{address}/transport/v1/poll"),
            transport: Transport::HttpsPolling,
            certificate_der: None,
            ingress_token: None,
        };
        let mut profile = Profile {
            secret: false,
            version: 1,
            name: "warm probe".into(),
            server_public_key: server_public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![polling.clone(), websocket.clone()],
            manual_endpoint: None,
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        drop(pool.session(&profile, &websocket).await?);
        // Both round-robin choices must reuse the one surviving carrier when
        // this network blocks additional handshakes. No cold shard may delay
        // otherwise healthy interactive streams.
        for _ in 0..2 {
            timeout(Duration::from_secs(1), async {
                let mut session = pool.session(&profile, &websocket).await?;
                session.send(&Frame::Probe).await?;
                ensure!(
                    matches!(session.recv().await?, Frame::Pong),
                    "warm probe failed"
                );
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        assert!(probe_endpoint(&profile, &websocket).await.is_err());
        // Cold polling is blackholed too: a routine warm measurement must not
        // spend provider requests (or its cold timeout) on that alternative.
        profile.endpoints[0].url = format!("http://{proxy_address}/transport/v1/poll");
        let measured = timeout(Duration::from_secs(1), measure_candidates(&profile, &pool)).await?;
        assert_eq!(measured.endpoints[0].id, websocket.id);
        assert_eq!(pool.preferred_endpoints(&profile).await[0].id, websocket.id);
        profile.manual_endpoint = Some(polling.id.clone());
        assert_eq!(pool.preferred_endpoints(&profile).await[0].id, polling.id);
        profile.manual_endpoint = None;
        profile.endpoints[0] = polling.clone();
        pool.cancel.cancel();
        let measured = timeout(Duration::from_secs(4), measure_candidates(&profile, &pool)).await?;
        assert_eq!(
            measured.endpoints[0].id, polling.id,
            "closed streaming peers must not prevent fallback"
        );
        serving.abort();
        forwarding.abort();
        Ok(())
    }

    #[tokio::test]
    async fn pinned_setup_recovers_from_silent_secondary_without_waiting_for_heartbeat(
    ) -> Result<()> {
        let (private, public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let proxy = start_fault_proxy(ingress.local_addr()?).await?;
        let serving = tokio::spawn(async move { serve(ingress, server.router()).await });
        let endpoint = Endpoint {
            id: "pinned".into(),
            url: format!("ws://{}/transport/v1/ws", proxy.address),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "silent secondary".into(),
            server_public_key: public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![endpoint.clone()],
            manual_endpoint: Some(endpoint.id.clone()),
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        // Freeze only shard 1, then establish a healthy primary. The primary
        // passes the endpoint check while alternate requests still hit shard 1.
        drop(pool.session_at(&profile, &endpoint, 1).await?);
        let silent = pool.existing(&endpoint).await.unwrap();
        proxy.pause.send(true)?;
        drop(pool.session_at(&profile, &endpoint, 0).await?);
        pool.probe_existing(&endpoint).await?;
        pool.polling_cursor.store(1, Ordering::Relaxed);
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let port = target.local_addr()?.port();
        let opened = timeout(
            Duration::from_secs(5),
            open_session(&profile, "127.0.0.1", port, &pool),
        )
        .await
        .map_err(|_| anyhow!("silent secondary blocked pinned setup"))??;
        assert_eq!(opened.3, endpoint.id);
        assert!(silent.is_closed());
        for _ in 0..2 {
            timeout(
                Duration::from_secs(1),
                open_session(&profile, "127.0.0.1", port, &pool),
            )
            .await??;
        }
        assert_eq!(
            proxy.active.lock().unwrap().len(),
            2,
            "must reuse healthy primary"
        );
        pool.cancel.cancel();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn secondary_streaming_carrier_survives_primary_disconnect() -> Result<()> {
        let (server_private, server_public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(server_private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let proxy = start_fault_proxy(ingress.local_addr()?).await?;
        let serving = tokio::spawn(async move { serve(ingress, server.router()).await });
        let endpoint = Endpoint {
            id: "streaming".into(),
            url: format!("ws://{}/transport/v1/ws", proxy.address),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "carrier isolation".into(),
            server_public_key: server_public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![endpoint.clone()],
            manual_endpoint: Some(endpoint.id.clone()),
            policy: None,
        };
        let pool = CarrierPool::new(CancellationToken::new());
        drop(pool.session_at(&profile, &endpoint, 0).await?);
        let primary = pool.existing(&endpoint).await.expect("primary ready");
        drop(pool.session_at(&profile, &endpoint, 1).await?);
        assert_eq!(proxy.active.lock().unwrap().len(), 2);
        proxy.active.lock().unwrap()[0].send(true)?;
        timeout(Duration::from_secs(1), async {
            while !primary.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        for _ in 0..2 {
            timeout(Duration::from_secs(1), async {
                let mut session = pool.session(&profile, &endpoint).await?;
                session.send(&Frame::Probe).await?;
                ensure!(
                    matches!(session.recv().await?, Frame::Pong),
                    "secondary failed"
                );
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        assert_eq!(
            proxy.active.lock().unwrap().len(),
            2,
            "must reuse surviving carrier"
        );
        pool.cancel.cancel();
        serving.abort();
        Ok(())
    }

    #[tokio::test]
    async fn stalled_ingress_does_not_block_healthy_carrier_or_fallback() -> Result<()> {
        let (server_private, server_public) = crate::crypto::keypair()?;
        let (device_private, device_public) = crate::crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(server_private)?,
                allow_private_targets: true,
                max_carriers: 16,
                max_flows: 16,
            },
            Arc::new(TestAccess {
                public_key: device_public,
            }),
        )?;
        let ingress = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = ingress.local_addr()?;
        let router = server.router();
        let serving = tokio::spawn(async move { serve(ingress, router).await });
        let good = Endpoint {
            id: "good".into(),
            url: format!("ws://{address}/transport/v1/ws"),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        };
        let stalled = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let slow = Endpoint {
            id: "slow".into(),
            url: format!("ws://{}/", stalled.local_addr()?),
            ..good.clone()
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "pool isolation test".into(),
            server_public_key: server_public,
            device_private_key: device_private,
            tunnel_token: "local-test-token-012345678901234567890123".into(),
            endpoints: vec![slow.clone(), good.clone()],
            manual_endpoint: None,
            policy: None,
        };
        let pool = Arc::new(CarrierPool::new(CancellationToken::new()));
        drop(pool.session(&profile, &good).await?);
        let other = pool.clone();
        let other_profile = profile.clone();
        let other_slow = slow.clone();
        let opening = tokio::spawn(async move { other.session(&other_profile, &other_slow).await });
        let (_blackhole, _) = timeout(Duration::from_secs(2), stalled.accept()).await??;
        let result = timeout(Duration::from_millis(500), pool.session(&profile, &good)).await;
        let fallback = timeout(Duration::from_millis(100), pool.session(&profile, &slow)).await;
        let mut manual = profile.clone();
        manual.manual_endpoint = Some(slow.id.clone());
        let pinned = timeout(Duration::from_millis(50), pool.session(&manual, &slow)).await;
        opening.abort();
        let _ = opening.await;
        pool.cancel.cancel();
        serving.abort();
        assert!(
            result.is_ok_and(|r| r.is_ok()),
            "healthy carrier waited for another ingress handshake"
        );
        assert!(
            fallback.is_ok_and(|r| r.is_err()),
            "automatic mode must skip a busy ingress when a healthy fallback exists"
        );
        assert!(
            pinned.is_err(),
            "manual mode should join its one pending handshake, not fail immediately"
        );
        Ok(())
    }

    #[tokio::test]
    async fn websocket_and_sse_streams_survive_carrier_break_without_redialing_targets(
    ) -> Result<()> {
        timeout(Duration::from_secs(45), async {
            let (server_private, server_public) = crate::crypto::keypair()?;
            let (device_private, device_public) = crate::crypto::keypair()?;
            let server = Server::new(
                ServerConfig {
                    private_key: hex::decode(server_private)?,
                    allow_private_targets: true,
                    max_carriers: 16,
                    max_flows: 16,
                },
                Arc::new(TestAccess {
                    public_key: device_public,
                }),
            )?;
            let ingress = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let ingress_address = ingress.local_addr()?;
            let ingress_router = server.router();
            let ingress_task = tokio::spawn(async move {
                let _ = serve(ingress, ingress_router).await;
            });
            let fault_proxy = start_fault_proxy(ingress_address).await?;

            let websocket_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let websocket_address = websocket_target.local_addr()?;
            let websocket_accepts = Arc::new(AtomicUsize::new(0));
            let websocket_accept_count = websocket_accepts.clone();
            let websocket_task = tokio::spawn(async move {
                while let Ok((socket, _)) = websocket_target.accept().await {
                    websocket_accept_count.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let Ok(mut socket) = accept_async(socket).await else {
                            return;
                        };
                        while let Some(Ok(message)) = socket.next().await {
                            if socket.send(message).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });

            let sse_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let sse_address = sse_target.local_addr()?;
            let sse_accepts = Arc::new(AtomicUsize::new(0));
            let sse_accept_count = sse_accepts.clone();
            let (send_second_event, second_event) = oneshot::channel();
            let sse_task = tokio::spawn(async move {
                if let Ok((mut stream, _)) = sse_target.accept().await {
                    sse_accept_count.fetch_add(1, Ordering::SeqCst);
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") && request.len() < 16 * 1024 {
                        let mut byte = [0; 1];
                        if stream.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        request.push(byte[0]);
                    }
                    let body = b"data: first\n\ndata: second\n\n";
                    let headers = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        body.len()
                    );
                    if stream.write_all(headers.as_bytes()).await.is_err()
                        || stream.write_all(b"data: first\n\n").await.is_err()
                    {
                        return;
                    }
                    let _ = second_event.await;
                    let _ = stream.write_all(b"data: second\n\n").await;
                }
            });

            let profile = crate::profile::Profile {
                secret: false,
                version: 1,
                name: "local streaming regression".into(),
                server_public_key: server_public,
                device_private_key: device_private,
                tunnel_token: "local-test-token-012345678901234567890123".into(),
                endpoints: vec![Endpoint {
                    id: "local-websocket".into(),
                    url: format!("ws://{}/transport/v1/ws", fault_proxy.address),
                    transport: Transport::Websocket,
                    certificate_der: None,
                    ingress_token: None,
                }],
                manual_endpoint: Some("local-websocket".into()),
                policy: None,
            };
            let client = start_with_routing(
                profile,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                RoutingRules::default(),
            )
            .await?;
            let socks_address = client.status.borrow().socks_address.clone().unwrap().parse()?;

            let websocket_stream = socks_connect(socks_address, websocket_address).await?;
            let (mut websocket, _) = client_async(
                format!("ws://{websocket_address}/long-lived"),
                websocket_stream,
            )
            .await?;
            websocket
                .send(Message::Text("before-break".into()))
                .await?;
            ensure!(
                matches!(websocket.next().await, Some(Ok(Message::Text(text))) if text == "before-break"),
                "WebSocket traffic did not reach its target"
            );

            let mut sse_stream = socks_connect(socks_address, sse_address).await?;
            sse_stream
                .write_all(b"GET /events HTTP/1.1\r\nHost: stream.test\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n")
                .await?;
            let mut sse_reader = BufReader::new(sse_stream);
            read_http_headers(&mut sse_reader).await?;
            let mut first_event = vec![0; b"data: first\n\n".len()];
            sse_reader.read_exact(&mut first_event).await?;
            ensure!(first_event == b"data: first\n\n", "first SSE event was corrupted");

            // Tear down every currently active carrier TCP connection. The
            // application WebSocket and SSE target sockets remain untouched.
            fault_proxy.break_active_carriers();
            tokio::time::sleep(Duration::from_millis(11_000)).await;
            send_second_event
                .send(())
                .map_err(|_| anyhow!("SSE target stopped before its second event"))?;

            websocket
                .send(Message::Text("after-break".into()))
                .await?;
            ensure!(
                matches!(websocket.next().await, Some(Ok(Message::Text(text))) if text == "after-break"),
                "WebSocket traffic did not resume in order"
            );
            let mut second_event = vec![0; b"data: second\n\n".len()];
            sse_reader.read_exact(&mut second_event).await?;
            ensure!(
                second_event == b"data: second\n\n",
                "second SSE event was corrupted or reordered"
            );
            ensure!(
                websocket_accepts.load(Ordering::SeqCst) == 1
                    && sse_accepts.load(Ordering::SeqCst) == 1,
                "carrier recovery redialed an application target socket"
            );

            client.stop().await?;
            server.shutdown();
            ingress_task.abort();
            websocket_task.abort();
            sse_task.abort();
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        Ok(())
    }
}
