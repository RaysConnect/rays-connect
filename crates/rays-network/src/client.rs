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
    let mut up_fin = false;
    let mut down_fin = false;
    let mut sent = 0u64;
    let mut sent_fin = false;
    let mut ack_pending = false;
    let mut pong_pending = false;
    let mut ping_pending = false;
    // One bounded local write, polled alongside carrier output. A slow local
    // consumer must not prevent the upload pump from draining its queues.
    let mut download_chunk: Vec<u8> = Vec::new();
    let mut download_position = 0usize;
    let mut download_deadline = tokio::time::Instant::now();
    let mut ping = tokio::time::interval(Duration::from_secs(10));
    loop {
        if up_fin && down_fin && acknowledged == uploaded && sent_fin && !ack_pending {
            return Ok(());
        }
        let outgoing = session.link.tx.clone();
        let has_output =
            ack_pending || pong_pending || ping_pending || sent < uploaded || (up_fin && !sent_fin);
        let event: Result<Option<Frame>> = tokio::select! {
            _=tokio::time::sleep_until(download_deadline), if !download_chunk.is_empty()=>bail!("local download consumer stalled"),
            // Reserving capacity is cancellation-safe. Encrypt only after the
            // permit wins so a canceled branch cannot consume a Noise nonce.
            permit = outgoing.reserve(), if has_output => {
                match permit {
                    Err(_) => Err(anyhow!("carrier closed")),
                    Ok(permit) => {
                        let frame = if ack_pending {
                            ack_pending = false;
                            Frame::Ack { offset: downloaded }
                        } else if pong_pending {
                            pong_pending = false;
                            Frame::Pong
                        } else if ping_pending {
                            ping_pending = false;
                            Frame::Ping
                        } else if sent < uploaded {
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
                    pending.push_back((uploaded, bytes));
                    uploaded += n as u64;
                }
                Ok(None)
            },
            written = writer.write(&download_chunk[download_position..]), if !download_chunk.is_empty() => {
                let n = written?;
                ensure!(n > 0, "local download socket closed");
                download_position += n;
                download_deadline=tokio::time::Instant::now()+Duration::from_secs(30);
                downloaded += n as u64;
                if download_position == download_chunk.len() {
                    download_chunk = Vec::new();
                    download_position = 0;
                    ack_pending = true;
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
                    download_chunk = bytes[(downloaded - offset) as usize..].to_vec();
                    download_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
                } else {
                    ack_pending = true;
                }
            }
            Ok(Some(Frame::Ack { offset })) => {
                ensure!(
                    offset >= acknowledged && offset <= sent,
                    "invalid upload acknowledgement"
                );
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
            }
            Ok(Some(Frame::Ping)) => pong_pending = true,
            Ok(Some(Frame::Resumed { uploaded: offset })) => {
                ensure!(offset <= uploaded, "invalid resume acknowledgement");
            }
            Ok(Some(Frame::Pong)) | Ok(None) => {}
            Ok(Some(Frame::Error { code })) => bail!("remote rejected flow: {code}"),
            Ok(Some(_)) => bail!("unexpected frame"),
            Err(_) => {
                let (resumed, remote_uploaded) = Box::pin(resume_with_retry(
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
                ack_pending = true;
                pong_pending = false;
                ping_pending = false;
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
    polling_cursor: std::sync::atomic::AtomicUsize,
    last_cold_probe: Mutex<Instant>,
    stalled_until: Mutex<HashMap<String, Instant>>,
    peers: Mutex<HashMap<String, Arc<Mutex<Option<PoolEntry>>>>>,
    cancel: CancellationToken,
}
impl CarrierPool {
    fn new(cancel: CancellationToken) -> Self {
        Self {
            polling_cursor: std::sync::atomic::AtomicUsize::new(0),
            last_cold_probe: Mutex::new(Instant::now()),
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
                cipher: Cipher::multiplexed(),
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
        for (index, endpoint) in endpoints.into_iter().enumerate() {
            let warm = self.existing(endpoint).await.is_some();
            ranked.push((
                profile.manual_endpoint.is_none() && self.stalled(endpoint).await,
                carrier_reuse_rank(endpoint.transport, preferred, warm),
                index,
                endpoint,
            ));
        }
        // Reuse within the measured preferred transport class. A warm polling
        // fallback must not permanently prevent recovery to qualified streaming.
        ranked.sort_by_key(|(stalled, rank, index, _)| (*stalled, *rank, *index));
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
            let link = timeout(Duration::from_secs(30), peer.open()).await??;
            Ok(Session {
                link,
                cipher: Cipher::multiplexed(),
                receive_deadline: tokio::time::Instant::now() + Duration::from_secs(35),
            })
        } else {
            timeout(Duration::from_secs(15), authenticate(profile, endpoint)).await?
        }
    }
}
struct Session {
    link: Link,
    cipher: Cipher,
    receive_deadline: tokio::time::Instant,
}
impl Session {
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
            let mut session = pool.session(profile, endpoint).await?;
            session.send(&Frame::OpenDatagram).await?;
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
        cipher: Cipher::new(handshake.into_stateless_transport_mode()?),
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
    for endpoint in pool.preferred_endpoints(profile).await {
        let budget = pool.setup_budget(profile, endpoint).await;
        let attempt = async {
            let mut s = pool.session(profile, endpoint).await?;
            s.send(&Frame::Open {
                host: host.into(),
                port,
            })
            .await?;
            match timeout(Duration::from_secs(30), s.recv()).await?? {
                Frame::Opened { id, secret } => Ok((s, id, secret, endpoint.id.clone())),
                _ => bail!("open rejected"),
            }
        };
        let attempt = if budget < Duration::from_secs(30) {
            match timeout(budget, attempt).await {
                Ok(result) => result,
                Err(_) => {
                    pool.defer_stalled(endpoint).await;
                    Err(anyhow!("warm carrier setup stalled"))
                }
            }
        } else {
            attempt.await
        };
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
) -> Result<(Session, u64)> {
    status.send_modify(|v| v.state = "reconnecting".into());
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
                    v.state = "connected".into();
                    v.endpoint = Some(endpoint.id.clone());
                });
                return Ok(s);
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
    let best = race_candidates(profile, None)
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
async fn race_candidates(profile: &Profile, pool: Option<&CarrierPool>) -> Vec<(String, Duration)> {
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
                if !qualified {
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
                    deadline = deadline.min(Instant::now() + STEP);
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
    use futures_util::{stream, StreamExt};
    if profile.manual_endpoint.is_some() {
        let valid = race_candidates(profile, Some(pool))
            .await
            .into_iter()
            .any(|(_, elapsed)| elapsed != Duration::MAX);
        return (
            profile.clone(),
            valid && profile.ensure_policy_current().is_ok(),
        );
    }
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
        if let Some(&(best, best_latency)) = live.iter().min_by_key(|(_, latency)| *latency) {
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
    if pool.last_cold_probe.lock().await.elapsed() < Duration::from_secs(300) {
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
    let scores = race_candidates(profile, Some(pool)).await;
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
            let rounds = if longevity_seconds == 0 { 24 } else { longevity_seconds as usize };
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
            timeout(Duration::from_secs(37), async {
                loop {
                    let snapshot = server.capacity_snapshot().await;
                    if snapshot.admitted_flows == 0 && snapshot.retained_flows == 0 {
                        println!("SOAK_FINAL {}", serde_json::to_string(&snapshot).unwrap());
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }).await?;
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
