use crate::{
    buffer_budget::{self, Buffer},
    carrier::{self, Link, OpenCarrier, CARRIER_HEADER, MAX_RECORD},
    crypto::{self, Cipher},
    egress::{Datagrams, GatewayConfig, GatewayPool},
    wire::{Frame, CHUNK, REPLAY_BUDGET},
};
use anyhow::{anyhow, bail, ensure, Result};
use async_trait::async_trait;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State, WebSocketUpgrade},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use rand::RngCore;
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncWriteExt,
    net::TcpStream,
    sync::{mpsc, Mutex, Notify, Semaphore},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

/// An admission ceiling, not a measured connection capacity or preallocation.
pub const MAX_ADMISSION_LIMIT: usize = 1_000_000;
pub const MAX_DEVICE_FLOWS: usize = 2048;
#[derive(Debug, Clone, serde::Serialize)]
pub struct CapacitySnapshot {
    pub active_carriers: usize,
    pub admitted_flows: usize,
    pub retained_flows: usize,
    pub replay_bytes_reserved: usize,
    pub upload_bytes_reserved: usize,
}

#[derive(Clone)]
pub struct DeviceIdentity {
    pub id: String,
    pub public_key: String,
}
#[async_trait]
pub trait AccessControl: Send + Sync + 'static {
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity>;
    async fn lease(&self, device: &str, id: &str) -> Result<()>;
    async fn charge(&self, device: &str, bytes: usize) -> Result<()>;
    async fn release(&self, id: &str);
    /// Trusted server-side policy; clients cannot choose a local proxy address.
    async fn tcp_egress(
        &self,
        _host: &str,
        _addresses: &[SocketAddr],
    ) -> Result<Option<SocketAddr>> {
        Ok(None)
    }
    async fn datagrams_allowed(&self) -> Result<bool> {
        Ok(true)
    }
}
#[derive(Clone)]
pub struct ServerConfig {
    pub private_key: Vec<u8>,
    pub allow_private_targets: bool,
    pub max_carriers: usize,
    pub max_flows: usize,
}
impl Drop for ServerConfig {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.private_key);
    }
}
#[derive(Clone)]
pub struct Server {
    inner: Arc<ServerInner>,
}
struct ServerInner {
    egress: Option<GatewayPool>,
    config: ServerConfig,
    access: Arc<dyn AccessControl>,
    carriers: Arc<Semaphore>,
    flow_permits: Arc<Semaphore>,
    replay_budget: Arc<Semaphore>,
    upload_budget: Arc<Semaphore>,
    dial_budget: Arc<Semaphore>,
    device_limits: Mutex<HashMap<Arc<str>, Weak<Semaphore>>>,
    performance_slots: Semaphore,
    performance_budget: Mutex<ProbeBudget>,
    flows: Mutex<HashMap<Arc<str>, Arc<Flow>>>,
    polls: Mutex<HashMap<String, Arc<Poll>>>,
    shutdown: CancellationToken,
}
#[derive(Default)]
struct ProbeBudget {
    global: VecDeque<Instant>,
    devices: HashMap<String, VecDeque<Instant>>,
}
impl ProbeBudget {
    fn admit(&mut self, device: &str, now: Instant) -> bool {
        let fresh = |t: &Instant| now.duration_since(*t) < Duration::from_secs(60);
        self.global.retain(fresh);
        self.devices.retain(|_, times| {
            times.retain(fresh);
            !times.is_empty()
        });
        if self.global.len() >= 64
            || self.devices.get(device).is_some_and(|v| v.len() >= 4)
            || (!self.devices.contains_key(device) && self.devices.len() >= 1024)
        {
            return false;
        }
        self.global.push_back(now);
        self.devices
            .entry(device.into())
            .or_default()
            .push_back(now);
        true
    }
}
struct Poll {
    input: mpsc::Sender<Vec<u8>>,
    output: Mutex<mpsc::Receiver<Result<Vec<u8>>>>,
    cancel: CancellationToken,
    last: Mutex<Instant>,
}
struct Flow {
    id: Arc<str>,
    secret: String,
    device: Arc<str>,
    state: Mutex<FlowState>,
    upload: crate::channel::Sender<Option<Buffer>>,
    notify: Notify,
    space: Notify,
    cancel: CancellationToken,
    // A refresh and its eventual release must be ordered per lease. Never hold
    // the global flow map while awaiting AccessControl.
    lease_operation: Mutex<()>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    _device_permit: tokio::sync::OwnedSemaphorePermit,
}
struct FlowState {
    uploaded: u64,
    upload_fin: bool,
    downloaded: u64,
    acknowledged: u64,
    replay: VecDeque<(u64, Arc<Buffer>)>,
    download_fin: bool,
    error: bool,
    generation: u64,
    attached: bool,
    detached: Instant,
}
impl Server {
    pub fn new(config: ServerConfig, access: Arc<dyn AccessControl>) -> Result<Self> {
        Self::new_with_egress(config, access, None)
    }
    /// Route TCP targets through a separately authenticated local exit client.
    /// A configured gateway fails closed; it never falls back to direct egress.
    pub fn new_with_egress(
        config: ServerConfig,
        access: Arc<dyn AccessControl>,
        egress_socks: Option<SocketAddr>,
    ) -> Result<Self> {
        Self::new_with_gateways(config, access, egress_socks.map(GatewayConfig::single))
    }

    pub fn new_with_gateways(
        config: ServerConfig,
        access: Arc<dyn AccessControl>,
        gateways: Option<GatewayConfig>,
    ) -> Result<Self> {
        ensure!(config.private_key.len() == 32, "invalid server key");
        ensure!(
            (1..=MAX_ADMISSION_LIMIT).contains(&config.max_carriers)
                && (1..=MAX_ADMISSION_LIMIT).contains(&config.max_flows),
            "invalid service limits"
        );
        let shutdown = CancellationToken::new();
        let egress = gateways
            .map(|config| GatewayPool::new(config, &shutdown))
            .transpose()?;
        let s = Self {
            inner: Arc::new(ServerInner {
                egress,
                carriers: Arc::new(Semaphore::new(config.max_carriers)),
                flow_permits: Arc::new(Semaphore::new(config.max_flows)),
                replay_budget: Arc::new(Semaphore::new(32 * 1024 * 1024 / CHUNK)),
                upload_budget: Arc::new(Semaphore::new(8 * 1024 * 1024 / CHUNK)),
                dial_budget: Arc::new(Semaphore::new(128)),
                device_limits: Mutex::new(HashMap::new()),
                performance_slots: Semaphore::new(4),
                performance_budget: Mutex::new(ProbeBudget::default()),
                config,
                access,
                flows: Mutex::new(HashMap::new()),
                polls: Mutex::new(HashMap::new()),
                shutdown,
            }),
        };
        let background = s.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! { _=background.inner.shutdown.cancelled()=>break,_=interval.tick()=>background.cleanup().await }
            }
        });
        Ok(s)
    }
    pub async fn capacity_snapshot(&self) -> CapacitySnapshot {
        CapacitySnapshot {
            active_carriers: self.inner.config.max_carriers
                - self.inner.carriers.available_permits(),
            admitted_flows: self.inner.config.max_flows
                - self.inner.flow_permits.available_permits(),
            retained_flows: self.inner.flows.lock().await.len(),
            replay_bytes_reserved: (32 * 1024 * 1024 / CHUNK
                - self.inner.replay_budget.available_permits())
                * CHUNK,
            upload_bytes_reserved: (8 * 1024 * 1024 / CHUNK
                - self.inner.upload_budget.available_permits())
                * CHUNK,
        }
    }
    async fn device_permit(
        &self,
        device: &str,
    ) -> Result<(Arc<str>, tokio::sync::OwnedSemaphorePermit)> {
        let (device_id, limit) = {
            let mut devices = self.inner.device_limits.lock().await;
            if let Some((id, weak)) = devices.get_key_value(device) {
                if let Some(limit) = weak.upgrade() {
                    (id.clone(), limit)
                } else {
                    let id = id.clone();
                    let limit = Arc::new(Semaphore::new(MAX_DEVICE_FLOWS));
                    devices.insert(id.clone(), Arc::downgrade(&limit));
                    (id, limit)
                }
            } else {
                let id: Arc<str> = Arc::from(device);
                let limit = Arc::new(Semaphore::new(MAX_DEVICE_FLOWS));
                devices.insert(id.clone(), Arc::downgrade(&limit));
                (id, limit)
            }
        };
        Ok((
            device_id,
            timeout(Duration::from_secs(20), limit.acquire_owned()).await??,
        ))
    }
    pub fn router(&self) -> Router {
        Router::new()
            .route("/transport/v1/ws", get(ws))
            .with_state(self.clone())
            .merge(self.polling_router())
    }
    pub fn polling_router(&self) -> Router {
        Router::new()
            .route("/transport/v1/poll/open", post(open))
            .route("/transport/v1/poll/send", post(send))
            .route("/transport/v1/poll/poll", get(poll))
            .route("/transport/v1/poll/close", axum::routing::delete(close))
            .layer(DefaultBodyLimit::max(carrier::MAX_BATCH))
            .with_state(self.clone())
    }
    pub fn shutdown(&self) {
        self.inner.shutdown.cancel();
        let s = self.clone();
        tokio::spawn(async move {
            let flows = std::mem::take(&mut *s.inner.flows.lock().await);
            for f in flows.values() {
                f.cancel.cancel();
            }
            for (_, f) in flows {
                s.release_flow_lease(&f).await;
            }
            let polls = std::mem::take(&mut *s.inner.polls.lock().await);
            for (_, p) in polls {
                p.cancel.cancel();
            }
        });
    }
    pub async fn accept_carrier(&self, link: Link) -> Result<()> {
        let _permit = self.inner.carriers.clone().try_acquire_owned()?;
        self.serve(link).await
    }
    async fn cleanup(&self) {
        self.inner
            .device_limits
            .lock()
            .await
            .retain(|_, v| v.strong_count() > 0);
        let mut flows = self.inner.flows.lock().await;
        let mut expired = Vec::new();
        for (id, f) in flows.iter() {
            let state = f.state.lock().await;
            if !state.attached && state.detached.elapsed() > Duration::from_secs(30) {
                expired.push(id.clone());
            }
        }
        let removed: Vec<_> = expired.iter().filter_map(|id| flows.remove(id)).collect();
        drop(flows);
        for f in &removed {
            f.cancel.cancel();
        }
        for f in removed {
            self.release_flow_lease(&f).await;
        }
        let mut polls = self.inner.polls.lock().await;
        let mut expired = Vec::new();
        for (id, p) in polls.iter() {
            if p.last.lock().await.elapsed() > Duration::from_secs(45) {
                expired.push(id.clone());
            }
        }
        for id in expired {
            if let Some(p) = polls.remove(&id) {
                p.cancel.cancel();
            }
        }
    }
    async fn refresh_flow_lease(&self, flow: &Flow) -> Result<()> {
        let _operation = flow.lease_operation.lock().await;
        ensure!(
            !self.inner.shutdown.is_cancelled() && !flow.cancel.is_cancelled(),
            "flow closed"
        );
        self.inner.access.lease(&flow.device, &flow.id).await?;
        Ok(())
    }
    async fn release_flow_lease(&self, flow: &Flow) {
        flow.cancel.cancel();
        let _operation = flow.lease_operation.lock().await;
        self.inner.access.release(&flow.id).await;
    }
    async fn serve(&self, mut link: Link) -> Result<()> {
        ensure!(!self.inner.shutdown.is_cancelled(), "server shutdown");
        let mut handshake = crypto::server_handshake(&self.inner.config.private_key)?;
        let first = timeout(Duration::from_secs(10), link.recv()).await??;
        let mut buffer = vec![0; MAX_RECORD];
        handshake.read_message(&first, &mut buffer)?;
        let remote = hex::encode(
            handshake
                .get_remote_static()
                .ok_or_else(|| anyhow!("missing device key"))?,
        );
        let n = handshake.write_message(&[], &mut buffer)?;
        link.send(buffer[..n].to_vec()).await?;
        let mut cipher = Cipher::new(handshake.into_stateless_transport_mode()?);
        let auth = timeout(Duration::from_secs(10), link.recv()).await??;
        let token = match Frame::decode(&cipher.decrypt(&auth)?)? {
            Frame::Auth { token } => token,
            _ => bail!("authentication required"),
        };
        let identity = self.inner.access.authenticate(&token).await?;
        ensure!(
            remote == identity.public_key,
            "device key does not match enrollment"
        );
        let request = receive(&mut link, &mut cipher).await?;
        if matches!(request, Frame::Multiplex) {
            transmit(&link, &mut cipher, &Frame::MultiplexReady).await?;
            let cancel = self.inner.shutdown.child_token();
            let mut connection = crate::multiplex::server(link, cipher, cancel.clone()).await?;
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _=self.inner.shutdown.cancelled()=>break,
                    done=tasks.join_next(), if !tasks.is_empty()=>{let _=done;},
                    incoming=connection.accept()=>{
                        let Some(Ok((request, response)))=incoming else {break;};
                        let Ok(virtual_link)=crate::multiplex::accept(request,response,&cancel) else {continue;};
                        let server=self.clone();let identity=identity.clone();
                        tasks.spawn(async move {
                            let mut cipher=Cipher::multiplexed();
                            let mut link=virtual_link;
                            let request=timeout(Duration::from_secs(10),receive(&mut link,&mut cipher)).await??;
                            server.serve_authenticated(identity,link,cipher,request).await
                        });
                    },
                }
            }
            cancel.cancel();
            // Let logical pumps mark retained flows detached before returning.
            while tasks.join_next().await.is_some() {}
            return Ok(());
        }
        self.serve_authenticated(identity, link, cipher, request)
            .await
    }
    async fn serve_authenticated(
        &self,
        identity: DeviceIdentity,
        mut link: Link,
        mut cipher: Cipher,
        request: Frame,
    ) -> Result<()> {
        if matches!(request, Frame::PerformanceProbe) {
            let permit = self.inner.performance_slots.try_acquire();
            if permit.is_err()
                || !self
                    .inner
                    .performance_budget
                    .lock()
                    .await
                    .admit(&identity.id, Instant::now())
            {
                transmit(
                    &link,
                    &mut cipher,
                    &Frame::Error {
                        code: "performance_busy".into(),
                    },
                )
                .await?;
                let _ = timeout(Duration::from_secs(1), link.recv()).await;
                return Ok(());
            }
            let _permit = permit?;
            return timeout(Duration::from_secs(5), async {
                use crate::adaptive::PROBE_BYTES;
                transmit(&link, &mut cipher, &Frame::PerformanceReady { bytes: PROBE_BYTES as u32 }).await?;
                // No external target or retained flow. Encryption prevents CDN compression of the sample.
                let bytes = vec![0u8; CHUNK];
                for offset in (0..PROBE_BYTES).step_by(CHUNK) {
                    transmit(&link, &mut cipher, &Frame::Data { offset: offset as u64, bytes: bytes.clone() }).await?;
                }
                transmit(&link, &mut cipher, &Frame::Fin { offset: PROBE_BYTES as u64 }).await?;
                ensure!(matches!(receive(&mut link, &mut cipher).await?, Frame::Ack { offset } if offset == PROBE_BYTES as u64), "invalid performance receipt");
                transmit(&link, &mut cipher, &Frame::Pong).await?;
                // Let the client consume the queued completion before dropping its logical pump.
                let _ = timeout(Duration::from_secs(1), link.recv()).await;
                Ok::<_, anyhow::Error>(())
            }).await?;
        }
        if matches!(request, Frame::Probe) {
            ensure!(
                self.inner.egress.as_ref().is_none_or(GatewayPool::ready),
                "no healthy exit"
            );
            transmit(&link, &mut cipher, &Frame::Pong).await?;
            // send() queues a bounded carrier record. Keep its pump alive until
            // the probing peer closes, so dropping Link cannot cancel a queued Pong.
            // The authenticated probe never opens a target or acquires a lease.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), link.recv()).await;
            return Ok(());
        }
        if matches!(request, Frame::OpenDatagram) {
            ensure!(
                self.inner.access.datagrams_allowed().await?,
                "UDP disabled by server egress policy"
            );
            return self
                .serve_datagrams(&identity.id, &mut link, &mut cipher)
                .await;
        }
        let (flow, received) = match request {
            Frame::Open { host, port } => {
                let f = self
                    .create_flow(&identity.id, &host, port, &link.cancellation_token())
                    .await?;
                let ack = Frame::Opened {
                    id: f.id.to_string(),
                    secret: f.secret.clone(),
                };
                transmit(&link, &mut cipher, &ack).await?;
                (f, 0)
            }
            Frame::Resume {
                id,
                secret,
                received,
            } => {
                let f = self
                    .inner
                    .flows
                    .lock()
                    .await
                    .get(id.as_str())
                    .cloned()
                    .ok_or_else(|| anyhow!("session expired"))?;
                ensure!(
                    f.device.as_ref() == identity.id
                        && constant_eq(secret.as_bytes(), f.secret.as_bytes()),
                    "invalid resumption"
                );
                (f, received)
            }
            _ => bail!("open or resume required"),
        };
        self.refresh_flow_lease(&flow).await?;
        let generation = {
            let map = self.inner.flows.lock().await;
            ensure!(
                map.get(flow.id.as_ref())
                    .is_some_and(|f| Arc::ptr_eq(f, &flow)),
                "session expired"
            );
            let mut st = flow.state.lock().await;
            ensure!(
                received >= st.acknowledged && received <= st.downloaded,
                "invalid resume offset"
            );
            st.generation += 1;
            st.attached = true;
            // Resume.received is a cumulative ACK, including bytes whose ACK
            // was lost with the old carrier. Reclaim space before resuming.
            st.acknowledged = received;
            while st
                .replay
                .front()
                .is_some_and(|(off, b)| off + b.len() as u64 <= received)
            {
                st.replay.pop_front();
            }
            st.generation
        };
        flow.space.notify_one();
        let uploaded = flow.state.lock().await.uploaded;
        let ready = transmit(&link, &mut cipher, &Frame::Resumed { uploaded }).await;
        if ready.is_err() {
            let mut st = flow.state.lock().await;
            if st.generation == generation {
                st.attached = false;
                st.detached = Instant::now();
            }
            return ready;
        }
        let result = self
            .pump(&flow, generation, received, &mut link, &mut cipher)
            .await;
        {
            let mut st = flow.state.lock().await;
            if st.generation == generation {
                st.attached = false;
                st.detached = Instant::now();
            }
        }
        result
    }
    async fn serve_datagrams(
        &self,
        device: &str,
        link: &mut Link,
        cipher: &mut Cipher,
    ) -> Result<()> {
        let (_device_id, _device_permit) = self.device_permit(device).await?;
        let _permit = timeout(
            Duration::from_secs(20),
            self.inner.flow_permits.clone().acquire_owned(),
        )
        .await??;
        let id = random_id();
        self.inner.access.lease(device, &id).await?;
        let result = async {
            let egress = self.inner.egress.as_ref();
            let (mut socket, qualification) = match egress {
                Some(gateways) => timeout(Duration::from_secs(8), gateways.associate()).await??,
                None => (Datagrams::direct().await?, self.inner.shutdown.clone()),
            };
            let route = socket.gateway().zip(egress);
            transmit(link, cipher, &Frame::DatagramReady).await?;
            let mut allowed = HashMap::<SocketAddr, Instant>::new();
            let mut cache = HashMap::<(String,u16), (SocketAddr, Instant)>::new();
            let mut buffer = vec![0u8; CHUNK + 23];
            let mut other = vec![0u8; CHUNK + 23];
            let mut heartbeat = tokio::time::interval(Duration::from_secs(10));
            let mut receive_deadline = tokio::time::Instant::now() + Duration::from_secs(35);
            loop {
                tokio::select! {
                    _ = self.inner.shutdown.cancelled() => break,
                    _ = qualification.cancelled() => bail!("UDP exit lost qualification"),
                    _ = tokio::time::sleep_until(receive_deadline) => bail!("datagram peer timed out"),
                    _ = heartbeat.tick() => {
                        ensure!(self.inner.access.datagrams_allowed().await?, "UDP disabled by server egress policy");
                        if let Some((index, pool)) = route { pool.ensure_qualified(index)?; }
                        self.inner.access.lease(device, &id).await?;
                        transmit(link, cipher, &Frame::Ping).await?;
                    },
                    received = socket.recv(&mut buffer, &mut other) => {
                        let (n,address) = received?;
                        if let Some((index,pool)) = route { pool.ensure_qualified(index)?; }
                        if (1..=CHUNK).contains(&n) && allowed.get(&address).is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
                            self.inner.access.charge(device, n).await?;
                            transmit(link,cipher,&Frame::Datagram {
                                host:address.ip().to_string(), port:address.port(), bytes:buffer[..n].to_vec()
                            }).await?;
                        }
                    },
                    frame = receive(link,cipher) => {
                        let frame = frame?;
                        receive_deadline = tokio::time::Instant::now() + Duration::from_secs(35);
                        match frame {
                            Frame::Datagram { host,port,bytes } => {
                                ensure!(self.inner.access.datagrams_allowed().await?, "UDP disabled by server egress policy");
                                ensure!(!host.is_empty() && host.len()<=253 && port!=0 && !bytes.is_empty() && bytes.len()<=CHUNK,"invalid datagram");
                                cache.retain(|_,(_,t)| t.elapsed() < Duration::from_secs(60));
                                allowed.retain(|_,t| t.elapsed() < Duration::from_secs(60));
                                let key = (host.clone(),port);
                                let address = if let Some((address,_)) = cache.get(&key) { *address } else {
                                    ensure!(cache.len()<64, "too many datagram targets");
                                    let allow_private = self.inner.config.allow_private_targets;
                                    let address = timeout(Duration::from_secs(5), async {
                                        if let Some((index,pool)) = route {
                                            return pool.resolve_datagram(index,&host,port,allow_private).await;
                                        }
                                        let addresses:Vec<_> = tokio::net::lookup_host((host.as_str(),port)).await?.take(16).collect();
                                        ensure!(!addresses.is_empty(),"target unavailable");
                                        ensure!(allow_private || addresses.iter().all(|a| public_target(a.ip())), "target forbidden");
                                        Ok::<_,anyhow::Error>(addresses[0])
                                    }).await??;
                                    // The gateway's DoH cache honors TTL and Age. A
                                    // per-association entry must not outlive that answer.
                                    if route.is_none() || host.parse::<IpAddr>().is_ok() {
                                        cache.insert(key,(address,Instant::now()));
                                    }
                                    address
                                };
                                ensure!(allowed.len()<64 || allowed.contains_key(&address),"too many datagram targets");
                                if let Some((index,pool)) = route { pool.ensure_qualified(index)?; }
                                self.inner.access.charge(device, bytes.len()).await?;
                                socket.send(&bytes,address).await?;
                                allowed.insert(address, Instant::now());
                            },
                            Frame::Ping => transmit(link,cipher,&Frame::Pong).await?,
                            Frame::Pong => {},
                            Frame::Fin{..} => break,
                            _ => bail!("unexpected datagram frame"),
                        }
                    }
                }
            }
            Ok(())
        }.await;
        self.inner.access.release(&id).await;
        result
    }
    async fn create_flow(
        &self,
        device: &str,
        host: &str,
        port: u16,
        peer: &CancellationToken,
    ) -> Result<Arc<Flow>> {
        ensure!(!self.inner.shutdown.is_cancelled(), "server shutdown");
        let (device_id, device_permit, permit) = tokio::select! {
            _=peer.cancelled()=>bail!("opening peer closed"),
            _=self.inner.shutdown.cancelled()=>bail!("server shutdown"),
            permits=timeout(Duration::from_secs(20),async {
                let (device_id, device) = self.device_permit(device).await?;
                let global=self.inner.flow_permits.clone().acquire_owned().await?;
                Ok::<_,anyhow::Error>((device_id, device,global))
            })=>permits??,
        };
        ensure!(
            !host.is_empty() && host.len() <= 253 && port != 0,
            "invalid target"
        );
        let id: Arc<str> = Arc::from(random_id());
        ensure!(!self.inner.shutdown.is_cancelled(), "server shutdown");
        self.inner.access.lease(device, &id).await?;
        // Do not cancel the lease future itself: the backing AccessControl may
        // have committed the durable lease just before cancellation. Once it
        // returns, every later exit path releases that lease exactly once.
        if self.inner.shutdown.is_cancelled() || peer.is_cancelled() {
            self.inner.access.release(&id).await;
            bail!("opening peer closed");
        }
        let dial = async {
            let _dial = self.inner.dial_budget.acquire().await?;
            let allow_private = self.inner.config.allow_private_targets;
            // Resolve local DNS for selective admin rules only when they are enabled.
            // Otherwise a configured global gateway retains its own resolver policy.
            let selective = if !self.inner.access.datagrams_allowed().await? {
                let addresses: Vec<_> = timeout(
                    Duration::from_secs(10),
                    tokio::net::lookup_host((host, port)),
                )
                .await??
                .take(16)
                .collect();
                ensure!(!addresses.is_empty(), "target unavailable");
                ensure!(
                    allow_private || addresses.iter().all(|a| public_target(a.ip())),
                    "target forbidden"
                );
                self.inner
                    .access
                    .tcp_egress(host, &addresses)
                    .await?
                    .map(|proxy| (proxy, addresses))
            } else {
                None
            };
            let (socket, qualification) = if let Some((proxy, addresses)) = selective {
                ensure!(
                    proxy.ip().is_loopback() && proxy.port() != 0,
                    "invalid server egress proxy"
                );
                (
                    crate::egress::connect_selective(proxy, addresses[0]).await?,
                    self.inner.shutdown.clone(),
                )
            } else if let Some(gateways) = &self.inner.egress {
                gateways.connect(host, port, allow_private).await?
            } else {
                let addresses: Vec<_> = timeout(
                    Duration::from_secs(10),
                    tokio::net::lookup_host((host, port)),
                )
                .await??
                .take(16)
                .collect();
                ensure!(!addresses.is_empty(), "target unavailable");
                ensure!(
                    allow_private || addresses.iter().all(|a| public_target(a.ip())),
                    "target forbidden"
                );
                (
                    timeout(
                        Duration::from_secs(10),
                        TcpStream::connect(addresses.as_slice()),
                    )
                    .await??,
                    self.inner.shutdown.clone(),
                )
            };
            socket.set_nodelay(true)?;
            Ok::<_, anyhow::Error>((socket, qualification))
        };
        let dial = tokio::select! {
            _ = peer.cancelled() => Err(anyhow!("opening peer closed")),
            _ = self.inner.shutdown.cancelled() => Err(anyhow!("server shutdown")),
            result = timeout(Duration::from_secs(20),dial) => result.unwrap_or_else(|_|Err(anyhow!("target admission timed out"))),
        };
        let (socket, qualification) = match dial {
            Ok(s) => s,
            Err(e) => {
                self.inner.access.release(&id).await;
                return Err(e);
            }
        };
        let (read, write) = socket.into_split();
        let (upload, rx) = crate::channel::bounded(4);
        let f = Arc::new(Flow {
            id: id.clone(),
            secret: random_id(),
            device: device_id,
            state: Mutex::new(FlowState {
                uploaded: 0,
                upload_fin: false,
                downloaded: 0,
                acknowledged: 0,
                replay: VecDeque::new(),
                download_fin: false,
                error: false,
                generation: 0,
                attached: false,
                detached: Instant::now(),
            }),
            upload,
            notify: Notify::new(),
            space: Notify::new(),
            cancel: CancellationToken::new(),
            lease_operation: Mutex::new(()),
            _permit: permit,
            _device_permit: device_permit,
        });
        // Serialize publication with shutdown's flow-map drain. If shutdown
        // won the race while dialing, keep the flow private and release its
        // durable lease and permit rather than spawning orphaned workers.
        let mut flows = self.inner.flows.lock().await;
        if self.inner.shutdown.is_cancelled() {
            drop(flows);
            f.cancel.cancel();
            self.inner.access.release(&id).await;
            bail!("server shutdown");
        }
        flows.insert(id, f.clone());
        drop(flows);
        let target_flow = f.clone();
        let access = self.inner.access.clone();
        let replay_budget = self.inner.replay_budget.clone();
        // One duplex target task per flow, with demand-allocated buffers. The
        // socket and replay journal survive replacement of its carrier task.
        let target_worker = async move {
            let result = async {
                let mut write=write;
                let mut rx=rx;
                let mut upload:Option<Buffer>=None;
                let mut position=0;
                let mut upload_closed=false;
                let mut download_closed=false;
                let mut deadline=tokio::time::Instant::now();
                loop {
                    let space=target_flow.space.notified();
                    let can_read={
                        let st=target_flow.state.lock().await;
                        !download_closed && st.replay.iter().map(|(_,b)|b.len()).sum::<usize>()+CHUNK<=REPLAY_BUDGET
                    };
                    if upload_closed && download_closed {break;}
                    tokio::select! {
                        _=target_flow.cancel.cancelled()=>return Ok(()),
                        _=qualification.cancelled()=>bail!("TCP exit lost qualification"),
                        _=space=>{},
                        _=tokio::time::sleep_until(deadline), if upload.is_some()=>bail!("target upload stalled"),
                        data=rx.recv(), if upload.is_none() && !upload_closed=>{
                            match data {
                                Some(Some(bytes))=>{upload=Some(bytes);position=0;deadline=tokio::time::Instant::now()+Duration::from_secs(15);},
                                Some(None)=>{write.shutdown().await?;upload_closed=true;},
                                None=>break,
                            }
                        },
                        n=write.write(upload.as_deref().map(|b|&b[position..]).unwrap_or_default()), if upload.is_some()=>{
                            let n=n?;ensure!(n>0,"target closed");position+=n;
                            deadline=tokio::time::Instant::now()+Duration::from_secs(15);
                            if position==upload.as_ref().expect("pending upload").len(){upload=None;position=0;}
                        },
                        bytes=buffer_budget::read(&read,&replay_budget), if can_read=>{
                            let bytes=bytes?;
                            let n=bytes.len();
                            if n==0 {
                                download_closed=true;
                                target_flow.state.lock().await.download_fin=true;
                            } else {
                                access.charge(&target_flow.device,n).await?;
                                let mut st=target_flow.state.lock().await;
                                let offset=st.downloaded;
                                st.downloaded+=n as u64;
                                st.replay.push_back((offset,bytes));
                            }
                            target_flow.notify.notify_one();
                        },
                    }
                }
                Ok::<(),anyhow::Error>(())
            }.await;
            if result.is_err() {
                target_flow.state.lock().await.error = true;
                target_flow.notify.notify_one();
            }
        };
        tokio::spawn(target_worker);
        Ok(f)
    }
    async fn pump(
        &self,
        f: &Arc<Flow>,
        generation: u64,
        mut cursor: u64,
        link: &mut Link,
        cipher: &mut Cipher,
    ) -> Result<()> {
        let mut sent_fin = false;
        let mut control: Option<Frame> = None;
        let mut pending_upload: Option<Frame> = None;
        let mut upload_memory = None;
        let mut upload_deadline = tokio::time::Instant::now();
        let outgoing = link.tx.clone();
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        let mut receive_deadline = tokio::time::Instant::now() + Duration::from_secs(35);
        loop {
            let notify = f.notify.notified();
            let mut next = None;
            {
                let st = f.state.lock().await;
                ensure!(st.generation == generation, "carrier replaced");
                ensure!(!st.error, "flow closed");
                let chunk = st
                    .replay
                    .iter()
                    .find(|(off, b)| off + b.len() as u64 > cursor)
                    .cloned();
                let end = st.download_fin && cursor == st.downloaded;
                drop(st);
                if let Some((off, b)) = chunk {
                    let skip = cursor.saturating_sub(off) as usize;
                    next = Some(Frame::Data {
                        offset: cursor,
                        bytes: b[skip..].to_vec(),
                    });
                }
                if end && !sent_fin {
                    next = Some(Frame::Fin { offset: cursor });
                }
            }
            // Wait for outbound capacity alongside incoming ACKs, uploads and
            // lease renewal. Draining replay in a send-only loop can deadlock
            // the peer's bounded queues during a bulk transfer.
            tokio::select! {
             _=self.inner.shutdown.cancelled()=>bail!("server shutdown"),
             _=f.cancel.cancelled()=>bail!("session closed"),
             _=tokio::time::sleep_until(receive_deadline)=>bail!("peer timed out"),
             _=tokio::time::sleep_until(upload_deadline), if pending_upload.is_some()=>bail!("target upload blocked"),
             memory=self.inner.upload_budget.clone().acquire_owned(), if pending_upload.is_some() && upload_memory.is_none()=>{
                upload_memory=Some(memory?);
             },
             permit=f.upload.reserve(), if pending_upload.is_some() && upload_memory.is_some()=>{
                let permit=permit.map_err(|_|anyhow!("target closed"))?;
                let mut st=f.state.lock().await;
                ensure!(st.generation==generation,"carrier replaced");
                match pending_upload.take().expect("pending upload exists") {
                    Frame::Data{offset,bytes}=>{
                        ensure!(!st.upload_fin,"upload closed");
                        let end=offset+bytes.len() as u64;
                        let unique=&bytes[(st.uploaded-offset) as usize..];
                        if let Err(e)=self.inner.access.charge(&f.device,unique.len()).await{st.error=true;return Err(e);}
                        permit.send(Some(Buffer::new(unique.to_vec(), upload_memory.take().expect("upload budget"))));
                        st.uploaded=end;
                        control=Some(Frame::Ack{offset:end});
                    },
                    Frame::Fin{..}=>{upload_memory.take();if !st.upload_fin{permit.send(None);st.upload_fin=true;}},
                    _=>unreachable!("only DATA and FIN enter upload queue"),
                }
             },
             permit=outgoing.reserve(), if control.is_some() || next.is_some()=>{
                let permit=permit.map_err(|_|anyhow!("carrier closed"))?;
                let frame=control.take().or(next).expect("outgoing frame exists");
                permit.send(cipher.encrypt(&frame.encode()?)?);
                match frame {
                    Frame::Data{offset,bytes}=>cursor=offset+bytes.len() as u64,
                    Frame::Fin{..}=>sent_fin=true,
                    _=>{},
                }
             },
             _=notify=>{},
             _=tick.tick(), if control.is_none()=>{self.refresh_flow_lease(f).await?;control=Some(Frame::Ping);},
             frame=receive(link,cipher), if control.is_none() && pending_upload.is_none()=>{let frame=frame?;receive_deadline=tokio::time::Instant::now()+Duration::from_secs(35);match frame {
              Frame::Data{offset,bytes}=>{
               ensure!(!bytes.is_empty() && bytes.len()<=CHUNK,"invalid data chunk");
               let end=offset.checked_add(bytes.len() as u64).ok_or_else(||anyhow!("offset overflow"))?;
               let committed={let st=f.state.lock().await;ensure!(st.generation==generation,"carrier replaced");ensure!(offset<=st.uploaded,"upload gap");ensure!(!st.upload_fin || end<=st.uploaded,"upload closed");st.uploaded};
               if end>committed {
                // Service download output while the target's bounded upload
                // queue is full. Only one extra record is retained here.
                pending_upload=Some(Frame::Data{offset,bytes});
                upload_deadline=tokio::time::Instant::now()+Duration::from_secs(10);
               } else {
                control=Some(Frame::Ack{offset:committed});
               }
              },
              Frame::Ack{offset}=>{let mut st=f.state.lock().await;ensure!(st.generation==generation,"carrier replaced");ensure!(offset>=st.acknowledged && offset<=st.downloaded,"invalid acknowledgement");st.acknowledged=offset;while st.replay.front().is_some_and(|(off,b)|off+b.len() as u64<=offset){st.replay.pop_front();}drop(st);f.space.notify_one();},
              Frame::Fin{offset}=>{
                let already={let st=f.state.lock().await;ensure!(st.generation==generation,"carrier replaced");ensure!(offset==st.uploaded,"invalid final offset");st.upload_fin};
                if !already{pending_upload=Some(Frame::Fin{offset});upload_deadline=tokio::time::Instant::now()+Duration::from_secs(10);}
              },
              Frame::Ping=>control=Some(Frame::Pong), Frame::Pong=>{}, _=>bail!("unexpected frame")
             }}
            }
        }
    }
}
async fn transmit(link: &Link, cipher: &mut Cipher, frame: &Frame) -> Result<()> {
    link.send(cipher.encrypt(&frame.encode()?)?).await
}
async fn receive(link: &mut Link, cipher: &mut Cipher) -> Result<Frame> {
    let b = timeout(Duration::from_secs(35), link.recv()).await??;
    Frame::decode(&cipher.decrypt(&b)?)
}
pub(crate) fn random_id() -> String {
    let mut b = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}
fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |v, (a, b)| v | (a ^ b)) == 0
}
pub(crate) fn public_target(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let b = a.octets();
            !(a.is_private()
                || a.is_documentation()
                || a.is_loopback()
                || a.is_link_local()
                || matches!(
                    b,
                    [0 | 224..=255, ..]
                    | [100, 64..=127, ..] // shared address space
                    | [192, 0, 0, _] // IETF protocol assignments
                    | [192, 88, 99, _] // deprecated 6to4 relay
                    | [198, 18..=19, ..] // benchmarking
                ))
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return public_target(IpAddr::V4(v4));
            }
            let b = a.octets();
            let s = a.segments();
            // Native global unicast only. Translation/transition addresses can
            // route to an embedded private IPv4 target on the origin's network.
            // In particular, never treat NAT64 or deprecated IPv4-compatible
            // addresses as ordinary public IPv6 destinations.
            b[0] & 0xe0 == 0x20
                && s[0] != 0x2002 // 6to4
                && !(s[0] == 0x2001 && s[1] == 0) // Teredo
                && !(s[0] == 0x2001 && s[1] == 2 && s[2] == 0) // benchmarking
                && !(s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                && !(s[0] == 0x3fff && s[1] & 0xf000 == 0) // documentation
                && !((s[4] == 0 || s[4] == 0x0200) && s[5] == 0x5efe) // ISATAP
        }
    }
}
async fn ws(State(s): State<Server>, upgrade: WebSocketUpgrade) -> axum::response::Response {
    let permit = match s.inner.carriers.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    upgrade
        .read_buffer_size(4096)
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_RECORD * 2)
        .max_message_size(MAX_RECORD)
        .max_frame_size(MAX_RECORD)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            let _ = s.serve(carrier::from_websocket(socket)).await;
        })
}
async fn open(State(s): State<Server>) -> Result<Json<OpenCarrier>, StatusCode> {
    let permit = s
        .inner
        .carriers
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let (link, input_rx, output_tx, cancel) = Link::channels();
    // Link expects an outbound consumer and inbound producer; polling is the remote peer.
    let p = Arc::new(Poll {
        input: output_tx_to_input(output_tx, cancel.clone()),
        output: Mutex::new(input_rx_to_output(input_rx, cancel.clone())),
        cancel: cancel.clone(),
        last: Mutex::new(Instant::now()),
    });
    let id = random_id();
    s.inner.polls.lock().await.insert(id.clone(), p);
    let ss = s.clone();
    let cleanup_id = id.clone();
    tokio::spawn(async move {
        let _permit = permit;
        let _ = ss.serve(link).await;
        ss.inner.polls.lock().await.remove(&cleanup_id);
        cancel.cancel();
    });
    Ok(Json(OpenCarrier { id, batch: true }))
}
// Channel adapters preserve the bounded direction and propagate peer closure.
fn output_tx_to_input(
    tx: crate::channel::Sender<Result<Vec<u8>>>,
    cancel: CancellationToken,
) -> mpsc::Sender<Vec<u8>> {
    let (input, mut rx) = mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            tokio::select! {_=cancel.cancelled()=>break,b=rx.recv()=>match b{Some(b)=>{tokio::select!{_=cancel.cancelled()=>break,r=tx.send(Ok(b))=>if r.is_err(){break}}},None=>break}}
        }
    });
    input
}
fn input_rx_to_output(
    mut rx: crate::channel::Receiver<Vec<u8>>,
    cancel: CancellationToken,
) -> mpsc::Receiver<Result<Vec<u8>>> {
    let (tx, out) = mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            tokio::select! {_=cancel.cancelled()=>break,b=rx.recv()=>match b{Some(b)=>{tokio::select!{_=cancel.cancelled()=>break,r=tx.send(Ok(b))=>if r.is_err(){break}}},None=>break}}
        }
    });
    out
}
async fn get_poll(s: &Server, h: &HeaderMap) -> Result<Arc<Poll>, StatusCode> {
    let id = h
        .get(CARRIER_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let map = s.inner.polls.lock().await;
    let p = map.get(id).cloned().ok_or(StatusCode::NOT_FOUND)?;
    *p.last.lock().await = Instant::now();
    Ok(p)
}
async fn send(State(s): State<Server>, h: HeaderMap, b: Bytes) -> Result<StatusCode, StatusCode> {
    let records = if h.get(carrier::BATCH_HEADER).is_some_and(|v| v == "1") {
        carrier::decode_batch(&b).map_err(|_| StatusCode::BAD_REQUEST)?
    } else {
        if b.is_empty() || b.len() > MAX_RECORD {
            return Err(StatusCode::BAD_REQUEST);
        }
        vec![b.to_vec()]
    };
    let p = get_poll(&s, &h).await?;
    timeout(Duration::from_secs(10), async {
        for record in records {
            p.input.send(record).await.map_err(|_| StatusCode::GONE)?;
        }
        Ok::<_, StatusCode>(())
    })
    .await
    .map_err(|_| StatusCode::REQUEST_TIMEOUT)??;
    Ok(StatusCode::NO_CONTENT)
}
async fn poll(
    State(s): State<Server>,
    h: HeaderMap,
) -> Result<axum::response::Response, StatusCode> {
    let p = get_poll(&s, &h).await?;
    let mut rx = p.output.lock().await;
    let result = tokio::select! {_=p.cancel.cancelled()=>return Err(StatusCode::GONE),r=timeout(Duration::from_secs(20),rx.recv())=>r};
    match result {
        Ok(Some(Ok(b))) => {
            if h.get(carrier::BATCH_HEADER).is_some_and(|v| v == "1") {
                let mut records = vec![b];
                let deadline = tokio::time::Instant::now() + carrier::BATCH_WINDOW;
                while records.len() < carrier::MAX_BATCH_RECORDS {
                    match tokio::time::timeout_at(deadline, rx.recv()).await {
                        Ok(Some(Ok(record))) => records.push(record),
                        _ => break,
                    }
                }
                Ok(carrier::encode_batch(&records)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                    .into_response())
            } else {
                Ok(b.into_response())
            }
        }
        Ok(_) => Err(StatusCode::GONE),
        Err(_) => Ok(StatusCode::NO_CONTENT.into_response()),
    }
}
async fn close(State(s): State<Server>, h: HeaderMap) -> Result<StatusCode, StatusCode> {
    let p = get_poll(&s, &h).await?;
    p.cancel.cancel();
    if let Some(id) = h.get(CARRIER_HEADER).and_then(|v| v.to_str().ok()) {
        s.inner.polls.lock().await.remove(id);
    }
    Ok(StatusCode::NO_CONTENT)
}
#[cfg(test)]
async fn write_target_chunk<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    cancel: &CancellationToken,
) -> Result<()> {
    tokio::select! {
        _ = cancel.cancelled() => bail!("flow closed"),
        result = writer.write_all(bytes) => result?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    #[test]
    fn performance_probe_rate_budget_bounds_clients_and_expires() {
        let now = Instant::now();
        let mut budget = ProbeBudget::default();
        for _ in 0..4 {
            assert!(budget.admit("same-device", now));
        }
        assert!(!budget.admit("same-device", now));
        for n in 0..60 {
            assert!(budget.admit(&format!("device-{n}"), now));
        }
        assert!(!budget.admit("overflow", now));
        assert!(budget.admit("same-device", now + Duration::from_secs(61)));
        assert_eq!(budget.devices.len(), 1);
    }

    struct MemoryTestAccess;
    #[async_trait]
    impl AccessControl for MemoryTestAccess {
        async fn authenticate(&self, _: &str) -> Result<DeviceIdentity> {
            unreachable!()
        }
        async fn lease(&self, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
        async fn charge(&self, _: &str, _: usize) -> Result<()> {
            Ok(())
        }
        async fn release(&self, _: &str) {}
    }

    #[tokio::test]
    async fn flow_shares_device_and_map_identity_storage() -> Result<()> {
        let (private_key, _) = crypto::keypair()?;
        let server = Server::new(
            ServerConfig {
                private_key: hex::decode(private_key)?,
                allow_private_targets: true,
                max_carriers: 1,
                max_flows: 2,
            },
            Arc::new(MemoryTestAccess),
        )?;
        let cancel = CancellationToken::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let target = listener.local_addr()?;
        let host = target.ip().to_string();
        let first = server
            .create_flow("device", &host, target.port(), &cancel)
            .await?;
        let second = server
            .create_flow("device", &host, target.port(), &cancel)
            .await?;
        assert!(Arc::ptr_eq(&first.device, &second.device));
        let flows = server.inner.flows.lock().await;
        assert!(Arc::ptr_eq(
            flows.get_key_value(first.id.as_ref()).unwrap().0,
            &first.id
        ));
        assert!(Arc::ptr_eq(
            flows.get_key_value(second.id.as_ref()).unwrap().0,
            &second.id
        ));
        drop(flows);
        first.cancel.cancel();
        second.cancel.cancel();
        let mut flows = server.inner.flows.lock().await;
        flows.remove(first.id.as_ref());
        flows.remove(second.id.as_ref());
        drop(flows);
        server.release_flow_lease(&first).await;
        server.release_flow_lease(&second).await;
        server.inner.shutdown.cancel();
        Ok(())
    }

    #[tokio::test]
    async fn blocked_target_writer_releases_its_socket_on_cancellation() -> Result<()> {
        let (mut writer, mut peer) = tokio::io::duplex(1);
        writer.write_all(&[1]).await?;
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task =
            tokio::spawn(
                async move { write_target_chunk(&mut writer, &[2, 3], &task_cancel).await },
            );
        tokio::task::yield_now().await;
        cancel.cancel();
        ensure!(
            timeout(Duration::from_secs(1), task).await??.is_err(),
            "blocked target write ignored shutdown"
        );
        let mut remaining = Vec::new();
        timeout(Duration::from_secs(1), peer.read_to_end(&mut remaining)).await??;
        ensure!(remaining == [1], "cancelled write sent additional data");
        Ok(())
    }
    #[test]
    fn target_policy_blocks_internal_and_metadata() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "100.64.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.51.100.10",
            "203.0.113.1",
            "::ffff:192.0.2.1",
        ] {
            assert!(!public_target(ip.parse().unwrap()), "{ip}");
        }
        assert!(public_target("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn target_policy_blocks_ipv6_translation_and_transition_bypasses() {
        for ip in [
            "64:ff9b::a9fe:a9fe",                   // NAT64: link-local metadata IPv4
            "64:ff9b::a00:1",                       // NAT64: private IPv4
            "64:ff9b::101:101",                     // NAT64 stays unavailable even for public IPv4
            "64:ff9b:1::a00:1",                     // local-use NAT64
            "::10.0.0.1",                           // deprecated IPv4-compatible
            "2002:0a00:0001::1",                    // 6to4: private relay
            "2001:0:4136:e378:8000:63bf:f5ff:fffe", // Teredo
            "2001:4860:1:1:0:5efe:a00:1",           // ISATAP private IPv4
            "2001:4860:1:1:200:5efe:a9fe:a9fe",     // ISATAP alternative U bit
            "fec0::1",                              // deprecated site-local
            "2001:2::1",                            // benchmarking
            "2001:db8::1",
            "3fff:fff::1",
        ] {
            assert!(!public_target(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:1.1.1.1",
        ] {
            assert!(public_target(ip.parse().unwrap()), "{ip}");
        }
    }
}
