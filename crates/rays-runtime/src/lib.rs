//! Shared Rust origin runtime used by the CLI and native administration app.
pub mod connector;
pub mod tuning;

use anyhow::{ensure, Context, Result};
use async_trait::async_trait;
pub use rays_control::cloudflare;
use rays_control::{ApiState, ControlStore};
use rays_network::server::DeviceIdentity;
use rays_network::{crypto, registry, AccessControl, Server, ServerConfig};
use std::{
    future::IntoFuture,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;
type CreditSlot = Arc<tokio::sync::Mutex<CreditState>>;
type CreditShard = tokio::sync::Mutex<std::collections::HashMap<String, CreditSlot>>;
type CreditShards = [CreditShard; 64];
type DbJob = Box<dyn FnOnce(ControlStore) + Send + 'static>;
const LEASE_TTL_SECS: u32 = 45;
const LEASE_RENEW_MARGIN_SECS: i64 = 20;
// In-process mutations invalidate immediately. Independent database writers
// are observed before spending more cached credit after this bounded interval.
const ACCESS_REVALIDATE: std::time::Duration = std::time::Duration::from_secs(1);

#[derive(Clone)]
struct DbExecutor {
    jobs: tokio::sync::mpsc::Sender<DbJob>,
}
impl DbExecutor {
    fn new(store: ControlStore) -> Self {
        let (jobs, mut queue) = tokio::sync::mpsc::channel::<DbJob>(128);
        tokio::spawn(async move {
            while let Some(job) = queue.recv().await {
                let store = store.clone();
                let _ = tokio::task::spawn_blocking(move || job(store)).await;
            }
        });
        Self { jobs }
    }

    async fn run<T, F>(&self, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(ControlStore) -> Result<T> + Send + 'static,
    {
        let (response, result) = tokio::sync::oneshot::channel();
        self.jobs
            .send(Box::new(move |store| {
                let _ = response.send(operation(store));
            }))
            .await
            .map_err(|_| anyhow::anyhow!("accounting worker stopped"))?;
        result.await?
    }
}

#[derive(Clone)]
struct Access {
    store: ControlStore,
    closing: Arc<AtomicBool>,
    credits: Arc<CreditShards>,
    leases: Arc<tokio::sync::Mutex<std::collections::HashMap<String, String>>>,
    db: DbExecutor,
}
struct CreditState {
    credit: Option<Credit>,
    active_leases: usize,
    session_lease: Option<(String, i64)>,
    authorization: Option<rays_control::DeviceAccessSnapshot>,
    authorization_checked: Option<std::time::Instant>,
    lease_checked: Option<(u64, std::time::Instant)>,
}
struct Credit {
    id: String,
    granted: u64,
    spent: u64,
}
impl Access {
    fn new(store: ControlStore) -> Self {
        let db = DbExecutor::new(store.clone());
        Self {
            store,
            closing: Arc::new(AtomicBool::new(false)),
            credits: Arc::new(std::array::from_fn(|_| {
                tokio::sync::Mutex::new(std::collections::HashMap::new())
            })),
            leases: Default::default(),
            db,
        }
    }
    fn credit_shard(device: &str) -> usize {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        device.hash(&mut hasher);
        hasher.finish() as usize % 64
    }

    async fn credit_slot(&self, device: &str) -> CreditSlot {
        let shard = &self.credits[Self::credit_shard(device)];
        let mut entries = shard.lock().await;
        entries
            .entry(device.to_owned())
            .or_insert_with(|| {
                Arc::new(tokio::sync::Mutex::new(CreditState {
                    credit: None,
                    active_leases: 0,
                    session_lease: None,
                    authorization: None,
                    authorization_checked: None,
                    lease_checked: None,
                }))
            })
            .clone()
    }

    async fn remove_idle_slot(&self, device: &str, slot: &CreditSlot) {
        let state = slot.lock().await;
        let idle = state.active_leases == 0 && state.credit.is_none();
        drop(state);
        if !idle {
            return;
        }
        let shard = &self.credits[Self::credit_shard(device)];
        let mut entries = shard.lock().await;
        if Arc::strong_count(slot) == 2
            && entries
                .get(device)
                .is_some_and(|current| Arc::ptr_eq(current, slot))
        {
            entries.remove(device);
        }
    }

    async fn flush(&self) -> Result<()> {
        let mut slots = Vec::new();
        for shard in self.credits.iter() {
            let entries = shard.lock().await;
            slots.extend(entries.values().cloned());
        }
        for slot in slots {
            let (credit, lease) = {
                let mut state = slot.lock().await;
                state.active_leases = 0;
                state.authorization = None;
                (state.credit.take(), state.session_lease.take())
            };
            if let Some(credit) = credit {
                self.blocking(move |store| Ok(store.settle_allowance(&credit.id, credit.spent)?))
                    .await?;
            }
            if let Some((lease_id, _)) = lease {
                self.blocking(move |store| Ok(store.release_lease(&lease_id)?))
                    .await?;
            }
        }
        self.leases.lock().await.clear();
        for shard in self.credits.iter() {
            shard.lock().await.clear();
        }
        Ok(())
    }

    async fn blocking<T, F>(&self, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(ControlStore) -> Result<T> + Send + 'static,
    {
        self.db.run(operation).await
    }

    async fn authorize(&self, device: &str, state: &mut CreditState) -> Result<()> {
        let now = unix_now();
        let revision = self.store.access_revision();
        if let Some(snapshot) = state.authorization {
            if snapshot.revision == revision
                && state
                    .authorization_checked
                    .is_some_and(|at| at.elapsed() < ACCESS_REVALIDATE)
            {
                ensure!(
                    snapshot.valid_until.is_none_or(|end| end > now),
                    "user expired"
                );
                return Ok(());
            }
        }
        let checked = std::time::Instant::now();
        let device = device.to_owned();
        let snapshot = self
            .blocking(move |store| Ok(store.activate_device_usage_snapshot(&device)?))
            .await?;
        ensure!(
            snapshot.valid_until.is_none_or(|end| end > unix_now()),
            "user expired"
        );
        state.authorization = Some(snapshot);
        state.authorization_checked = Some(checked);
        Ok(())
    }
}
#[async_trait]
impl AccessControl for Access {
    async fn tcp_egress(&self, host: &str, addresses: &[SocketAddr]) -> Result<Option<SocketAddr>> {
        Ok(self.store.warp_proxy_for(host, addresses))
    }
    async fn datagrams_allowed(&self) -> Result<bool> {
        Ok(!self.store.warp_blocks_udp())
    }
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
        let token = token.to_owned();
        self.blocking(move |store| {
            let id = store.authenticate_tunnel(&token)?;
            let public_key = store.device_public_key(&id)?;
            Ok(DeviceIdentity { id, public_key })
        })
        .await
    }
    async fn lease(&self, device: &str, id: &str) -> Result<()> {
        ensure!(!self.closing.load(Ordering::Acquire), "server stopping");
        let slot = self.credit_slot(device).await;
        let mut state = slot.lock().await;
        let is_new = {
            let leases = self.leases.lock().await;
            match leases.get(id) {
                Some(existing) => {
                    ensure!(existing == device, "lease identity changed devices");
                    false
                }
                None => true,
            }
        };
        let revision = self.store.access_revision();
        let now = unix_now();
        let checked = std::time::Instant::now();
        let fresh = state
            .lease_checked
            .is_some_and(|(seen, at)| seen == revision && at.elapsed() < ACCESS_REVALIDATE)
            && state
                .session_lease
                .as_ref()
                .is_some_and(|(_, end)| *end > now + LEASE_RENEW_MARGIN_SECS);
        if !fresh {
            let session_id = state
                .session_lease
                .as_ref()
                .map(|(id, _)| id.clone())
                .unwrap_or_else(random_id);
            let device_owned = device.to_owned();
            let lease_id = session_id.clone();
            let end = self
                .blocking(move |store| {
                    Ok(store.acquire_lease(&device_owned, &lease_id, LEASE_TTL_SECS)?)
                })
                .await?;
            state.session_lease = Some((session_id, end));
            // Capture the revision before the DB operation: a concurrent admin
            // update must not accidentally validate an older lease result.
            state.lease_checked = Some((revision, checked));
        }
        if is_new {
            let mut leases = self.leases.lock().await;
            if let Some(existing) = leases.get(id) {
                ensure!(existing == device, "lease identity changed devices");
            } else {
                leases.insert(id.to_owned(), device.to_owned());
                state.active_leases += 1;
            }
        }
        Ok(())
    }
    async fn charge(&self, device: &str, bytes: usize) -> Result<()> {
        ensure!(
            bytes > 0 && bytes <= rays_network::wire::CHUNK,
            "invalid usage chunk"
        );
        let slot = self.credit_slot(device).await;
        let mut state = slot.lock().await;
        ensure!(!self.closing.load(Ordering::Acquire), "server stopping");
        if state
            .credit
            .as_ref()
            .is_some_and(|credit| credit.granted - credit.spent < bytes as u64)
        {
            let old = state.credit.take().expect("insufficient credit exists");
            self.blocking(move |store| Ok(store.settle_allowance(&old.id, old.spent)?))
                .await?;
        }
        if state.credit.is_none() {
            use rand::RngCore;
            let mut random = [0; 16];
            rand::rngs::OsRng.fill_bytes(&mut random);
            let id = hex::encode(random);
            let reservation = id.clone();
            let d = device.to_owned();
            let granted = self
                .blocking(move |store| Ok(store.reserve_allowance(&d, &reservation, 64 * 1024)?))
                .await?;
            if granted < bytes as u64 {
                if granted > 0 {
                    self.blocking(move |store| Ok(store.settle_allowance(&id, 0)?))
                        .await?;
                }
                anyhow::bail!("quota exceeded");
            }
            state.credit = Some(Credit {
                id,
                granted,
                spent: 0,
            });
        }
        self.authorize(device, &mut state).await?;
        state.credit.as_mut().expect("credit was reserved").spent += bytes as u64;
        Ok(())
    }

    async fn release(&self, id: &str) {
        let device = self.leases.lock().await.remove(id);
        if let Some(device) = device {
            let slot = self.credit_slot(&device).await;
            let mut state = slot.lock().await;
            state.active_leases = state.active_leases.saturating_sub(1);
            let last_lease = state.active_leases == 0;
            let session_lease = if last_lease {
                state.lease_checked = None;
                state.session_lease.take()
            } else {
                None
            };
            if last_lease {
                state.authorization = None;
            }
            let credit = if state.active_leases == 0 {
                state.credit.take()
            } else {
                None
            };
            if let Some(credit) = credit {
                // Keep the slot locked until settlement finishes. Otherwise
                // shutdown flush can observe an empty slot and return while
                // its final durable accounting operation is still in flight.
                let _ = self
                    .blocking(move |store| Ok(store.settle_allowance(&credit.id, credit.spent)?))
                    .await;
            }
            if let Some((lease_id, _)) = session_lease {
                let _ = self
                    .blocking(move |store| Ok(store.release_lease(&lease_id)?))
                    .await;
            }
            drop(state);
            self.remove_idle_slot(&device, &slot).await;
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn random_id() -> String {
    use rand::RngCore;
    let mut bytes = [0; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub struct NativeListeners {
    pub tls_listen: Option<SocketAddr>,
    pub quic_listen: Option<SocketAddr>,
    pub certificate_der: Vec<u8>,
    pub private_key_pkcs8_der: Vec<u8>,
}
impl Drop for NativeListeners {
    fn drop(&mut self) {
        self.private_key_pkcs8_der.zeroize();
    }
}
/// Admission limits, distinct from measured hardware capacity.
#[derive(Clone, Copy)]
pub struct ServerLimits {
    pub max_carriers: usize,
    pub max_flows: usize,
}
impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_carriers: 256,
            max_flows: 8192,
        }
    }
}

#[derive(Default)]
pub struct DirectListeners {
    pub enabled: bool,
    pub tls13_only: bool,
    pub tcp: Vec<SocketAddr>,
    pub smtp: Option<SocketAddr>,
    pub http: Option<SocketAddr>,
    pub http3: Option<SocketAddr>,
    pub public_ip: Option<std::net::IpAddr>,
}

pub struct ServerOptions {
    pub direct: DirectListeners,
    pub limits: ServerLimits,
    pub listen: SocketAddr,
    pub state_dir: PathBuf,
    pub web_dir: Option<PathBuf>,
    pub public_base: Option<String>,
    pub admin_password: String,
    pub totp_seed: Option<String>,
    pub allow_private_targets: bool,
    pub egress_socks: Option<SocketAddr>,
    pub native_listeners: Option<NativeListeners>,
    pub extra_public_origins: Vec<String>,
}
impl Drop for ServerOptions {
    fn drop(&mut self) {
        self.admin_password.zeroize();
        self.totp_seed.zeroize();
    }
}
pub struct ServerHandle {
    pub address: SocketAddr,
    pub server_public_key: String,
    pub tls_address: Option<SocketAddr>,
    pub quic_address: Option<SocketAddr>,
    cancel: CancellationToken,
    policy_controller: ApiState,
    task: Option<tokio::task::JoinHandle<Result<()>>>,
}
impl ServerHandle {
    pub fn policy_controller(&self) -> ApiState {
        self.policy_controller.clone()
    }
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(|task| task.is_finished())
    }
    pub fn shutdown_token(&self) -> CancellationToken {
        self.cancel.clone()
    }
    pub async fn stop(mut self) -> Result<()> {
        self.cancel.cancel();
        self.task.take().expect("server task present").await?
    }
    pub async fn wait(mut self) -> Result<()> {
        self.task.take().expect("server task present").await?
    }
}
impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
pub async fn start(options: ServerOptions) -> Result<ServerHandle> {
    start_with_gateways(options, None).await
}

/// Keep the original single gateway API for clients that disable UDP.
pub async fn start_with_gateways(
    mut options: ServerOptions,
    gateways: Option<rays_network::egress::GatewayConfig>,
) -> Result<ServerHandle> {
    ensure!(
        gateways.is_none() || options.egress_socks.is_none(),
        "conflicting gateway settings"
    );
    let gateways = gateways.or_else(|| {
        options
            .egress_socks
            .map(rays_network::egress::GatewayConfig::single)
    });
    if let Some(config) = &gateways {
        config.validate()?;
    }
    ensure!(
        (1..=rays_network::server::MAX_ADMISSION_LIMIT).contains(&options.limits.max_carriers)
            && (1..=rays_network::server::MAX_ADMISSION_LIMIT).contains(&options.limits.max_flows),
        "admission limits must be between 1 and 1000000"
    );
    ensure!(
        options.direct.enabled
            || (options.direct.tcp.is_empty()
                && options.direct.smtp.is_none()
                && options.direct.http.is_none()
                && options.direct.http3.is_none()
                && !options.direct.tls13_only
                && options.direct.public_ip.is_none()),
        "direct listeners require explicit opt-in"
    );
    ensure!(
        options.direct.tcp.len() <= 2,
        "at most two direct TCP listeners"
    );
    let mut native = options.native_listeners.take();
    ensure!(
        !options.direct.tls13_only
            || native
                .as_ref()
                .is_some_and(|listeners| listeners.tls_listen.is_some()),
        "TLS 1.3 only requires a direct TLS listener"
    );
    if let Some(native) = &native {
        ensure!(
            native.tls_listen.is_some()
                || native.quic_listen.is_some()
                || options.direct.http3.is_some(),
            "native listener address required"
        );
        for address in [native.tls_listen, native.quic_listen]
            .into_iter()
            .flatten()
        {
            ensure!(
                options.direct.enabled || address.ip().is_loopback(),
                "native origin listeners must be loopback behind private ingress"
            );
        }
        rays_network::tls::validate_server_identity(
            &native.certificate_der,
            &native.private_key_pkcs8_der,
        )?;
    }
    ensure!(
        options.listen.ip().is_loopback(),
        "origin HTTP listener must be loopback; use protected ingress"
    );
    ensure!(
        (12..=128).contains(&options.admin_password.len()),
        "admin password must be 12..128 bytes"
    );
    std::fs::create_dir_all(&options.state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&options.state_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let key = load_key(&options.state_dir.join("server.key"))?;
    let server_public_key = crypto::public_key(&key)?;
    let policy_key = zeroize::Zeroizing::new(load_key(&options.state_dir.join("policy.key"))?);
    let store = ControlStore::open(options.state_dir.join("control.db"))?;
    let mut state = ApiState::new(store.clone(), &options.admin_password)?;
    options.admin_password.zeroize();
    if let Some(seed) = &options.totp_seed {
        state = state.with_totp_seed(seed)?;
    }
    options.totp_seed.zeroize();
    let mut public_origins = options.extra_public_origins.clone();
    if let Some(base) = &options.public_base {
        public_origins.insert(0, base.clone());
    }
    let mut seen_origins = std::collections::HashSet::new();
    public_origins.retain(|origin| seen_origins.insert(origin.clone()));
    if !public_origins.is_empty() {
        state = state.with_policy_signing_key(
            policy_key
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid policy key"))?,
            public_origins,
        )?;
        let mut transports = vec!["websocket".into(), "https_polling".into()];
        if !options.direct.enabled
            && native
                .as_ref()
                .is_some_and(|native| native.tls_listen.is_some())
        {
            transports.push("native_tls".into());
        }
        if !options.direct.enabled
            && native
                .as_ref()
                .is_some_and(|native| native.quic_listen.is_some())
        {
            transports.push("native_quic".into());
        }
        state = state.with_policy_identity(server_public_key.clone(), transports)?;
    }
    let listener = tokio::net::TcpListener::bind(options.listen).await?;
    let address = listener.local_addr()?;
    let tls_listener = if let Some(bind) = native.as_ref().and_then(|native| native.tls_listen) {
        Some(tokio::net::TcpListener::bind(bind).await?)
    } else {
        None
    };
    let quic_listener = if let Some(bind) = native.as_ref().and_then(|native| native.quic_listen) {
        let native = native.as_ref().expect("native configuration present");
        Some(rays_network::quic::Listener::bind(
            bind,
            native.certificate_der.clone(),
            native.private_key_pkcs8_der.clone(),
        )?)
    } else {
        None
    };
    let http3_listener = match options.direct.http3 {
        Some(bind) => {
            let native = native
                .as_ref()
                .context("HTTP/3 listener requires a native certificate")?;
            Some(rays_network::quic::Listener::bind_http3(
                bind,
                native.certificate_der.clone(),
                native.private_key_pkcs8_der.clone(),
            )?)
        }
        None => None,
    };
    let mut direct_streams = Vec::new();
    for (bind, smtp) in options
        .direct
        .tcp
        .iter()
        .map(|address| (*address, false))
        .chain(options.direct.smtp.map(|address| (address, true)))
    {
        direct_streams.push((tokio::net::TcpListener::bind(bind).await?, smtp));
    }
    let direct_http = match options.direct.http {
        Some(bind) => Some(tokio::net::TcpListener::bind(bind).await?),
        None => None,
    };
    let direct_enabled = options.direct.enabled;
    let tls_address = tls_listener
        .as_ref()
        .map(|listener| listener.local_addr())
        .transpose()?;
    let quic_address = quic_listener
        .as_ref()
        .map(|listener| listener.address())
        .transpose()?;
    if let Some(ip) = options.direct.public_ip {
        use base64::Engine;
        let pin = native.as_ref().map(|identity| {
            base64::engine::general_purpose::STANDARD.encode(&identity.certificate_der)
        });
        let mut endpoints = Vec::new();
        let mut advertise = |id: &str, transport: &str, scheme: &str, port: u16, pinned: bool| {
            endpoints.push(rays_control::DirectPolicyEndpoint {
                id: id.into(),
                url: format!("{scheme}://{}", SocketAddr::new(ip, port)),
                transport: transport.into(),
                certificate_der: if pinned { pin.clone() } else { None },
            });
        };
        for (index, (listener, smtp)) in direct_streams.iter().enumerate() {
            let port = listener.local_addr()?.port();
            if *smtp {
                advertise("smtp", "smtp", "smtp", port, false);
            } else {
                advertise(
                    if index == 0 { "tcp" } else { "tcp-2" },
                    "tcp",
                    "tcp",
                    port,
                    false,
                );
            }
        }
        if let Some(listener) = &direct_http {
            let port = listener.local_addr()?.port();
            advertise("http", "http", "http", port, false);
            advertise("http-2", "http2", "http", port, false);
        }
        if let Some(listener) = &http3_listener {
            advertise("http-3", "http3", "https", listener.address()?.port(), true);
        }
        if let Some(address) = tls_address {
            if !options.direct.tls13_only {
                advertise("tls", "direct_tls", "tls", address.port(), true);
                advertise("tls-2", "tls2", "tls2", address.port(), true);
            }
            advertise("tls-3", "tls3", "tls3", address.port(), true);
            advertise("h2-connect", "http2_connect", "h2", address.port(), true);
        }
        if let Some(address) = quic_address {
            advertise("quic", "direct_quic", "quic", address.port(), true);
        }
        state.set_direct_policy_endpoints(endpoints)?;
    }
    let access = Arc::new(Access::new(store));
    let server = Server::new_with_gateways(
        ServerConfig {
            private_key: key,
            allow_private_targets: options.allow_private_targets,
            max_carriers: options.limits.max_carriers,
            max_flows: options.limits.max_flows,
        },
        access.clone(),
        gateways,
    )?;
    let policy_public_key = state.policy_public_key();
    let information = serde_json::json!({"version":1,"server_public_key":server_public_key,"policy_public_key":policy_public_key});
    let policy_controller = state.clone();
    let mut app = rays_control::router(state)
        .merge(server.router())
        .route(
            "/api/v1/server-info",
            axum::routing::get(move || {
                let value = information.clone();
                async move { axum::Json(value) }
            }),
        )
        .route(
            "/api/v1/transports",
            axum::routing::get(|| async { axum::Json(registry::catalog()) }),
        );
    if let Some(dir) = &options.web_dir {
        app = app.fallback_service(
            tower_http::services::ServeDir::new(dir).append_index_html_on_directories(true),
        );
    }
    let ui_origins: Vec<axum::http::HeaderValue> = [
        "tauri://localhost",
        "http://tauri.localhost",
        "https://tauri.localhost",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://127.0.0.1:4173",
        "http://localhost:4173",
    ]
    .into_iter()
    .map(axum::http::HeaderValue::from_static)
    .collect();
    app = app
        .layer(
            tower_http::cors::CorsLayer::new()
                .allow_origin(ui_origins)
                .allow_methods([
                    axum::http::Method::GET,
                    axum::http::Method::POST,
                    axum::http::Method::PUT,
                    axum::http::Method::DELETE,
                ])
                .allow_headers([
                    axum::http::header::AUTHORIZATION,
                    axum::http::header::CONTENT_TYPE,
                ])
                .max_age(std::time::Duration::from_secs(300)),
        )
        .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        ))
        .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            axum::http::HeaderValue::from_static("nosniff"),
        ));
    let cancel = CancellationToken::new();
    let stopping = cancel.clone();
    let task = tokio::spawn(async move {
        let mut native_tasks = tokio::task::JoinSet::new();
        for (listener, smtp) in direct_streams {
            native_tasks.spawn(rays_network::tls::serve_tcp(
                listener,
                server.clone(),
                smtp,
                stopping.child_token(),
            ));
        }
        if let Some(listener) = direct_http {
            let router = server.polling_router();
            let cancel = stopping.child_token();
            native_tasks.spawn(async move {
                axum::serve(rays_network::carrier::http_listener(listener), router)
                    .with_graceful_shutdown(cancel.cancelled_owned())
                    .await?;
                Ok(())
            });
        }
        if let Some(listener) = tls_listener {
            let native = native.as_mut().expect("native configuration present");
            if direct_enabled {
                let cert = std::mem::take(&mut native.certificate_der);
                let key =
                    zeroize::Zeroizing::new(std::mem::take(&mut native.private_key_pkcs8_der));
                let server = server.clone();
                let cancel = stopping.child_token();
                let tls13_only = options.direct.tls13_only;
                native_tasks.spawn(async move {
                    rays_network::tls::serve_direct_tls_with_policy(
                        listener, server, &cert, &key, tls13_only, cancel,
                    )
                    .await
                });
            } else {
                native_tasks.spawn(rays_network::tls::serve(
                    listener,
                    server.clone(),
                    std::mem::take(&mut native.certificate_der),
                    std::mem::take(&mut native.private_key_pkcs8_der),
                    stopping.child_token(),
                ));
            }
        }
        if let Some(listener) = http3_listener {
            native_tasks.spawn(listener.run(server.clone(), stopping.child_token()));
        }
        if let Some(listener) = quic_listener {
            native_tasks.spawn(listener.run(server.clone(), stopping.child_token()));
        }
        let shutdown_access = access.clone();
        let stop_server = server.clone();
        let shutdown = stopping.clone();
        let web = axum::serve(rays_network::carrier::http_listener(listener), app)
            .with_graceful_shutdown(async move {
                shutdown.cancelled().await;
                shutdown_access.closing.store(true, Ordering::Release);
                stop_server.shutdown();
            })
            .into_future();
        tokio::pin!(web);
        let mut native_failure = None;
        let result = tokio::select! {
            result = &mut web => result,
            result = native_tasks.join_next(), if !native_tasks.is_empty() => {
                if !stopping.is_cancelled() { native_failure = Some(anyhow::anyhow!("native listener stopped unexpectedly")); }
                if let Some(result) = result { if let Err(error) = result { native_failure = Some(error.into()); } else if let Ok(Err(error)) = result { native_failure = Some(error); } }
                stopping.cancel();
                web.await
            }
        };
        stopping.cancel();
        server.shutdown();
        access.closing.store(true, Ordering::Release);
        while let Some(result) = native_tasks.join_next().await {
            if let Err(error) = result {
                native_failure = Some(error.into());
            } else if let Ok(Err(error)) = result {
                native_failure = Some(error);
            }
        }
        access.flush().await?;
        result?;
        if let Some(error) = native_failure {
            return Err(error);
        }
        Ok(())
    });
    Ok(ServerHandle {
        address,
        server_public_key,
        tls_address,
        quic_address,
        cancel,
        policy_controller,
        task: Some(task),
    })
}
fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn load_key(path: &Path) -> Result<Vec<u8>> {
    if !path.exists() {
        let (private, _) = crypto::keypair()?;
        write_secret(path, private.as_bytes())?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            std::fs::metadata(path)?.permissions().mode() & 0o077 == 0,
            "key file must be mode 0600"
        );
    }
    let encoded = zeroize::Zeroizing::new(std::fs::read_to_string(path)?);
    let key = hex::decode(encoded.trim())?;
    ensure!(key.len() == 32, "invalid key file");
    Ok(key)
}

#[cfg(test)]
mod accounting_tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn enroll(store: &ControlStore, user: &str) -> (String, String) {
        let code = store.issue_enrollment(user, 300).unwrap();
        let app =
            rays_control::router(ApiState::new(store.clone(), "runtime-test-password").unwrap());
        let public_key = format!("{}{}", random_id(), random_id());
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/enroll")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": code,
                    "public_key": public_key,
                })
                .to_string(),
            ))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::CREATED);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        (
            json["device_id"].as_str().unwrap().to_owned(),
            json["tunnel_token"].as_str().unwrap().to_owned(),
        )
    }

    #[tokio::test]
    async fn concurrent_charges_stay_within_durable_quota_and_survive_restart() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let store = ControlStore::open(file.path()).unwrap();
        let user = store
            .create_user("runtime quota", 32 * 1024, None, 1)
            .unwrap();
        let (device, token) = enroll(&store, &user).await;
        let access = Access::new(store.clone());
        let identity = access.authenticate(&token).await.unwrap();
        access.lease(&identity.id, "flow-a").await.unwrap();
        let results = tokio::join!(
            access.charge(&identity.id, rays_network::wire::CHUNK),
            access.charge(&identity.id, rays_network::wire::CHUNK),
            access.charge(&identity.id, rays_network::wire::CHUNK),
            access.charge(&identity.id, rays_network::wire::CHUNK),
        );
        assert_eq!(
            [
                results.0.is_ok(),
                results.1.is_ok(),
                results.2.is_ok(),
                results.3.is_ok()
            ]
            .into_iter()
            .filter(|ok| *ok)
            .count(),
            2
        );
        access.release("flow-a").await;
        assert_eq!(store.list_users().unwrap()[0].used_bytes, 32 * 1024);
        drop(access);
        drop(store);
        let reopened = ControlStore::open(file.path()).unwrap();
        assert_eq!(reopened.list_users().unwrap()[0].used_bytes, 32 * 1024);
        assert!(!device.is_empty());
    }

    #[tokio::test]
    async fn revocation_invalidates_cached_credit_before_next_chunk() {
        let store = ControlStore::open_in_memory().unwrap();
        let user = store.create_user("runtime revoke", 1000, None, 1).unwrap();
        let (device, token) = enroll(&store, &user).await;
        let access = Access::new(store.clone());
        let identity = access.authenticate(&token).await.unwrap();
        access.lease(&identity.id, "flow-revoke").await.unwrap();
        access.charge(&identity.id, 100).await.unwrap();
        store.revoke_device(&device).unwrap();
        assert!(access.charge(&identity.id, 1).await.is_err());
        access.release("flow-revoke").await;
        assert_eq!(store.list_users().unwrap()[0].used_bytes, 100);
    }

    #[tokio::test]
    async fn independent_database_revocation_revalidates_cached_credit_and_admission() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let store = ControlStore::open(file.path()).unwrap();
        let user = store.create_user("external revoke", 1000, None, 1).unwrap();
        let (device, token) = enroll(&store, &user).await;
        let access = Access::new(store.clone());
        access.authenticate(&token).await.unwrap();
        access.lease(&device, "external-flow").await.unwrap();
        access.charge(&device, 100).await.unwrap();
        let independent = ControlStore::open(file.path()).unwrap();
        independent.revoke_device(&device).unwrap();
        tokio::time::sleep(ACCESS_REVALIDATE + std::time::Duration::from_millis(20)).await;
        assert!(access.charge(&device, 1).await.is_err());
        assert!(access.lease(&device, "external-new-flow").await.is_err());
        access.release("external-flow").await;
        assert_eq!(store.list_users().unwrap()[0].used_bytes, 100);
    }

    #[tokio::test]
    async fn concurrent_flows_share_device_lease_until_last_release() {
        let store = ControlStore::open_in_memory().unwrap();
        let user = store.create_user("runtime leases", 1000, None, 1).unwrap();
        let (first_device, first_token) = enroll(&store, &user).await;
        let (second_device, second_token) = enroll(&store, &user).await;
        let access = Access::new(store.clone());
        let first = access.authenticate(&first_token).await.unwrap();
        let second = access.authenticate(&second_token).await.unwrap();
        access.lease(&first.id, "flow-1").await.unwrap();
        access.lease(&first.id, "flow-2").await.unwrap();
        assert!(access.lease(&second.id, "flow-3").await.is_err());
        access.release("flow-1").await;
        assert!(access.lease(&second.id, "flow-3").await.is_err());
        access.release("flow-2").await;
        access.lease(&second.id, "flow-3").await.unwrap();
        access.release("flow-3").await;
        assert_ne!(first_device, second_device);
    }

    #[tokio::test]
    async fn cached_access_stops_at_exact_user_expiry() {
        let store = ControlStore::open_in_memory().unwrap();
        let expiry = unix_now() + 5;
        let user = store
            .create_user("runtime expiry", 1000, Some(expiry), 1)
            .unwrap();
        let (device, token) = enroll(&store, &user).await;
        let access = Access::new(store.clone());
        let identity = access.authenticate(&token).await.unwrap();
        access.lease(&identity.id, "flow-expiry").await.unwrap();
        access.charge(&identity.id, 100).await.unwrap();
        // Expiry is a wall-clock timestamp. The monotonic timer can advance
        // faster than the guest wall clock when a VM is paused or resynced.
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while unix_now() < expiry {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("wall clock did not reach user expiry");
        // Exercise the cached authorization path at the expiry boundary,
        // independently of the separate one-second DB revalidation cadence.
        let slot = access.credit_slot(&identity.id).await;
        let mut state = slot.lock().await;
        assert_eq!(state.authorization.unwrap().valid_until, Some(expiry));
        state.authorization_checked = Some(std::time::Instant::now());
        drop(state);
        assert!(access.charge(&identity.id, 1).await.is_err());
        assert!(access.lease(&identity.id, "after-expiry").await.is_err());
        access.release("flow-expiry").await;
        assert_eq!(store.list_users().unwrap()[0].used_bytes, 100);
        assert!(!device.is_empty());
    }
}
