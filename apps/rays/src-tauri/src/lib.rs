use rays_network::{
    catalog::Catalog,
    client::{self, ClientHandle, ClientStatus},
    enrollment::{self, EnrollmentConfig},
    policy::PolicyCheckpoint,
    Profile, RoutingRules,
};
use serde::{Deserialize, Serialize};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tauri::{Manager, State};
use tokio::sync::Mutex;
mod admin_credentials;
mod control_http;
mod startup;
#[cfg(target_os = "android")]
mod android_connection;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod tray_status;

#[cfg(target_os = "linux")]
mod linux_vpn;
#[cfg(any(target_os = "macos", all(test, unix)))]
mod macos_vpn_ipc;
#[cfg(target_os = "macos")]
mod macos_vpn_setup;
#[cfg(target_os = "windows")]
mod windows_vpn;

#[derive(Default)]
struct ClientState {
    inner: Arc<Mutex<ClientInner>>,
    #[cfg(target_os = "linux")]
    linux_vpn: Mutex<linux_vpn::Controller>,
    #[cfg(target_os = "linux")]
    linux_vpn_operations: Mutex<()>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    connecting: AtomicUsize,
    #[cfg(target_os = "macos")]
    macos_vpn_operations: Mutex<()>,
    #[cfg(target_os = "windows")]
    windows_vpn: Mutex<windows_vpn::Controller>,
    #[cfg(target_os = "windows")]
    windows_vpn_operations: Mutex<()>,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct ConnectingAttempt<'a>(&'a AtomicUsize);
#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl<'a> ConnectingAttempt<'a> {
    fn new(state: &'a ClientState) -> Self {
        state.connecting.fetch_add(1, Ordering::AcqRel);
        Self(&state.connecting)
    }
}
#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl Drop for ConnectingAttempt<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn proxy_status_is_ready(state: &str) -> bool {
    matches!(
        state,
        "ready" | "connected" | "connected_udp" | "connected_direct"
    )
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct ExitState(AtomicU8);

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Default)]
struct LocalServerState {
    handle: Mutex<Option<rays_runtime::ServerHandle>>,
    connector: Mutex<Option<rays_runtime::connector::CloudflaredConnector>>,
    provisioning: Mutex<()>,
    shutdown: tokio_util::sync::CancellationToken,
}

#[derive(Default)]
struct ClientInner {
    profile: Option<Arc<Profile>>,
    profile_persisted: bool,
    enrollment_save_pending: bool,
    catalog: Option<Catalog>,
    active_server: Option<String>,
    handle: Option<ClientHandle>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClientPreferences {
    mode: String,
    routing_rules: RoutingRules,
    application_policy: String,
    applications: Vec<String>,
    /// Remember that the privileged helper was active so an unavailable IPC socket never
    /// causes the app to tear down the SOCKS listener underneath an unknown TUN state.
    #[serde(default)]
    macos_vpn_cleanup_pending: bool,
}

impl Default for ClientPreferences {
    fn default() -> Self {
        Self {
            mode: if cfg!(target_os = "windows") {
                "vpn"
            } else {
                "socks"
            }
            .into(),
            routing_rules: RoutingRules::default(),
            application_policy: "all".into(),
            applications: Vec::new(),
            macos_vpn_cleanup_pending: false,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportResult {
    secret: bool,
    name: String,
    endpoints: Vec<EndpointSummary>,
    manual_endpoint: Option<String>,
    profile_saved: Option<bool>,
    warning: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EndpointSummary {
    id: String,
    transport: String,
    label: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CatalogServerSummary {
    id: String,
    name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CatalogImportResult {
    secret: bool,
    servers: Vec<CatalogServerSummary>,
    manual_server: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UiConnectionStatus {
    state: String,
    endpoint: Option<String>,
    active_flows: usize,
    socks_address: Option<String>,
    error: Option<String>,
    server_id: Option<String>,
}

impl From<ClientStatus> for UiConnectionStatus {
    fn from(value: ClientStatus) -> Self {
        Self {
            state: value.state,
            endpoint: value.endpoint,
            active_flows: value.active_flows,
            socks_address: value.socks_address,
            error: value.error,
            server_id: None,
        }
    }
}

#[tauri::command]
async fn import_profile(
    profile_text: String,
    secret: Option<bool>,
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<ImportResult, String> {
    let mut profile = Profile::parse(&profile_text).map_err(|error| error.to_string())?;
    profile.secret |= secret.unwrap_or(false);
    install_client_profile(profile, &state, &app).await
}

#[tauri::command]
async fn export_connection_config(state: State<'_, ClientState>) -> Result<String, String> {
    let inner = state.inner.lock().await;
    export_client_config(&inner)
}

fn transfer_profile_path(
    app: &tauri::AppHandle,
    origin: &str,
    user_id: &str,
) -> Result<std::path::PathBuf, String> {
    use sha2::{Digest, Sha256};
    let origin = url::Url::parse(origin).map_err(|_| "Invalid server origin")?;
    if user_id.is_empty()
        || user_id.len() > 128
        || !user_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("Invalid user ID".into());
    }
    let directory = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?
        .join("admin-profiles");
    std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
    let metadata = std::fs::symlink_metadata(&directory).map_err(|e| e.to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("Unsafe admin profile directory".into());
    }
    validate_private_owner(&directory)?;
    set_private_permissions(&directory, true)?;
    validate_private_path(&directory, true)?;
    let digest = Sha256::digest(
        format!("{}\0{}", origin.origin().ascii_serialization(), user_id).as_bytes(),
    );
    let path = directory.join(format!("{digest:x}.json"));
    preflight_enrolled_profile_path(&path)?;
    Ok(path)
}

#[tauri::command]
fn load_transfer_profile(
    control_base: String,
    user_id: String,
    app: tauri::AppHandle,
) -> Result<Option<String>, String> {
    read_enrolled_profile(&transfer_profile_path(&app, &control_base, &user_id)?)?
        .map(|p| serde_json::to_string(&p).map_err(|e| e.to_string()))
        .transpose()
}

#[tauri::command]
fn forget_transfer_profile(
    control_base: String,
    user_id: String,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let path = transfer_profile_path(&app, &control_base, &user_id)?;
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

static TRANSFER_PROFILE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Generate a transferable device profile without replacing this administrator's client.
#[tauri::command]
async fn create_transfer_profile(
    control_base: String,
    user_id: String,
    one_time_token: String,
    server_public_key: String,
    policy_public_key: Option<String>,
    name: String,
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    let _creation = TRANSFER_PROFILE_LOCK.lock().await;
    let path = transfer_profile_path(&app, &control_base, &user_id)?;
    if let Some(profile) = read_enrolled_profile(&path)? {
        return Ok(
            serde_json::json!({"config": serde_json::to_string(&profile).map_err(|e|e.to_string())?, "saved":true}),
        );
    }
    let profile = enrollment::enroll(EnrollmentConfig {
        control_base,
        one_time_token,
        server_public_key,
        policy_public_key,
        name,
    })
    .await
    .map_err(|error| error.to_string())?;
    // Never discard an enrolled device's only private key on a disk-write failure.
    let saved = save_enrolled_profile(&path, &profile).is_ok();
    Ok(
        serde_json::json!({"config":serde_json::to_string(&profile).map_err(|_| "Could not encode profile")?, "saved":saved}),
    )
}

fn export_client_config(inner: &ClientInner) -> Result<String, String> {
    if inner.profile.as_ref().is_some_and(|profile| profile.secret)
        || inner
            .catalog
            .as_ref()
            .is_some_and(|catalog| catalog.servers.iter().any(|entry| entry.profile.secret))
    {
        return Err("Secret profiles cannot be shared or copied".into());
    }
    if let Some(catalog) = &inner.catalog {
        serde_json::to_string(catalog).map_err(|_| "Cannot export catalog".into())
    } else if let Some(profile) = &inner.profile {
        serde_json::to_string(profile.as_ref()).map_err(|_| "Cannot export profile".into())
    } else {
        Err("Import a profile before sharing".into())
    }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)] // Tauri injects state and app beside the enrollment fields.
async fn enroll_device(
    control_base: String,
    one_time_token: String,
    server_public_key: String,
    policy_public_key: Option<String>,
    name: String,
    secret: Option<bool>,
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<ImportResult, String> {
    #[cfg(target_os = "macos")]
    let _vpn_operation = state.macos_vpn_operations.lock().await;
    #[cfg(target_os = "macos")]
    stop_macos_vpn_client(&state, &app).await?;
    let mut inner = state.inner.lock().await;
    if inner
        .handle
        .as_ref()
        .is_some_and(|handle| handle.status.borrow().state != "disconnected")
    {
        return Err("Stop the client before enrolling a replacement profile".into());
    }
    let profile_path = prepare_enrolled_profile_path(&app)?;
    let mut profile = enrollment::enroll(EnrollmentConfig {
        control_base,
        one_time_token,
        server_public_key,
        policy_public_key,
        name,
    })
    .await
    .map_err(|error| error.to_string())?;
    profile.secret |= secret.unwrap_or(false);
    Ok(store_enrolled_profile(&mut inner, &profile_path, profile))
}

fn store_enrolled_profile(
    inner: &mut ClientInner,
    path: &std::path::Path,
    profile: Profile,
) -> ImportResult {
    let mut summary = summarize_profile(&profile);
    inner.profile = Some(Arc::new(profile.clone()));
    inner.profile_persisted = false;
    inner.enrollment_save_pending = true;
    inner.catalog = None;
    inner.active_server = None;

    match save_enrolled_profile(path, &profile) {
        Ok(()) => {
            inner.profile_persisted = true;
            inner.enrollment_save_pending = false;
            summary.profile_saved = Some(true);
        }
        Err(_) => {
            summary.profile_saved = Some(false);
            summary.warning = Some("Enrolled profile is available for this session but was not saved. Retry saving it before exiting the app.".into());
        }
    }
    summary
}

fn retry_save_pending_enrollment(
    inner: &mut ClientInner,
    path: &std::path::Path,
) -> Result<(), String> {
    if !inner.enrollment_save_pending {
        return Err("No enrolled profile is waiting to be saved".into());
    }
    let profile = inner
        .profile
        .as_ref()
        .ok_or_else(|| "No enrolled profile is available to save".to_string())?;
    save_enrolled_profile(path, profile)?;
    inner.profile_persisted = true;
    inner.enrollment_save_pending = false;
    Ok(())
}

#[tauri::command]
async fn retry_save_enrolled_profile(
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let path = prepare_enrolled_profile_path(&app)?;
    let mut inner = state.inner.lock().await;
    retry_save_pending_enrollment(&mut inner, &path)
}

async fn install_client_profile(
    profile: Profile,
    state: &ClientState,
    app: &tauri::AppHandle,
) -> Result<ImportResult, String> {
    #[cfg(target_os = "linux")]
    stop_linux_vpn_client(state).await?;
    #[cfg(target_os = "windows")]
    stop_windows_vpn_client(state).await?;
    #[cfg(target_os = "macos")]
    let _vpn_operation = state.macos_vpn_operations.lock().await;
    #[cfg(target_os = "macos")]
    stop_macos_vpn_client(state, app).await?;
    let summary = summarize_profile(&profile);
    let mut inner = state.inner.lock().await;
    if let Some(handle) = inner.handle.take() {
        handle.stop().await.map_err(|error| error.to_string())?;
    }
    save_enrolled_profile(&prepare_enrolled_profile_path(app)?, &profile)?;
    inner.catalog = None;
    inner.active_server = None;
    inner.profile = Some(Arc::new(profile));
    inner.profile_persisted = true;
    inner.enrollment_save_pending = false;
    Ok(summary)
}

#[tauri::command]
async fn load_enrolled_profile(
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<Option<ImportResult>, String> {
    let mut inner = state.inner.lock().await;
    if inner.catalog.is_some() {
        return Ok(None);
    }
    if let Some(summary) = current_profile_summary(&inner) {
        return Ok(Some(summary));
    }
    let profile_path = prepare_enrolled_profile_path(&app)?;
    let Some(profile) = read_enrolled_profile(&profile_path)? else {
        return Ok(None);
    };
    let summary = summarize_profile(&profile);
    if inner
        .handle
        .as_ref()
        .is_some_and(|handle| handle.status.borrow().state != "disconnected")
    {
        return Err("Stop the client before restoring a saved profile".into());
    }
    inner.profile = Some(Arc::new(profile));
    inner.profile_persisted = true;
    inner.enrollment_save_pending = false;
    inner.catalog = None;
    inner.active_server = None;
    let mut summary = summary;
    summary.profile_saved = Some(true);
    Ok(Some(summary))
}

#[tauri::command]
async fn refresh_profile_endpoints(
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<Option<ImportResult>, String> {
    let updated = refresh_client_endpoints(&state, &app, false).await?;
    Ok(updated.map(|(_, summary)| summary))
}

async fn refresh_client_endpoints(
    state: &ClientState,
    app: &tauri::AppHandle,
    stopped_only: bool,
) -> Result<Option<(Arc<Profile>, ImportResult)>, String> {
    let original = {
        let inner = state.inner.lock().await;
        if inner.catalog.is_some() {
            return Ok(None);
        }
        if stopped_only {
            ensure_client_stopped(&inner)?;
        }
        inner.profile.clone()
    };
    let Some(original) = original else {
        return Ok(None);
    };
    if original.policy.is_none() {
        let summary = summarize_profile(&original);
        return Ok(Some((original, summary)));
    }
    let path = client_checkpoint_path(app, &original.server_public_key)?;
    let mut candidate = (*original).clone();
    load_client_checkpoint(&mut candidate, &path)?;
    let refreshed = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        candidate.refresh_policy(),
    )
    .await
    .map_err(|_| "Endpoint policy refresh timed out")?
    .map_err(|error| error.to_string())?;
    let mut inner = state.inner.lock().await;
    // A profile import, removal or manual selection during the fetch wins.
    // Never replace that newer choice or restart an active tunnel for UI discovery.
    if inner.catalog.is_some()
        || !inner
            .profile
            .as_ref()
            .is_some_and(|p| Arc::ptr_eq(p, &original))
    {
        return Ok(None);
    }
    if stopped_only {
        ensure_client_stopped(&inner)?;
    }
    store_client_checkpoint(&path, &refreshed)?;
    if inner.profile_persisted {
        save_enrolled_profile(&prepare_enrolled_profile_path(app)?, &refreshed)?;
    }
    let refreshed = Arc::new(refreshed);
    inner.profile = Some(refreshed.clone());
    Ok(current_profile_summary(&inner).map(|summary| (refreshed, summary)))
}

#[derive(Serialize)]
struct TransportSurvey {
    profile: ImportResult,
    report: client::ProbeReport,
}

static ACTIVE_SURVEY: std::sync::Mutex<Option<tokio_util::sync::CancellationToken>> =
    std::sync::Mutex::new(None);

struct SurveyGuard(tokio_util::sync::CancellationToken);

impl SurveyGuard {
    fn begin() -> Result<Self, String> {
        let mut active = ACTIVE_SURVEY
            .lock()
            .map_err(|_| "Transport test unavailable")?;
        if active.is_some() {
            return Err("Transport test already running".into());
        }
        let token = tokio_util::sync::CancellationToken::new();
        *active = Some(token.clone());
        Ok(Self(token))
    }
}

impl Drop for SurveyGuard {
    fn drop(&mut self) {
        if let Ok(mut active) = ACTIVE_SURVEY.lock() {
            *active = None;
        }
    }
}

#[tauri::command]
fn cancel_transport_probe() {
    if let Ok(active) = ACTIVE_SURVEY.lock() {
        if let Some(token) = active.as_ref() {
            token.cancel();
        }
    }
}

/// Only an explicit speed test contacts the displayed download host.
/// A normal survey tests the profile endpoints without changing the pin.
#[tauri::command]
async fn probe_profile_transports(
    speed_test: bool,
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<TransportSurvey, String> {
    let guard = SurveyGuard::begin()?;
    let (original, profile) = tokio::select! {
        _ = guard.0.cancelled() => return Err("Transport test cancelled".into()),
        result = refresh_client_endpoints(&state, &app, true) => result?,
    }
    .ok_or("Select a single profile before testing transports")?;
    let options = client::ProbeOptions {
        all: true,
        download: speed_test.then(|| {
            (
                "https://speed.cloudflare.com/__down?bytes=1048576".into(),
                1048576,
            )
        }),
        ..Default::default()
    };
    let budget = std::time::Duration::from_secs(if speed_test { 200 } else { 60 });
    let report = tokio::select! {
        _ = guard.0.cancelled() => return Err("Transport test cancelled".into()),
        result = tokio::time::timeout(budget, client::probe_transports(&original, options)) => result,
    }
    .map_err(|_| "Transport test timed out")?
    .map_err(|_| "Transport test failed")?;
    let inner = state.inner.lock().await;
    ensure_client_stopped(&inner)?;
    if inner.catalog.is_some()
        || !inner
            .profile
            .as_ref()
            .is_some_and(|p| Arc::ptr_eq(p, &original))
    {
        return Err("The profile changed during the test".into());
    }
    Ok(TransportSurvey { profile, report })
}

fn current_profile_summary(inner: &ClientInner) -> Option<ImportResult> {
    let profile = inner.profile.as_ref()?;
    let mut summary = summarize_profile(profile);
    if inner.profile_persisted {
        summary.profile_saved = Some(true);
    } else if inner.enrollment_save_pending {
        summary.profile_saved = Some(false);
        summary.warning = Some(
            "Enrolled profile is available for this session but was not saved. Retry saving it before exiting the app."
                .into(),
        );
    }
    Some(summary)
}

fn summarize_profile(profile: &Profile) -> ImportResult {
    let endpoints = profile
        .endpoints
        .iter()
        .map(|endpoint| {
            let transport = match endpoint.transport {
                rays_network::Transport::Websocket => "WebSocket",
                rays_network::Transport::HttpsPolling => "HTTPS polling",
                rays_network::Transport::Quic => "QUIC",
                rays_network::Transport::Tls => "TLS",
                rays_network::Transport::Tcp => "Direct TCP",
                rays_network::Transport::DirectTls => "Direct TLS",
                rays_network::Transport::Tls2 => "Direct TLS 1.2",
                rays_network::Transport::Tls3 => "Direct TLS 1.3",
                rays_network::Transport::DirectQuic => "Direct QUIC",
                rays_network::Transport::Http => "Direct HTTP/1.1",
                rays_network::Transport::Http2 => "Direct HTTP/2",
                rays_network::Transport::Http2Connect => "HTTP/2 CONNECT · TLS 1.3",
                rays_network::Transport::Http3 => "Direct HTTP/3",
                rays_network::Transport::Smtp => "Direct SMTP",
            };
            let host = url::Url::parse(&endpoint.url).ok()
                .and_then(|url| url.host_str().map(str::to_owned));
            let label = match host {
                Some(host) if host.ends_with(".workers.dev") => format!("{transport} · Worker {host}"),
                Some(host) => format!("{transport} · {host}"),
                None => format!("{transport} · {}", endpoint.id),
            };
            EndpointSummary {
            id: endpoint.id.clone(),
            transport: transport.into(),
            label,
            }
        })
        .collect();
    ImportResult {
        secret: profile.secret,
        name: profile.name.clone(),
        endpoints,
        manual_endpoint: profile.manual_endpoint.clone(),
        profile_saved: None,
        warning: None,
    }
}

fn parse_dns_resolver(resolver: &str) -> Result<std::net::IpAddr, String> {
    let address: std::net::IpAddr = resolver
        .parse()
        .map_err(|_| "Enter a valid IPv4 DNS resolver address".to_owned())?;
    match address {
        std::net::IpAddr::V4(address) if !address.is_unspecified() && !address.is_multicast() => {
            Ok(std::net::IpAddr::V4(address))
        }
        _ => Err("Enter a valid IPv4 DNS resolver address".to_owned()),
    }
}

#[tauri::command]
fn validate_dns_resolver(resolver: String) -> Result<String, String> {
    parse_dns_resolver(resolver.trim()).map(|address| address.to_string())
}

fn set_manual_endpoint(profile: &mut Profile, endpoint_id: Option<String>) -> Result<(), String> {
    if let Some(endpoint_id) = &endpoint_id {
        if !profile
            .endpoints
            .iter()
            .any(|endpoint| endpoint.id == *endpoint_id)
        {
            return Err("Unknown endpoint ID".into());
        }
    }
    profile.manual_endpoint = endpoint_id;
    Ok(())
}

#[tauri::command]
async fn select_profile_endpoint(
    endpoint_id: Option<String>,
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let _vpn_operation = state.macos_vpn_operations.lock().await;
    #[cfg(target_os = "macos")]
    stop_macos_vpn_client(&state, &app).await?;
    let mut inner = state.inner.lock().await;
    if inner
        .handle
        .as_ref()
        .is_some_and(|handle| handle.status.borrow().state != "disconnected")
    {
        return Err("Stop the SOCKS proxy before changing the endpoint".into());
    }
    let profile = inner
        .profile
        .as_ref()
        .ok_or_else(|| "Import a single profile first".to_string())?;
    let mut updated = (**profile).clone();
    set_manual_endpoint(&mut updated, endpoint_id)?;
    if inner.profile_persisted {
        let path = prepare_enrolled_profile_path(&app)?;
        save_enrolled_profile(&path, &updated)?;
    }
    inner.profile = Some(Arc::new(updated));
    Ok(())
}

#[tauri::command]
async fn import_catalog(
    catalog_text: String,
    secret: Option<bool>,
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<CatalogImportResult, String> {
    #[cfg(target_os = "linux")]
    stop_linux_vpn_client(&state).await?;
    #[cfg(target_os = "windows")]
    stop_windows_vpn_client(&state).await?;
    #[cfg(target_os = "macos")]
    let _vpn_operation = state.macos_vpn_operations.lock().await;
    let mut catalog = Catalog::parse(&catalog_text).map_err(|error| error.to_string())?;
    if secret.unwrap_or(false) {
        for entry in &mut catalog.servers {
            entry.profile.secret = true;
        }
    }
    #[cfg(target_os = "macos")]
    stop_macos_vpn_client(&state, &app).await?;
    let result = CatalogImportResult {
        secret: catalog.servers.iter().any(|entry| entry.profile.secret),
        servers: catalog
            .servers
            .iter()
            .map(|server| CatalogServerSummary {
                id: server.id.clone(),
                name: server.profile.name.clone(),
            })
            .collect(),
        manual_server: catalog.manual_server.clone(),
    };
    let mut inner = state.inner.lock().await;
    if let Some(handle) = inner.handle.take() {
        handle.stop().await.map_err(|error| error.to_string())?;
    }
    remove_enrolled_profile(&app)?;
    inner.profile = None;
    inner.profile_persisted = false;
    inner.enrollment_save_pending = false;
    inner.catalog = Some(catalog);
    inner.active_server = None;
    Ok(result)
}

#[tauri::command]
async fn select_catalog_server(
    server_id: Option<String>,
    state: State<'_, ClientState>,
    _app: tauri::AppHandle,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    stop_linux_vpn_client(&state).await?;
    #[cfg(target_os = "windows")]
    stop_windows_vpn_client(&state).await?;
    #[cfg(target_os = "macos")]
    let _vpn_operation = state.macos_vpn_operations.lock().await;
    #[cfg(target_os = "macos")]
    stop_macos_vpn_client(&state, &_app).await?;
    let mut inner = state.inner.lock().await;
    let catalog = inner
        .catalog
        .as_mut()
        .ok_or_else(|| "Import a server catalog first".to_string())?;
    if let Some(id) = &server_id {
        if !catalog.servers.iter().any(|server| &server.id == id) {
            return Err("Unknown catalog server".into());
        }
    }
    catalog.manual_server = server_id;
    Ok(())
}

#[tauri::command]
async fn clear_profile(state: State<'_, ClientState>, app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    stop_linux_vpn_client(&state).await?;
    #[cfg(target_os = "windows")]
    stop_windows_vpn_client(&state).await?;
    #[cfg(target_os = "macos")]
    let _vpn_operation = state.macos_vpn_operations.lock().await;
    #[cfg(target_os = "macos")]
    stop_macos_vpn_client(&state, &app).await?;
    let mut inner = state.inner.lock().await;
    if let Some(handle) = inner.handle.take() {
        handle.stop().await.map_err(|error| error.to_string())?;
    }
    remove_enrolled_profile(&app)?;
    inner.profile = None;
    inner.profile_persisted = false;
    inner.enrollment_save_pending = false;
    inner.catalog = None;
    inner.active_server = None;
    Ok(())
}

#[tauri::command]
async fn connect(
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<UiConnectionStatus, String> {
    #[cfg(target_os = "macos")]
    let _vpn_operation = state.macos_vpn_operations.lock().await;
    connect_client(&state, &app).await
}

async fn connect_client(
    state: &ClientState,
    app: &tauri::AppHandle,
) -> Result<UiConnectionStatus, String> {
    connect_client_at(state, &app.path().app_data_dir().map_err(|error| error.to_string())?).await
}

async fn connect_client_at(state: &ClientState, data_dir: &std::path::Path) -> Result<UiConnectionStatus, String> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let _attempt = ConnectingAttempt::new(state);
    let mut inner = state.inner.lock().await;
    if let Some(handle) = &inner.handle {
        let status = handle.status.borrow().clone();
        if status.state != "disconnected" {
            let mut status: UiConnectionStatus = status.into();
            status.server_id = inner.active_server.clone();
            return Ok(status);
        }
    }
    if let Some(handle) = inner.handle.take() {
        handle.stop().await.map_err(|error| error.to_string())?;
    }
    let (mut profile, selected_server) = if let Some(mut catalog) = inner.catalog.clone() {
        // Load rollback checkpoints before candidate probes refresh policy. An
        // Auto choice must never probe using a replayed older policy.
        for server in &mut catalog.servers {
            if server.profile.policy.is_some() {
                let path = client_checkpoint_path_at(data_dir, &server.profile.server_public_key)?;
                load_client_checkpoint(&mut server.profile, &path)?;
            }
        }
        let selection = catalog
            .choose_server()
            .await
            .map_err(|error| error.to_string())?;
        (selection.profile, Some(selection.id))
    } else {
        (
            inner
                .profile
                .clone()
                .ok_or_else(|| "Import a valid connection profile first".to_string())?
                .as_ref()
                .clone(),
            None,
        )
    };
    let preferences = read_client_preferences_at(&client_preferences_path_at(data_dir)?)?;
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080);
    let checkpoint_path = if profile.policy.is_some() {
        let path = client_checkpoint_path_at(data_dir, &profile.server_public_key)?;
        load_client_checkpoint(&mut profile, &path)?;
        Some(path)
    } else {
        None
    };
    let handle = if let Some(checkpoint_path) = checkpoint_path {
        client::start_with_checkpoint_and_routing(
            profile,
            address,
            preferences.routing_rules,
            move |profile| {
                store_client_checkpoint(&checkpoint_path, profile)
                    .map_err(std::io::Error::other)?;
                Ok(())
            },
        )
        .await
    } else {
        client::start_with_routing(profile, address, preferences.routing_rules).await
    }
    .map_err(|error| error.to_string())?;
    let status = handle.status.borrow().clone();
    inner.handle = Some(handle);
    inner.active_server = selected_server.clone();
    let mut status: UiConnectionStatus = status.into();
    status.server_id = selected_server;
    Ok(status)
}

#[tauri::command]
async fn disconnect(state: State<'_, ClientState>, _app: tauri::AppHandle) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    stop_linux_vpn_client(&state).await?;
    #[cfg(target_os = "windows")]
    stop_windows_vpn_client(&state).await?;
    #[cfg(target_os = "macos")]
    {
        let _vpn_operation = state.macos_vpn_operations.lock().await;
        stop_macos_vpn_client(&state, &_app).await?;
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let handle = state.inner.lock().await.handle.take();
        if let Some(handle) = handle {
            handle.stop().await.map_err(|error| error.to_string())?;
        }
        state.inner.lock().await.active_server = None;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct MacVpnUiStatus {
    state: String,
    cleanup_pending: bool,
    socks_ready: bool,
    interface: Option<String>,
    error: Option<String>,
}

#[cfg(target_os = "macos")]
fn socks_is_ready(inner: &ClientInner) -> bool {
    inner
        .handle
        .as_ref()
        .is_some_and(|handle| proxy_status_is_ready(&handle.status.borrow().state))
}

#[cfg(target_os = "macos")]
fn helper_status_name(state: macos_vpn_ipc::HelperState) -> &'static str {
    use macos_vpn_ipc::HelperState;
    match state {
        HelperState::Starting => "starting",
        HelperState::Running => "running",
        HelperState::Stopping => "stopping",
        HelperState::Stopped => "stopped",
        HelperState::Failed => "failed",
    }
}

#[cfg(target_os = "macos")]
async fn macos_vpn_status_inner(
    state: &ClientState,
    app: &tauri::AppHandle,
) -> Result<MacVpnUiStatus, String> {
    let mut preferences = read_client_preferences(app)?;
    let helper = macos_vpn_ipc::status().await;
    match helper {
        Ok(status) if status.state == macos_vpn_ipc::HelperState::Stopped => {
            preferences.macos_vpn_cleanup_pending = false;
            write_client_preferences(app, &preferences)?;
            let inner = state.inner.lock().await;
            Ok(MacVpnUiStatus {
                state: "stopped".into(),
                cleanup_pending: false,
                socks_ready: socks_is_ready(&inner),
                interface: None,
                error: None,
            })
        }
        Ok(status) => {
            preferences.macos_vpn_cleanup_pending = true;
            write_client_preferences(app, &preferences)?;
            let mut socks_ready = {
                let inner = state.inner.lock().await;
                socks_is_ready(&inner)
            };
            let mut error = None;
            if !socks_ready && status.state == macos_vpn_ipc::HelperState::Running {
                match connect_client(state, app).await {
                    Ok(_) => socks_ready = true,
                    Err(_) => {
                        error = Some(
                            "The tunnel helper is active but the local proxy could not be restored"
                                .into(),
                        )
                    }
                }
            }
            Ok(MacVpnUiStatus {
                state: if status.state == macos_vpn_ipc::HelperState::Failed {
                    "failed".into()
                } else if socks_ready {
                    helper_status_name(status.state).into()
                } else {
                    "cleanup_pending".into()
                },
                cleanup_pending: true,
                socks_ready,
                interface: status.interface,
                error,
            })
        }
        Err(_) if preferences.macos_vpn_cleanup_pending => {
            let inner = state.inner.lock().await;
            Ok(MacVpnUiStatus {
                state: "cleanup_pending".into(),
                cleanup_pending: true,
                socks_ready: socks_is_ready(&inner),
                interface: None,
                error: Some(
                    "Helper status is unavailable; the proxy was kept running for safety".into(),
                ),
            })
        }
        Err(macos_vpn_ipc::IpcFailure::Unavailable) => {
            let inner = state.inner.lock().await;
            Ok(MacVpnUiStatus {
                state: "awaiting_helper".into(),
                cleanup_pending: false,
                socks_ready: socks_is_ready(&inner),
                interface: None,
                error: None,
            })
        }
        Err(_) => {
            preferences.macos_vpn_cleanup_pending = true;
            write_client_preferences(app, &preferences)?;
            let inner = state.inner.lock().await;
            Ok(MacVpnUiStatus {
                state: "cleanup_pending".into(),
                cleanup_pending: true,
                socks_ready: socks_is_ready(&inner),
                interface: None,
                error: Some(
                    "Helper response could not be trusted; the local proxy was kept running".into(),
                ),
            })
        }
    }
}

#[cfg(target_os = "macos")]
#[tauri::command]
async fn macos_vpn_status(
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<MacVpnUiStatus, String> {
    let _vpn_operation = state.macos_vpn_operations.lock().await;
    macos_vpn_status_inner(&state, &app).await
}

#[cfg(target_os = "macos")]
#[tauri::command]
async fn start_macos_vpn(
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<MacVpnUiStatus, String> {
    let _attempt = ConnectingAttempt::new(&state);
    let _vpn_operation = state.macos_vpn_operations.lock().await;
    let mut preferences = read_client_preferences(&app)?;
    if preferences.mode != "vpn" {
        return Err("Select macOS VPN mode before starting the system VPN".into());
    }
    // The privileged helper refuses to start unless this listener is already reachable.
    connect_client(&state, &app).await?;
    let result = macos_vpn_ipc::status().await;
    match result {
        Ok(status) if status.state == macos_vpn_ipc::HelperState::Stopped => {
            preferences.macos_vpn_cleanup_pending = false;
            write_client_preferences(&app, &preferences)?;
            activate_packaged_vpn(&state, &app).await
        }
        Ok(status) => {
            preferences.macos_vpn_cleanup_pending = true;
            write_client_preferences(&app, &preferences)?;
            Ok(MacVpnUiStatus {
                state: helper_status_name(status.state).into(),
                cleanup_pending: true,
                socks_ready: true,
                interface: status.interface,
                error: None,
            })
        }
        Err(macos_vpn_ipc::IpcFailure::Unavailable) if preferences.macos_vpn_cleanup_pending => {
            Ok(MacVpnUiStatus {
                state: "cleanup_pending".into(),
                cleanup_pending: true,
                socks_ready: true,
                interface: None,
                error: Some(
                    "Helper status is unavailable; the local proxy was kept running".into(),
                ),
            })
        }
        Err(macos_vpn_ipc::IpcFailure::Unavailable) => activate_packaged_vpn(&state, &app).await,
        Err(_) => {
            preferences.macos_vpn_cleanup_pending = true;
            write_client_preferences(&app, &preferences)?;
            Ok(MacVpnUiStatus {
                state: "cleanup_pending".into(),
                cleanup_pending: true,
                socks_ready: true,
                interface: None,
                error: Some(
                    "Helper response could not be trusted; the local proxy was kept running".into(),
                ),
            })
        }
    }
}

#[cfg(target_os = "macos")]
async fn activate_packaged_vpn(
    state: &ClientState,
    app: &tauri::AppHandle,
) -> Result<MacVpnUiStatus, String> {
    let urls = {
        let inner = state.inner.lock().await;
        let profile = if let Some(catalog) = &inner.catalog {
            catalog
                .servers
                .iter()
                .find(|server| Some(&server.id) == inner.active_server.as_ref())
                .map(|server| &server.profile)
        } else {
            inner.profile.as_deref()
        };
        profile
            .ok_or("The active VPN profile is unavailable")?
            .endpoints
            .iter()
            .map(|endpoint| endpoint.url.clone())
            .collect()
    };
    let egress_context =
        macos_vpn_setup::activate(state, app, urls, read_client_preferences(app)?.routing_rules).await?;
    // The installer started launchd; retain SOCKS until root-authenticated status settles.
    let mut preferences = read_client_preferences(app)?;
    preferences.macos_vpn_cleanup_pending = true;
    write_client_preferences(app, &preferences)?;
    for _ in 0..60 {
        if let Ok(status) = macos_vpn_ipc::status().await {
            if status.state == macos_vpn_ipc::HelperState::Running {
                if let Some(context) = &egress_context {
                    macos_vpn_setup::persist_egress_context(app, context)?;
                }
                return macos_vpn_status_inner(state, app).await;
            }
            if status.state == macos_vpn_ipc::HelperState::Failed {
                return Err(macos_vpn_setup::startup_error().unwrap_or_else(|| "The VPN helper failed to activate. Stop VPN to confirm cleanup before retrying.".into()));
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    Err("The VPN helper did not confirm activation. The proxy remains available; check VPN status before retrying.".into())
}

#[cfg(target_os = "macos")]
async fn stop_macos_vpn_client(
    state: &ClientState,
    app: &tauri::AppHandle,
) -> Result<MacVpnUiStatus, String> {
    let mut preferences = read_client_preferences(app)?;
    let mut helper_stopped = false;
    match macos_vpn_ipc::status().await {
        Ok(status) if status.state == macos_vpn_ipc::HelperState::Stopped => {
            helper_stopped = true;
        }
        Ok(_) => {
            preferences.macos_vpn_cleanup_pending = true;
            write_client_preferences(app, &preferences)?;
            macos_vpn_ipc::stop()
                .await
                .map_err(|_| "The helper did not confirm complete route cleanup; the local proxy remains running".to_string())?;
            let final_status = macos_vpn_ipc::status()
                .await
                .map_err(|_| "The helper stopped but final cleanup status is unavailable; the local proxy remains running".to_string())?;
            if final_status.state != macos_vpn_ipc::HelperState::Stopped {
                return Err(
                    "The helper has not confirmed stopped status; the local proxy remains running"
                        .into(),
                );
            }
            helper_stopped = true;
        }
        Err(macos_vpn_ipc::IpcFailure::Unavailable) if preferences.macos_vpn_cleanup_pending => {
            macos_vpn_setup::recover(app).await?;
            if macos_vpn_ipc::status()
                .await
                .map_err(|_| "VPN recovery status is unavailable")?
                .state
                != macos_vpn_ipc::HelperState::Stopped
            {
                return Err(
                    "VPN recovery did not confirm stopped status; the proxy remains available"
                        .into(),
                );
            }
            macos_vpn_ipc::stop()
                .await
                .map_err(|_| "VPN recovery acknowledgement failed")?;
            helper_stopped = true;
        }
        Err(macos_vpn_ipc::IpcFailure::Unavailable) => {}
        Err(_) => {
            preferences.macos_vpn_cleanup_pending = true;
            write_client_preferences(app, &preferences)?;
            return Err(
                "Helper response could not be trusted; the local proxy remains running".into(),
            );
        }
    }
    if helper_stopped {
        macos_vpn_setup::clear_egress_context(app)?;
    }
    preferences.macos_vpn_cleanup_pending = false;
    write_client_preferences(app, &preferences)?;
    let handle = state.inner.lock().await.handle.take();
    if let Some(handle) = handle {
        handle.stop().await.map_err(|error| error.to_string())?;
    }
    rays_network::ingress_dns::clear();
    state.inner.lock().await.active_server = None;
    Ok(MacVpnUiStatus {
        state: "stopped".into(),
        cleanup_pending: false,
        socks_ready: false,
        interface: None,
        error: None,
    })
}

#[cfg(target_os = "macos")]
#[tauri::command]
async fn stop_macos_vpn(
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<MacVpnUiStatus, String> {
    let _vpn_operation = state.macos_vpn_operations.lock().await;
    stop_macos_vpn_client(&state, &app).await
}

#[cfg(not(target_os = "macos"))]
#[tauri::command]
async fn macos_vpn_status() -> Result<MacVpnUiStatus, String> {
    Ok(MacVpnUiStatus {
        state: "unsupported".into(),
        cleanup_pending: false,
        socks_ready: false,
        interface: None,
        error: None,
    })
}

#[cfg(not(target_os = "macos"))]
#[tauri::command]
async fn start_macos_vpn() -> Result<MacVpnUiStatus, String> {
    macos_vpn_status().await
}

#[cfg(not(target_os = "macos"))]
#[tauri::command]
async fn stop_macos_vpn() -> Result<MacVpnUiStatus, String> {
    macos_vpn_status().await
}

#[tauri::command]
fn transport_diagnostics() -> Vec<rays_network::diagnostics::Event> {
    rays_network::diagnostics::snapshot()
}

#[tauri::command]
async fn connection_status(state: State<'_, ClientState>) -> Result<UiConnectionStatus, String> {
    let inner = state.inner.lock().await;
    let mut status: UiConnectionStatus = inner
        .handle
        .as_ref()
        .map(|handle| handle.status.borrow().clone())
        .unwrap_or_default()
        .into();
    status.server_id = inner.active_server.clone();
    Ok(status)
}

#[tauri::command]
async fn get_client_preferences(app: tauri::AppHandle) -> Result<ClientPreferences, String> {
    read_client_preferences(&app)
}

#[tauri::command]
async fn set_connection_mode(
    mode: String,
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<ClientPreferences, String> {
    #[cfg(target_os = "macos")]
    let _vpn_operation = state.macos_vpn_operations.lock().await;
    if mode != "socks" && mode != "vpn" {
        return Err("Unsupported connection mode".into());
    }
    if mode == "vpn"
        && !cfg!(any(
            target_os = "android",
            target_os = "macos",
            target_os = "windows",
            target_os = "linux"
        ))
    {
        return Err("System VPN is unavailable on this platform".into());
    }
    #[cfg(target_os = "macos")]
    if mode == "socks" {
        let mut current = read_client_preferences(&app)?;
        if current.macos_vpn_cleanup_pending {
            return Err("Stop and verify macOS VPN route cleanup before switching modes".into());
        }
        match macos_vpn_ipc::status().await {
            Ok(status) if status.state == macos_vpn_ipc::HelperState::Stopped => {}
            Ok(_)
            | Err(macos_vpn_ipc::IpcFailure::Untrusted)
            | Err(macos_vpn_ipc::IpcFailure::InvalidResponse)
            | Err(macos_vpn_ipc::IpcFailure::Rejected) => {
                current.macos_vpn_cleanup_pending = true;
                write_client_preferences(&app, &current)?;
                return Err(
                    "Stop and verify macOS VPN helper cleanup before switching modes".into(),
                );
            }
            Err(macos_vpn_ipc::IpcFailure::Unavailable) => {}
        }
    }
    let inner = state.inner.lock().await;
    ensure_client_stopped(&inner)?;
    let mut preferences = read_client_preferences(&app)?;
    #[cfg(target_os = "macos")]
    {
        if preferences.macos_vpn_cleanup_pending {
            return Err(
                "Stop and verify macOS VPN route cleanup before changing direct routes".into(),
            );
        }
        match macos_vpn_ipc::status().await {
            Ok(status) if status.state == macos_vpn_ipc::HelperState::Stopped => {}
            Err(macos_vpn_ipc::IpcFailure::Unavailable) => {}
            Ok(_) | Err(_) => {
                preferences.macos_vpn_cleanup_pending = true;
                write_client_preferences(&app, &preferences)?;
                return Err(
                    "Stop and verify macOS VPN helper cleanup before changing direct routes".into(),
                );
            }
        }
    }
    preferences.mode = mode;
    write_client_preferences(&app, &preferences)?;
    Ok(preferences)
}

#[tauri::command]
async fn set_routing_rules(
    rules: RoutingRules,
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<ClientPreferences, String> {
    #[cfg(target_os = "macos")]
    let _vpn_operation = state.macos_vpn_operations.lock().await;
    rules
        .validate()
        .map_err(|_| "Invalid direct-route rules".to_string())?;
    // Routing changes are persisted as next-start settings. The running proxy and privileged
    // helper keep the route policy they were launched with until the user reconnects.
    let _inner = state.inner.lock().await;
    let mut preferences = read_client_preferences(&app)?;
    preferences.routing_rules = rules;
    write_client_preferences(&app, &preferences)?;
    Ok(preferences)
}

#[tauri::command]
async fn set_per_app_proxy(
    application_policy: String,
    applications: Vec<String>,
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<ClientPreferences, String> {
    if !cfg!(target_os = "android") {
        return Err("Per-app VPN routing is only available on Android".into());
    }
    validate_application_policy(&application_policy, &applications)?;
    let inner = state.inner.lock().await;
    ensure_client_stopped(&inner)?;
    let mut preferences = read_client_preferences(&app)?;
    if preferences.mode != "vpn" {
        return Err("Select Android VPN mode before configuring app routing".into());
    }
    preferences.application_policy = application_policy;
    preferences.applications = applications;
    write_client_preferences(&app, &preferences)?;
    Ok(preferences)
}

fn ensure_client_stopped(inner: &ClientInner) -> Result<(), String> {
    if inner
        .handle
        .as_ref()
        .is_some_and(|handle| handle.status.borrow().state != "disconnected")
    {
        return Err("Stop the client before changing connection settings".into());
    }
    Ok(())
}

fn validate_application_policy(policy: &str, applications: &[String]) -> Result<(), String> {
    if !matches!(policy, "all" | "include" | "exclude") || applications.len() > 64 {
        return Err("Invalid Android app routing policy".into());
    }
    if (policy == "all" && !applications.is_empty())
        || (policy == "include" && applications.is_empty())
    {
        return Err("This Android app routing policy requires a different package list".into());
    }
    let mut seen = std::collections::HashSet::new();
    for package in applications {
        if package.len() > 255
            || !package.contains('.')
            || package == "com.rays.connect"
            || !seen.insert(package)
            || package.split('.').any(|segment| {
                segment.is_empty()
                    || !segment.as_bytes()[0].is_ascii_alphabetic()
                    || !segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
        {
            return Err("Invalid Android package ID".into());
        }
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct LocalServerStatus {
    running: bool,
    address: Option<String>,
    server_public_key: Option<String>,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CloudflarePlanStatus {
    hostname: String,
    upstream: String,
    tunnel_name: String,
    tunnel_id: Option<String>,
    connector_token_ready: bool,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectorUiStatus {
    state: String,
    metrics_address: Option<String>,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CloudflareUiStatus {
    plan: Option<CloudflarePlanStatus>,
    connector: ConnectorUiStatus,
}

fn set_private_permissions(path: &std::path::Path, directory: bool) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    windows_vpn::protect_path(path, directory)?;
    #[cfg(unix)]
    {
        use std::{fs, os::unix::fs::PermissionsExt};
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if directory { 0o700 } else { 0o600 }),
        )
        .map_err(|error| error.to_string())?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, directory);
    }
    Ok(())
}

fn validate_private_owner(path: &std::path::Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if std::fs::symlink_metadata(path)
            .map_err(|error| error.to_string())?
            .uid()
            != unsafe { libc::geteuid() }
        {
            return Err("Private state path owner is unsafe".into());
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn validate_private_path(path: &std::path::Path, directory: bool) -> Result<(), String> {
    use std::fs;
    let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if metadata.file_type().is_symlink()
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        }
    {
        return Err("Private state path is unsafe".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err("Private state path ownership or permissions are unsafe".into());
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn private_cloudflare_directory(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    use std::fs;

    let directory = app
        .path()
        .app_data_dir()
        .map_err(|error| error.to_string())?
        .join("cloudflare");
    fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    let metadata = fs::symlink_metadata(&directory).map_err(|error| error.to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("Cloudflare state directory is unsafe".into());
    }
    validate_private_owner(&directory)?;
    set_private_permissions(&directory, true)?;
    validate_private_path(&directory, true)?;
    Ok(directory)
}

fn write_private_file(path: &std::path::Path, contents: &[u8]) -> Result<(), String> {
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        time::{SystemTime, UNIX_EPOCH},
    };

    let parent = path
        .parent()
        .ok_or_else(|| "Private state path is invalid".to_string())?;
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let metadata = fs::symlink_metadata(parent).map_err(|error| error.to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("Private state directory is unsafe".into());
    }
    validate_private_owner(parent)?;
    set_private_permissions(parent, true)?;
    validate_private_path(parent, true)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_nanos();
    let temporary = parent.join(format!(".pending-{}-{nonce}", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options
            .open(&temporary)
            .map_err(|error| error.to_string())?;
        file.write_all(contents)
            .map_err(|error| error.to_string())?;
        file.sync_all().map_err(|error| error.to_string())?;
        drop(file);
        rays_network::storage::replace_file(&temporary, path).map_err(|error| error.to_string())?;
        Ok(())
    })();
    if result.is_err() {
        // Only remove the uniquely named temporary file created by this call.
        // After rename it no longer exists; later destination/dir sync errors
        // must leave the completed destination intact.
        let _ = fs::remove_file(&temporary);
        return result;
    }
    set_private_permissions(path, false)?;
    validate_private_path(path, false)?;
    #[cfg(unix)]
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| error.to_string())?;
    Ok(())
}

const MAX_SAVED_PROFILE_BYTES: u64 = 64 * 1024;

fn client_preferences_path(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    client_preferences_path_at(&app.path().app_data_dir().map_err(|error| error.to_string())?)
}

fn client_preferences_path_at(data_dir: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let directory = data_dir.join("client-settings");
    std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    let metadata = std::fs::symlink_metadata(&directory).map_err(|error| error.to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("Client settings directory is unsafe".into());
    }
    validate_private_owner(&directory)?;
    set_private_permissions(&directory, true)?;
    validate_private_path(&directory, true)?;
    Ok(directory.join("preferences.json"))
}

fn read_client_preferences(app: &tauri::AppHandle) -> Result<ClientPreferences, String> {
    read_client_preferences_at(&client_preferences_path(app)?)
}

fn read_client_preferences_at(path: &std::path::Path) -> Result<ClientPreferences, String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ClientPreferences::default())
        }
        Err(error) => return Err(error.to_string()),
    };
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.len() > 64 * 1024 {
        return Err("Client settings file is invalid or too large".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err("Client settings file permissions are unsafe".into());
        }
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(64 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > 64 * 1024 {
        return Err("Client settings file is too large".into());
    }
    let preferences: ClientPreferences = serde_json::from_slice(&bytes)
        .map_err(|_| "Client settings file is invalid".to_string())?;
    validate_client_preferences(&preferences)?;
    Ok(preferences)
}

fn write_client_preferences(
    app: &tauri::AppHandle,
    preferences: &ClientPreferences,
) -> Result<(), String> {
    validate_client_preferences(preferences)?;
    let bytes = serde_json::to_vec(preferences)
        .map_err(|_| "Could not serialize client settings".to_string())?;
    if bytes.len() > 64 * 1024 {
        return Err("Client settings are too large".into());
    }
    write_private_file(&client_preferences_path(app)?, &bytes)
}

fn validate_client_preferences(preferences: &ClientPreferences) -> Result<(), String> {
    if !matches!(preferences.mode.as_str(), "socks" | "vpn")
        || !matches!(
            preferences.application_policy.as_str(),
            "all" | "include" | "exclude"
        )
    {
        return Err("Client settings contain an unsupported option".into());
    }
    preferences
        .routing_rules
        .validate()
        .map_err(|_| "Client settings contain invalid direct routes".to_string())?;
    validate_application_policy(&preferences.application_policy, &preferences.applications)?;
    Ok(())
}

fn prepare_enrolled_profile_path(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    let directory = app
        .path()
        .app_data_dir()
        .map_err(|error| error.to_string())?
        .join("enrolled-client");
    std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    let metadata = std::fs::symlink_metadata(&directory).map_err(|error| error.to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("Enrolled profile directory is unsafe".into());
    }
    validate_private_owner(&directory)?;
    set_private_permissions(&directory, true)?;
    validate_private_path(&directory, true)?;
    let path = directory.join("profile.json");
    preflight_enrolled_profile_path(&path)?;
    Ok(path)
}

fn preflight_enrolled_profile_path(path: &std::path::Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            validate_private_path(path, false)?;
            if metadata.len() > MAX_SAVED_PROFILE_BYTES {
                return Err("Saved profile file is too large".into());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    Ok(())
}

fn save_enrolled_profile(path: &std::path::Path, profile: &Profile) -> Result<(), String> {
    use zeroize::Zeroizing;
    profile
        .validate()
        .map_err(|_| "Enrolled profile is invalid".to_owned())?;
    let serialized = Zeroizing::new(
        serde_json::to_vec(profile)
            .map_err(|_| "Could not serialize enrolled profile".to_owned())?,
    );
    if serialized.len() as u64 > MAX_SAVED_PROFILE_BYTES {
        return Err("Enrolled profile is too large to save".into());
    }
    write_private_file(path, &serialized)
}

fn read_enrolled_profile(path: &std::path::Path) -> Result<Option<Profile>, String> {
    use std::{fs::OpenOptions, io::Read};
    use zeroize::Zeroizing;

    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
        Ok(_) => {}
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(|error| error.to_string())?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.len() > MAX_SAVED_PROFILE_BYTES {
        return Err("Saved profile file is invalid or too large".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err("Saved profile file permissions are unsafe".into());
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    file.take(MAX_SAVED_PROFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > MAX_SAVED_PROFILE_BYTES {
        return Err("Saved profile file is too large".into());
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| "Saved profile file is invalid".to_owned())?;
    Profile::parse(text)
        .map(Some)
        .map_err(|_| "Saved profile file is invalid".to_owned())
}

fn remove_enrolled_profile(app: &tauri::AppHandle) -> Result<(), String> {
    let path = prepare_enrolled_profile_path(app)?;
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
        Ok(_) => {}
    }
    validate_private_path(&path, false)?;
    std::fs::remove_file(&path).map_err(|error| error.to_string())?;
    #[cfg(unix)]
    std::fs::File::open(path.parent().expect("prepared profile path has a parent"))
        .and_then(|directory| directory.sync_all())
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn client_checkpoint_path(
    app: &tauri::AppHandle,
    server_public_key: &str,
) -> Result<std::path::PathBuf, String> {
    client_checkpoint_path_at(&app.path().app_data_dir().map_err(|error| error.to_string())?, server_public_key)
}

fn client_checkpoint_path_at(data_dir: &std::path::Path, server_public_key: &str) -> Result<std::path::PathBuf, String> {
    if server_public_key.len() != 64
        || !server_public_key
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("Invalid server identity for policy checkpoint".into());
    }
    let directory = data_dir.join("client-policy");
    std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    let metadata = std::fs::symlink_metadata(&directory).map_err(|error| error.to_string())?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("Client policy checkpoint directory is unsafe".into());
    }
    validate_private_owner(&directory)?;
    set_private_permissions(&directory, true)?;
    validate_private_path(&directory, true)?;
    Ok(directory.join(format!("{}.json", server_public_key.to_ascii_lowercase())))
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct SavedClientCheckpoint {
    #[serde(flatten)]
    checkpoint: PolicyCheckpoint,
    #[serde(default)]
    policy_key: String,
    #[serde(default)]
    policy_urls: Vec<String>,
}

fn load_client_checkpoint(profile: &mut Profile, path: &std::path::Path) -> Result<(), String> {
    let _guard = CLIENT_CHECKPOINT_LOCK
        .lock()
        .map_err(|_| "Client policy checkpoint lock is unavailable".to_string())?;
    let Some(policy) = profile.policy.as_mut() else {
        return Ok(());
    };
    if let Some(checkpoint) = read_client_checkpoint(path)? {
        policy.checkpoint.version = policy.checkpoint.version.max(checkpoint.checkpoint.version);
        policy.checkpoint.issued_at = policy.checkpoint.issued_at.max(checkpoint.checkpoint.issued_at);
        if checkpoint.policy_key == policy.public_key && !checkpoint.policy_urls.is_empty() {
            if checkpoint.policy_urls.len() > 9 || checkpoint.policy_urls.iter().any(|url| rays_network::policy::validate_policy_url(url).is_err()) {
                return Err("Saved policy ingress list is invalid".into());
            }
            policy.url = checkpoint.policy_urls[0].clone();
            policy.fallback_urls = checkpoint.policy_urls[1..].to_vec();
        }
    }
    Ok(())
}

fn store_client_checkpoint(path: &std::path::Path, profile: &Profile) -> Result<(), String> {
    let _guard = CLIENT_CHECKPOINT_LOCK
        .lock()
        .map_err(|_| "Client policy checkpoint lock is unavailable".to_string())?;
    let policy = profile.policy.as_ref();
    let mut saved = SavedClientCheckpoint {
        checkpoint: policy.map(|p| p.checkpoint).unwrap_or_default(),
        policy_key: policy.map(|p| p.public_key.clone()).unwrap_or_default(),
        policy_urls: policy.map(|p| std::iter::once(p.url.clone()).chain(p.fallback_urls.clone()).collect()).unwrap_or_default(),
    };
    if let Some(persisted) = read_client_checkpoint(path)? {
        if persisted.checkpoint.version > saved.checkpoint.version || persisted.checkpoint.issued_at > saved.checkpoint.issued_at {
            saved.policy_key = persisted.policy_key;
            saved.policy_urls = persisted.policy_urls;
        }
        saved.checkpoint.version = saved.checkpoint.version.max(persisted.checkpoint.version);
        saved.checkpoint.issued_at = saved.checkpoint.issued_at.max(persisted.checkpoint.issued_at);
    }
    let encoded = serde_json::to_vec(&saved).map_err(|error| error.to_string())?;
    write_private_file(path, &encoded)
}

#[cfg(target_os = "linux")]
async fn stop_linux_vpn_client(state: &ClientState) -> Result<(), String> {
    let _operation = state.linux_vpn_operations.lock().await;
    state.linux_vpn.lock().await.stop().await?;
    rays_network::mac_egress::clear_context();
    rays_network::ingress_dns::clear();
    Ok(())
}
#[tauri::command]
async fn linux_vpn_status(state: State<'_, ClientState>) -> Result<serde_json::Value, String> {
    #[cfg(target_os = "linux")]
    {
        serde_json::to_value(state.linux_vpn.lock().await.status()).map_err(|e| e.to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = state;
        Err("Linux VPN is unavailable on this platform".into())
    }
}
#[tauri::command]
async fn start_linux_vpn(
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    #[cfg(target_os = "linux")]
    {
        let _attempt = ConnectingAttempt::new(&state);
        let _operation = state.linux_vpn_operations.lock().await;
        if read_client_preferences(&app)?.mode != "vpn" {
            return Err("Select VPN mode first".into());
        }
        state.linux_vpn.lock().await.stop().await?;
        // Recreate every carrier after installing its physical socket-binding context.
        if let Some(handle) = state.inner.lock().await.handle.take() {
            handle.stop().await.map_err(|e| e.to_string())?;
        }
        let context = linux_vpn::physical_context().await?;
        rays_network::mac_egress::set_context(Some(context.clone())).map_err(|e| e.to_string())?;
        let result: Result<serde_json::Value, String> = async {
            connect_client(&state, &app).await?;
            let proxy =
                reqwest::Proxy::all("socks5h://127.0.0.1:1080").map_err(|e| e.to_string())?;
            let response = reqwest::Client::builder()
                .proxy(proxy)
                .timeout(std::time::Duration::from_secs(20))
                .build()
                .map_err(|e| e.to_string())?
                .get("https://example.com/")
                .send()
                .await
                .map_err(|_| "The tunnel is unreachable; Linux routes were not changed")?;
            if !response.status().is_success() {
                return Err("Tunnel connectivity check failed".into());
            }
            let directory = app
                .path()
                .app_data_dir()
                .map_err(|e| e.to_string())?
                .join("linux-vpn");
            let status = state
                .linux_vpn
                .lock()
                .await
                .start(&directory, &context.interface)
                .await?;
            serde_json::to_value(status).map_err(|e| e.to_string())
        }
        .await;
        if result.is_err() {
            // Keep physical egress until any partially started helper confirms cleanup.
            if state.linux_vpn.lock().await.stop().await.is_ok() {
                rays_network::mac_egress::clear_context();
            }
        }
        result
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state, app);
        Err("Linux VPN is unavailable on this platform".into())
    }
}
#[tauri::command]
async fn stop_linux_vpn(
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    #[cfg(target_os = "linux")]
    {
        disconnect(state, app).await?;
        serde_json::to_value(linux_vpn::Status::default()).map_err(|e| e.to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state, app);
        Err("Linux VPN is unavailable on this platform".into())
    }
}

#[cfg(target_os = "windows")]
async fn stop_windows_vpn_client(state: &ClientState) -> Result<(), String> {
    let _operation = state.windows_vpn_operations.lock().await;
    state.windows_vpn.lock().await.stop().await?;
    rays_network::mac_egress::clear_context();
    Ok(())
}

#[tauri::command]
async fn windows_vpn_status(state: State<'_, ClientState>) -> Result<serde_json::Value, String> {
    #[cfg(target_os = "windows")]
    {
        serde_json::to_value(state.windows_vpn.lock().await.status()).map_err(|e| e.to_string())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = state;
        Err("Windows VPN is unavailable on this platform".into())
    }
}

#[tauri::command]
async fn start_windows_vpn(
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    #[cfg(target_os = "windows")]
    let _attempt = ConnectingAttempt::new(&state);
    #[cfg(target_os = "windows")]
    {
        let _operation = state.windows_vpn_operations.lock().await;
        let preferences = read_client_preferences(&app)?;
        if preferences.mode != "vpn" {
            return Err("Select VPN mode before starting the Windows adapter".into());
        }
        let current = state.windows_vpn.lock().await.status();
        if current.cleanup_pending || matches!(current.state.as_str(), "starting" | "running" | "stopping") {
            return Err("Stop the existing Windows VPN before reconnecting".into());
        }
        let physical = windows_vpn::physical_context().await?;
        let physical_index = physical.interface.parse::<u32>().map_err(|_| "Invalid physical interface")?;
        // Recreate UDP associations after installing the physical binding
        // context; a SOCKS listener left over from a failed start may be unbound
        // or still using the previous route policy.
        let previous = state.inner.lock().await.handle.take();
        if let Some(handle) = previous { handle.stop().await.map_err(|e| e.to_string())?; }
        rays_network::mac_egress::set_context(Some(physical)).map_err(|e| e.to_string())?;
        let result = async {
        connect_client(&state, &app).await?;
        if !preferences.routing_rules.matches_host("example.com") {
        let proxy = reqwest::Proxy::all("socks5h://127.0.0.1:1080").map_err(|e| e.to_string())?;
        let response = reqwest::Client::builder()
            .proxy(proxy)
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|e| e.to_string())?
            .get("https://example.com/")
            .send()
            .await
            .map_err(|_| {
                "The encrypted tunnel is unreachable; Windows routes were not changed".to_string()
            })?;
        if !response.status().is_success() {
            return Err(
                "The encrypted tunnel check failed; Windows routes were not changed".into(),
            );
        }
        }
        let profile = {
            let inner = state.inner.lock().await;
            if let Some(catalog) = &inner.catalog {
                let id = inner
                    .active_server
                    .as_ref()
                    .ok_or("No selected tunnel server")?;
                catalog
                    .servers
                    .iter()
                    .find(|s| &s.id == id)
                    .ok_or("Selected server is unavailable")?
                    .profile
                    .clone()
            } else {
                inner
                    .profile
                    .as_ref()
                    .ok_or("Import or enroll a profile first")?
                    .as_ref()
                    .clone()
            }
        };
        let profile = if profile.policy.is_some() {
            profile.refresh_policy().await.map_err(|e| e.to_string())?
        } else {
            profile
        };
        if preferences.routing_rules.matches_host("example.com") {
            // Direct rules must not turn the startup tunnel check into a direct
            // HTTP request or prevent VPN startup when that site is filtered.
            client::probe_profile(&profile).await.map_err(|_| "The authenticated tunnel is unreachable")?;
        }
        let mut hosts = std::collections::HashSet::new();
        for endpoint in &profile.endpoints {
            let url = url::Url::parse(&endpoint.url).map_err(|e| e.to_string())?;
            if let Some(host) = url.host_str() {
                hosts.insert(host.trim_matches(['[', ']']).to_owned());
            }
        }
        if let Some(policy) = &profile.policy {
            for origin in std::iter::once(&policy.url).chain(policy.fallback_urls.iter()) {
                let url = url::Url::parse(origin).map_err(|e| e.to_string())?;
                if let Some(host) = url.host_str() {
                    hosts.insert(host.trim_matches(['[', ']']).to_owned());
                }
            }
        }
        let mut peers = std::collections::HashSet::new();
        let ingress_names: Vec<_> = hosts
            .iter()
            .filter(|host| host.parse::<IpAddr>().is_err())
            .cloned()
            .collect();
        for host in hosts {
            let resolved = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                tokio::net::lookup_host((host.as_str(), 443)),
            )
            .await
            .map_err(|_| "Ingress DNS lookup timed out")?
            .map_err(|e| e.to_string())?;
            for address in resolved {
                if !address.ip().is_loopback() {
                    peers.insert(address.ip());
                }
            }
        }
        // AppData can inherit EFS encryption, which Windows refuses to elevate.
        // Keep the credential-free helper in a private directory under the user home.
        let directory = std::path::PathBuf::from(
            std::env::var_os("USERPROFILE").ok_or("Missing Windows user directory")?,
        )
        .join(".rays-connect/windows-vpn");
        let status = state
            .windows_vpn
            .lock()
            .await
            .start(directory, peers.into_iter().collect(), ingress_names, physical_index)
            .await?;
        serde_json::to_value(status).map_err(|e| e.to_string())
        }.await;
        if result.is_err() && !state.windows_vpn.lock().await.status().cleanup_pending {
            rays_network::mac_egress::clear_context();
        }
        result
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (state, app);
        Err("Windows VPN is unavailable on this platform".into())
    }
}

#[tauri::command]
async fn stop_windows_vpn(
    state: State<'_, ClientState>,
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    #[cfg(target_os = "windows")]
    {
        stop_windows_vpn_client(&state).await?;
        let mut inner = state.inner.lock().await;
        if let Some(handle) = inner.handle.take() {
            handle.stop().await.map_err(|e| e.to_string())?;
        }
        let _ = app;
        serde_json::to_value(windows_vpn::stopped()).map_err(|e| e.to_string())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (state, app);
        Err("Windows VPN is unavailable on this platform".into())
    }
}

static CLIENT_CHECKPOINT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn read_client_checkpoint(path: &std::path::Path) -> Result<Option<SavedClientCheckpoint>, String> {
    use std::io::Read;

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    if metadata.len() > 64 * 1024 {
        return Err("Client policy checkpoint is too large".into());
    }
    validate_private_path(path, false)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|error| error.to_string())?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if metadata.len() > 64 * 1024 || !metadata.is_file() {
        return Err("Client policy checkpoint is too large or invalid".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err("Client policy checkpoint ownership or permissions are unsafe".into());
        }
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(64 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > 64 * 1024 {
        return Err("Client policy checkpoint is too large".into());
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| "Client policy checkpoint is invalid".to_string())
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn read_cloudflare_plan(
    directory: &std::path::Path,
) -> Result<Option<rays_runtime::cloudflare::CloudflarePlan>, String> {
    use std::fs;

    let path = directory.join("plan.json");
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    }
    validate_private_path(&path, false)?;
    let metadata = fs::metadata(&path).map_err(|error| error.to_string())?;
    if metadata.len() > 64 * 1024 {
        return Err("Cloudflare checkpoint is too large".into());
    }
    let bytes = fs::read(path).map_err(|error| error.to_string())?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| error.to_string())
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn summarize_cloudflare_plan(
    plan: &rays_runtime::cloudflare::CloudflarePlan,
    token_path: &std::path::Path,
) -> CloudflarePlanStatus {
    CloudflarePlanStatus {
        hostname: plan.hostname().to_string(),
        upstream: plan.upstream().to_string(),
        tunnel_name: plan.tunnel_name().to_string(),
        tunnel_id: plan.tunnel_id().map(str::to_string),
        connector_token_ready: validate_private_path(token_path, false).is_ok(),
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn connector_ui_status(
    connector: Option<&rays_runtime::connector::CloudflaredConnector>,
) -> ConnectorUiStatus {
    use rays_runtime::connector::ConnectorStatus;

    match connector {
        Some(connector) => {
            let state = match connector.status() {
                ConnectorStatus::Running => "running",
                ConnectorStatus::Ready => "ready",
                ConnectorStatus::Exited { success: true, .. } => "exited",
                ConnectorStatus::Exited { success: false, .. } => "failed",
            };
            ConnectorUiStatus {
                state: state.into(),
                metrics_address: Some(connector.metrics_addr().to_string()),
            }
        }
        None => ConnectorUiStatus {
            state: "stopped".into(),
            metrics_address: None,
        },
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tauri::command]
async fn cloudflare_provisioning_status(
    app: tauri::AppHandle,
    state: State<'_, LocalServerState>,
) -> Result<CloudflareUiStatus, String> {
    let directory = private_cloudflare_directory(&app)?;
    let token_path = directory.join("connector-token");
    let plan = read_cloudflare_plan(&directory)?;
    let connector = state.connector.lock().await;
    Ok(CloudflareUiStatus {
        plan: plan
            .as_ref()
            .map(|plan| summarize_cloudflare_plan(plan, &token_path)),
        connector: connector_ui_status(connector.as_ref()),
    })
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tauri::command]
async fn inspect_cloudflare(
    app: tauri::AppHandle,
    state: State<'_, LocalServerState>,
    cloudflare_token: String,
    account_id: String,
    zone_id: String,
    hostname: String,
    upstream: String,
) -> Result<CloudflarePlanStatus, String> {
    use rays_runtime::cloudflare::{CloudflareApiToken, CloudflareProvisioner};

    let _provisioning = tokio::select! {
        _ = state.shutdown.cancelled() => return Err("Application is shutting down".into()),
        guard = state.provisioning.lock() => guard,
    };
    let token = CloudflareApiToken::new(cloudflare_token).map_err(|error| error.to_string())?;
    let provisioner = CloudflareProvisioner::new(token, account_id, zone_id)
        .map_err(|error| error.to_string())?;
    let directory = private_cloudflare_directory(&app)?;
    if read_cloudflare_plan(&directory)?.is_some() {
        return Err("A saved Cloudflare checkpoint already exists; resume that plan first".into());
    }
    let plan = tokio::select! {
        _ = state.shutdown.cancelled() => return Err("Application is shutting down".into()),
        result = provisioner.inspect(&hostname, &upstream) => result.map_err(|error| error.to_string())?,
    };
    let encoded = serde_json::to_vec(&plan).map_err(|error| error.to_string())?;
    write_private_file(&directory.join("plan.json"), &encoded)?;
    Ok(summarize_cloudflare_plan(
        &plan,
        &directory.join("connector-token"),
    ))
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tauri::command]
async fn apply_cloudflare_plan(
    app: tauri::AppHandle,
    state: State<'_, LocalServerState>,
    cloudflare_token: String,
    account_id: String,
    zone_id: String,
) -> Result<CloudflarePlanStatus, String> {
    use rays_runtime::cloudflare::{CloudflareApiToken, CloudflareProvisioner};

    let _provisioning = tokio::select! {
        _ = state.shutdown.cancelled() => return Err("Application is shutting down".into()),
        guard = state.provisioning.lock() => guard,
    };
    let directory = private_cloudflare_directory(&app)?;
    let mut plan = read_cloudflare_plan(&directory)?
        .ok_or_else(|| "Inspect a Cloudflare plan before applying it".to_string())?;
    let token = CloudflareApiToken::new(cloudflare_token).map_err(|error| error.to_string())?;
    let provisioner = CloudflareProvisioner::new(token, account_id, zone_id)
        .map_err(|error| error.to_string())?;
    let checkpoint_path = directory.join("plan.json");
    let provisioned = tokio::select! {
        _ = state.shutdown.cancelled() => return Err("Application is shutting down".into()),
        result = provisioner.apply_with_checkpoint(&mut plan, |plan| {
            let encoded = serde_json::to_vec(plan)
                .map_err(|_| rays_runtime::cloudflare::CloudflareError::Checkpoint)?;
            write_private_file(&checkpoint_path, &encoded)
                .map_err(|_| rays_runtime::cloudflare::CloudflareError::Checkpoint)
        }) => result.map_err(|error| error.to_string())?,
    };
    write_private_file(
        &directory.join("connector-token"),
        provisioned.connector_token.expose_secret().as_bytes(),
    )?;
    let encoded = serde_json::to_vec(&plan).map_err(|error| error.to_string())?;
    write_private_file(&checkpoint_path, &encoded)?;
    Ok(summarize_cloudflare_plan(
        &plan,
        &directory.join("connector-token"),
    ))
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tauri::command]
async fn start_cloudflared_connector(
    app: tauri::AppHandle,
    state: State<'_, LocalServerState>,
    binary_path: String,
) -> Result<ConnectorUiStatus, String> {
    use rays_runtime::connector::{CloudflaredConnector, ConnectorOptions};
    use std::time::Duration;

    let _provisioning = tokio::select! {
        _ = state.shutdown.cancelled() => return Err("Application is shutting down".into()),
        guard = state.provisioning.lock() => guard,
    };
    let directory = private_cloudflare_directory(&app)?;
    let token_path = directory.join("connector-token");
    let mut slot = state.connector.lock().await;
    if let Some(connector) = slot.as_mut() {
        if matches!(
            connector.status(),
            rays_runtime::connector::ConnectorStatus::Running
                | rays_runtime::connector::ConnectorStatus::Ready
        ) {
            return Ok(connector_ui_status(Some(connector)));
        }
        connector.stop().await.map_err(|error| error.to_string())?;
        *slot = None;
    }
    let mut connector = tokio::select! {
        _ = state.shutdown.cancelled() => return Err("Application is shutting down".into()),
        result = CloudflaredConnector::start(ConnectorOptions {
            binary_path: binary_path.into(),
            token_file: token_path,
            metrics_port: None,
        }) => result.map_err(|error| error.to_string())?,
    };
    tokio::select! {
        _ = state.shutdown.cancelled() => return Err("Application is shutting down".into()),
        result = connector.wait_ready(Duration::from_secs(45)) => result.map_err(|error| error.to_string())?,
    }
    let status = connector_ui_status(Some(&connector));
    *slot = Some(connector);
    Ok(status)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tauri::command]
async fn stop_cloudflared_connector(
    state: State<'_, LocalServerState>,
) -> Result<ConnectorUiStatus, String> {
    let _provisioning = tokio::select! {
        _ = state.shutdown.cancelled() => return Err("Application is shutting down".into()),
        guard = state.provisioning.lock() => guard,
    };
    let mut slot = state.connector.lock().await;
    if let Some(mut connector) = slot.take() {
        connector.stop().await.map_err(|error| error.to_string())?;
    }
    Ok(connector_ui_status(None))
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tauri::command]
async fn start_local_server(
    app: tauri::AppHandle,
    state: State<'_, LocalServerState>,
    admin_password: String,
    totp_seed: Option<String>,
    public_base: Option<String>,
    egress_socks: Option<String>,
) -> Result<LocalServerStatus, String> {
    use std::path::PathBuf;

    let _provisioning = tokio::select! {
        _ = state.shutdown.cancelled() => return Err("Application is shutting down".into()),
        guard = state.provisioning.lock() => guard,
    };
    let mut slot = state.handle.lock().await;
    if let Some(handle) = slot.as_ref() {
        if !handle.is_finished() {
            return Ok(LocalServerStatus {
                running: true,
                address: Some(handle.address.to_string()),
                server_public_key: Some(handle.server_public_key.clone()),
            });
        }
        *slot = None;
    }
    if let Some(base) = &public_base {
        validate_public_origin(base)?;
    }
    let egress_socks = egress_socks
        .filter(|value| !value.trim().is_empty())
        .map(|value| parse_loopback_egress(&value))
        .transpose()?;
    let data_dir: PathBuf = app
        .path()
        .app_data_dir()
        .map_err(|error| error.to_string())?
        .join("rays-server");
    let handle = tokio::select! {
        _ = state.shutdown.cancelled() => return Err("Application is shutting down".into()),
        result = rays_runtime::start(rays_runtime::ServerOptions {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8765),
            state_dir: data_dir,
            web_dir: None,
            public_base,
            admin_password,
            totp_seed: totp_seed.filter(|value| !value.trim().is_empty()),
            allow_private_targets: false,
            egress_socks,
            limits: rays_runtime::ServerLimits::default(),
            direct: Default::default(),
            native_listeners: None,
            extra_public_origins: Vec::new(),
        }) => result.map_err(|error| error.to_string())?,
    };
    let status = LocalServerStatus {
        running: true,
        address: Some(handle.address.to_string()),
        server_public_key: Some(handle.server_public_key.clone()),
    };
    *slot = Some(handle);
    Ok(status)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn parse_loopback_egress(value: &str) -> Result<SocketAddr, String> {
    let address: SocketAddr = value
        .trim()
        .parse()
        .map_err(|_| "Egress gateway must be a loopback IP address and port".to_string())?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("Egress gateway must be a loopback IP address and nonzero port".into());
    }
    Ok(address)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn validate_public_origin(base: &str) -> Result<(), String> {
    let parsed = url::Url::parse(base)
        .map_err(|_| "Public base must be a valid HTTPS origin".to_string())?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/")
    {
        return Err(
            "Public base must be an HTTPS origin without credentials, path, query, or fragment"
                .into(),
        );
    }
    Ok(())
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tauri::command]
async fn stop_local_server(state: State<'_, LocalServerState>) -> Result<(), String> {
    let _provisioning = tokio::select! {
        _ = state.shutdown.cancelled() => return Err("Application is shutting down".into()),
        guard = state.provisioning.lock() => guard,
    };
    if let Some(handle) = state.handle.lock().await.take() {
        handle.stop().await.map_err(|error| error.to_string())?;
    }
    Ok(())
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tauri::command]
async fn local_server_status(
    state: State<'_, LocalServerState>,
) -> Result<LocalServerStatus, String> {
    let mut slot = state.handle.lock().await;
    if slot
        .as_ref()
        .is_some_and(rays_runtime::ServerHandle::is_finished)
    {
        *slot = None;
    }
    Ok(slot
        .as_ref()
        .map(|handle| LocalServerStatus {
            running: true,
            address: Some(handle.address.to_string()),
            server_public_key: Some(handle.server_public_key.clone()),
        })
        .unwrap_or(LocalServerStatus {
            running: false,
            address: None,
            server_public_key: None,
        }))
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn start_tray_status(app: tauri::AppHandle, label: tauri::menu::MenuItem<tauri::Wry>) {
    tauri::async_runtime::spawn(async move {
        let mut previous = String::new();
        #[cfg(target_os = "windows")]
        let mut last_vpn_active = false;
        loop {
            let client = app.state::<ClientState>();
            let mut connecting = client.connecting.load(Ordering::Acquire) > 0;
            let proxy_state = match client.inner.try_lock() {
                Ok(inner) => inner
                    .handle
                    .as_ref()
                    .map(|handle| handle.status.borrow().state.clone())
                    .unwrap_or_else(|| "disconnected".into()),
                Err(_) if connecting => "measuring".into(),
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    continue;
                }
            };
            let proxy_ready = proxy_status_is_ready(&proxy_state);
            connecting |= matches!(proxy_state.as_str(), "measuring" | "checking" | "reconnecting");
            let mode = read_client_preferences(&app).unwrap_or_default().mode;
            #[cfg(target_os = "macos")]
            let vpn_active = macos_vpn_ipc::status()
                .await
                .is_ok_and(|status| status.state == macos_vpn_ipc::HelperState::Running);
            #[cfg(target_os = "windows")]
            let vpn_active = match client.windows_vpn.try_lock() {
                Ok(controller) => {
                    last_vpn_active = controller.status().state == "running";
                    last_vpn_active
                }
                // Administrator setup holds this lock. Do not block the tray's
                // connecting indicator while the Windows prompt is visible.
                Err(_) => last_vpn_active,
            };
            #[cfg(target_os = "linux")]
            let vpn_active = client.linux_vpn.lock().await.status().state == "running";
            #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
            let vpn_active = false;
            let tray_state = tray_status::state(mode == "vpn", connecting, proxy_ready, vpn_active);
            let (title, text) = match tray_state {
                tray_status::TrayState::ConnectingVpn => ("VPN…", "System VPN · connecting"),
                tray_status::TrayState::ConnectingSocks => ("SOCKS…", "SOCKS proxy · connecting"),
                tray_status::TrayState::Vpn => ("VPN", "System VPN · active"),
                tray_status::TrayState::Socks => ("SOCKS", "SOCKS proxy · active"),
                tray_status::TrayState::Disconnected if mode == "vpn" => ("", "System VPN · disconnected"),
                tray_status::TrayState::Disconnected => ("", "SOCKS proxy · disconnected"),
            };
            if text != previous {
                if let Some(tray) = app.tray_by_id("rays-connect") {
                    let _ = tray.set_title(Some(title));
                    #[cfg(target_os = "windows")]
                    let _ = tray.set_icon(Some(tray_state.icon()));
                    let _ = tray.set_tooltip(Some(format!("Rays Connect — {text}")));
                }
                let _ = label.set_text(text);
                previous = text.to_owned();
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    });
}

#[cfg(target_os = "macos")]
fn prepare_socket_budget() {
    // A GUI launch can inherit a much lower ceiling than a Terminal launch.
    // Raise this process's soft ceiling only; keep the OS hard ceiling unchanged.
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both calls use the address of an initialized, live rlimit value.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            let requested = 8192.min(limit.rlim_max);
            if limit.rlim_cur < requested {
                limit.rlim_cur = requested;
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
            }
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "macos")]
    prepare_socket_budget();
    let builder = tauri::Builder::default().plugin(tauri_plugin_opener::init());
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
        show_main_window(app);
    }));
    let builder = builder
        .manage(ClientState::default())
        .manage(control_http::ControlHttpState::default())
        .plugin(tauri_plugin_clipboard_manager::init());
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let builder = builder.plugin(tauri_plugin_barcode_scanner::init());
    #[cfg(target_os = "android")]
    let builder = builder.plugin(tauri_plugin_rays_vpn::init());
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let builder = builder
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        .setup(|app| {
            use tauri::{
                menu::{Menu, MenuItem},
                tray::TrayIconBuilder,
            };
            let show = MenuItem::with_id(app, "show", "Open Rays Connect", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit Rays Connect", true, None::<&str>)?;
            let connection = MenuItem::with_id(
                app,
                "connection-status",
                "Disconnected",
                false,
                None::<&str>,
            )?;
            let menu = Menu::with_items(app, &[&connection, &show, &quit])?;
            #[cfg(target_os = "macos")]
            let icon = tauri::include_image!("icons/tray-template.png");
            #[cfg(not(target_os = "macos"))]
            let icon = tauri::include_image!("icons/32x32.png");
            TrayIconBuilder::with_id("rays-connect")
                .icon_templated(icon)
                .tooltip("Rays Connect")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    use tauri::tray::{MouseButton, MouseButtonState, TrayIconEvent};
                    if matches!(
                        event,
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } | TrayIconEvent::DoubleClick {
                            button: MouseButton::Left,
                            ..
                        }
                    ) {
                        show_main_window(tray.app_handle());
                    }
                })
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;
            #[cfg(target_os = "macos")]
            let _ = macos_vpn_setup::restore_ingress_cache(app.handle());
            #[cfg(target_os = "macos")]
            let _ = macos_vpn_setup::restore_egress_context(app.handle());
            start_tray_status(app.handle().clone(), connection);
            startup::apply_window(app.handle()).map_err(std::io::Error::other)?;
            Ok(())
        })
        .manage(LocalServerState::default())
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    if startup::read(window.app_handle())
                        .unwrap_or_default()
                        .minimize_on_close
                        && window.hide().is_ok()
                    {
                        api.prevent_close();
                    }
                }
            }
        })
        .manage(ExitState(AtomicU8::new(0)))
        .invoke_handler(tauri::generate_handler![
            control_http::control_http_request,
            export_connection_config,
            create_transfer_profile,
            load_transfer_profile,
            forget_transfer_profile,
            admin_credentials::save_admin_password,
            admin_credentials::load_admin_password,
            admin_credentials::clear_admin_password,
            admin_credentials::admin_password_storage_available,
            startup::get_startup_settings,
            startup::set_startup_settings,
            import_profile,
            enroll_device,
            retry_save_enrolled_profile,
            load_enrolled_profile,
            refresh_profile_endpoints,
            probe_profile_transports,
            cancel_transport_probe,
            validate_dns_resolver,
            select_profile_endpoint,
            import_catalog,
            select_catalog_server,
            clear_profile,
            connect,
            disconnect,
            connection_status,
            transport_diagnostics,
            macos_vpn_status,
            linux_vpn_status,
            start_linux_vpn,
            stop_linux_vpn,
            windows_vpn_status,
            start_windows_vpn,
            stop_windows_vpn,
            start_macos_vpn,
            stop_macos_vpn,
            get_client_preferences,
            set_connection_mode,
            set_routing_rules,
            set_per_app_proxy,
            start_local_server,
            stop_local_server,
            local_server_status,
            cloudflare_provisioning_status,
            inspect_cloudflare,
            apply_cloudflare_plan,
            start_cloudflared_connector,
            stop_cloudflared_connector
        ]);
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let builder = builder.invoke_handler(tauri::generate_handler![
            control_http::control_http_request,
        export_connection_config,
        create_transfer_profile,
        load_transfer_profile,
        forget_transfer_profile,
        admin_credentials::save_admin_password,
        admin_credentials::load_admin_password,
        admin_credentials::clear_admin_password,
        admin_credentials::admin_password_storage_available,
        startup::get_startup_settings,
        startup::set_startup_settings,
        import_profile,
        enroll_device,
        retry_save_enrolled_profile,
        load_enrolled_profile,
        refresh_profile_endpoints,
        probe_profile_transports,
        cancel_transport_probe,
        validate_dns_resolver,
        select_profile_endpoint,
        import_catalog,
        select_catalog_server,
        clear_profile,
        connect,
        disconnect,
        connection_status,
        transport_diagnostics,
        get_client_preferences,
        set_connection_mode,
        set_routing_rules,
        set_per_app_proxy
    ]);
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        builder
            .build(tauri::generate_context!())
            .expect("error while building Rays Connect")
            .run(|app, event| {
                #[cfg(target_os = "macos")]
                if matches!(event, tauri::RunEvent::Reopen { .. }) {
                    show_main_window(app);
                }
                if let tauri::RunEvent::ExitRequested { api, .. } = event {
                    let exit_state = app.state::<ExitState>();
                    if exit_state.0.load(Ordering::Acquire) == 2 {
                        return;
                    }
                    api.prevent_exit();
                    if exit_state
                        .0
                        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        app.state::<LocalServerState>().shutdown.cancel();
                        let app = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let cleanup = async {
                                #[cfg(target_os = "linux")]
                                if stop_linux_vpn_client(&app.state::<ClientState>())
                                    .await
                                    .is_err()
                                {
                                    return false;
                                }
                                #[cfg(target_os = "windows")]
                                if stop_windows_vpn_client(&app.state::<ClientState>())
                                    .await
                                    .is_err()
                                {
                                    return false;
                                }
                                #[cfg(target_os = "macos")]
                                {
                                    let client = app.state::<ClientState>();
                                    let _vpn_operation = client.macos_vpn_operations.lock().await;
                                    if stop_macos_vpn_client(&client, &app).await.is_err() {
                                        // Keep the GUI and SOCKS listener alive while the helper
                                        // may still own system routes. The user can retry cleanup.
                                        return false;
                                    }
                                }
                                let client = app.state::<ClientState>();
                                if let Some(handle) = client.inner.lock().await.handle.take() {
                                    let _ = handle.stop().await;
                                }
                                let server = app.state::<LocalServerState>();
                                let _provisioning = server.provisioning.lock().await;
                                if let Some(handle) = server.handle.lock().await.take() {
                                    let _ = handle.stop().await;
                                }
                                let connector = server.connector.lock().await.take();
                                if let Some(mut connector) = connector {
                                    let _ = connector.stop().await;
                                }
                                true
                            };
                            let completed =
                                tokio::time::timeout(std::time::Duration::from_secs(10), cleanup)
                                    .await
                                    .unwrap_or(false);
                            if !completed {
                                app.state::<ExitState>().0.store(0, Ordering::Release);
                                return;
                            }
                            #[cfg(target_os = "macos")]
                            macos_vpn_setup::release_authorization();
                            app.state::<ExitState>().0.store(2, Ordering::Release);
                            app.exit(0);
                        });
                    }
                }
            });
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    builder
        .run(tauri::generate_context!())
        .expect("error while running Rays Connect");
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod state_security_tests {
    use super::*;
    use rays_network::BypassRule;

    #[test]
    fn transport_surveys_can_be_cancelled_and_restarted() {
        let current = SurveyGuard::begin().unwrap();
        assert!(SurveyGuard::begin().is_err());
        cancel_transport_probe();
        assert!(current.0.is_cancelled());
        drop(current);
        assert!(!SurveyGuard::begin().unwrap().0.is_cancelled());
    }
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn connecting_indicator_tracks_overlapping_attempts_and_cancellation() {
        let state = ClientState::default();
        let first = ConnectingAttempt::new(&state);
        let second = ConnectingAttempt::new(&state);
        assert_eq!(state.connecting.load(Ordering::Acquire), 2);
        drop(first);
        assert_eq!(state.connecting.load(Ordering::Acquire), 1);
        drop(second);
        assert_eq!(state.connecting.load(Ordering::Acquire), 0);
    }

    #[test]
    fn active_socks_flows_remain_ready_for_vpn_and_tray_status() {
        for state in ["ready", "connected", "connected_udp", "connected_direct"] {
            assert!(proxy_status_is_ready(state));
        }
        for state in ["disconnected", "failed", "measuring", "reconnecting"] {
            assert!(!proxy_status_is_ready(state));
        }
    }

    #[test]
    fn public_base_is_a_https_origin_without_credentials_or_path() {
        assert!(validate_public_origin("https://example.com").is_ok());
        assert!(validate_public_origin("https://example.com/").is_ok());
        for invalid in [
            "http://example.com",
            "https://user@example.com",
            "https://user:secret@example.com",
            "https://example.com/path",
            "https://example.com?token=x",
            "https://example.com#fragment",
            "not a URL",
        ] {
            assert!(validate_public_origin(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn server_egress_gateway_must_be_a_loopback_socket() {
        assert_eq!(
            parse_loopback_egress("127.0.0.1:1080").unwrap(),
            "127.0.0.1:1080".parse().unwrap()
        );
        assert_eq!(
            parse_loopback_egress("[::1]:1080").unwrap(),
            "[::1]:1080".parse().unwrap()
        );
        for invalid in [
            "localhost:1080",
            "0.0.0.0:1080",
            "127.0.0.1:0",
            "192.168.1.4:1080",
        ] {
            assert!(parse_loopback_egress(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn client_settings_validate_routing_and_android_package_selection() {
        let mut settings = ClientPreferences {
            routing_rules: RoutingRules {
                bypass: vec![BypassRule::Cidr {
                    network: "192.168.1.0".parse().unwrap(),
                    prefix: 24,
                }],
            },
            ..ClientPreferences::default()
        };
        validate_client_preferences(&settings).unwrap();
        settings.routing_rules.bypass.push(BypassRule::Cidr {
            network: "192.168.1.3".parse().unwrap(),
            prefix: 24,
        });
        assert!(validate_client_preferences(&settings).is_err());

        #[cfg(target_os = "macos")]
        {
            let mut mac_vpn = ClientPreferences {
                mode: "vpn".into(),
                ..ClientPreferences::default()
            };
            validate_client_preferences(&mac_vpn).unwrap();
            mac_vpn.routing_rules.bypass.push(BypassRule::Ip {
                address: "192.0.2.10".parse().unwrap(),
            });
            validate_client_preferences(&mac_vpn).unwrap();
            mac_vpn.routing_rules.bypass.push(BypassRule::DomainExact {
                domain: "example.com".into(),
            });
            validate_client_preferences(&mac_vpn).unwrap();
            mac_vpn.routing_rules.bypass.push(BypassRule::DomainSuffix {
                domain: "Example.com".into(),
            });
            assert!(validate_client_preferences(&mac_vpn).is_err());
        }

        assert!(validate_application_policy("include", &["com.example.browser".into()]).is_ok());
        assert!(validate_application_policy("all", &[]).is_ok());
        for (policy, packages) in [
            ("include", Vec::new()),
            ("all", vec!["com.example.browser".into()]),
            ("exclude", vec!["com.rays.connect".into()]),
            ("include", vec!["9bad.example".into()]),
            ("include", vec!["org".into()]),
            (
                "include",
                vec!["com.example.browser".into(), "com.example.browser".into()],
            ),
        ] {
            assert!(validate_application_policy(policy, &packages).is_err());
        }
    }

    fn temp_dir() -> PathBuf {
        let nonce = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "rays-cloudflare-test-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        directory
    }

    #[test]
    fn private_file_rename_failure_removes_only_its_temporary_file() {
        let directory = temp_dir();
        let destination = directory.join("destination");
        fs::create_dir(&destination).unwrap();

        assert!(write_private_file(&destination, b"secret profile").is_err());
        assert!(destination.is_dir());
        assert!(fs::read_dir(&directory).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".pending-")));

        fs::remove_dir_all(directory).unwrap();
    }

    fn plan_json(hostname: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "account_id": "account",
            "zone_id": "zone",
            "zone_name": "example.com",
            "hostname": hostname,
            "upstream": "http://127.0.0.1:8765",
            "tunnel_name": "rays-example",
            "tunnel_id": null,
            "tunnel_create_attempted": false,
            "dns_create_attempted": false,
            "dns_record_id": null
        }))
        .unwrap()
    }

    #[test]
    fn android_dns_resolver_requires_an_ip_literal() {
        assert_eq!(validate_dns_resolver("1.1.1.1".into()).unwrap(), "1.1.1.1");
        assert!(validate_dns_resolver("2001:4860:4860::8888".into()).is_err());
        assert!(validate_dns_resolver("resolver.example".into()).is_err());
        assert!(validate_dns_resolver("10.0.0.999".into()).is_err());
        assert!(validate_dns_resolver("0.0.0.0".into()).is_err());
        assert!(validate_dns_resolver("224.0.0.1".into()).is_err());
    }

    #[test]
    fn enrolled_profile_is_private_and_restorable_without_ui_credentials() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let directory = temp_dir();
        let path = directory.join("profile.json");
        let mut profile = policy_profile();
        profile.policy = None;
        save_enrolled_profile(&path, &profile).unwrap();
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let restored = read_enrolled_profile(&path).unwrap().unwrap();
        assert_eq!(restored.device_private_key, profile.device_private_key);
        assert_eq!(restored.tunnel_token, profile.tunnel_token);
        let summary = serde_json::to_string(&summarize_profile(&restored)).unwrap();
        assert!(!summary.contains(&profile.device_private_key));
        assert!(!summary.contains(&profile.tunnel_token));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn enrollment_save_failure_keeps_profile_connectable_and_retry_saves_it() {
        let directory = temp_dir();
        let blocker = directory.join("not-a-directory");
        fs::write(&blocker, b"blocker").unwrap();
        let mut inner = ClientInner::default();
        let mut profile = policy_profile();
        profile.policy = None;
        let expected_key = profile.device_private_key.clone();

        let result = store_enrolled_profile(&mut inner, &blocker.join("profile.json"), profile);
        assert_eq!(result.profile_saved, Some(false));
        assert!(result.warning.is_some());
        assert!(inner.profile.is_some());
        assert_eq!(
            inner.profile.as_ref().unwrap().device_private_key,
            expected_key
        );
        assert!(inner.enrollment_save_pending);
        assert!(!inner.profile_persisted);
        let restored_summary = current_profile_summary(&inner).unwrap();
        assert_eq!(restored_summary.name, inner.profile.as_ref().unwrap().name);
        assert_eq!(restored_summary.profile_saved, Some(false));

        fs::remove_file(&blocker).unwrap();
        let path = directory.join("profile.json");
        retry_save_pending_enrollment(&mut inner, &path).unwrap();
        assert!(inner.profile_persisted);
        assert!(!inner.enrollment_save_pending);
        let restored = read_enrolled_profile(&path).unwrap().unwrap();
        assert_eq!(restored.device_private_key, expected_key);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn enrolled_profile_loader_rejects_symlinks_and_oversized_files() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let directory = temp_dir();
        let target = directory.join("target.json");
        let link = directory.join("profile.json");
        let mut profile = policy_profile();
        profile.policy = None;
        save_enrolled_profile(&target, &profile).unwrap();
        symlink(&target, &link).unwrap();
        assert!(preflight_enrolled_profile_path(&link).is_err());
        assert!(read_enrolled_profile(&link).is_err());
        fs::remove_file(&link).unwrap();

        let oversized = directory.join("oversized.json");
        fs::write(&oversized, vec![b'x'; MAX_SAVED_PROFILE_BYTES as usize + 1]).unwrap();
        fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(preflight_enrolled_profile_path(&oversized).is_err());
        assert!(read_enrolled_profile(&oversized).is_err());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn secret_profile_export_stays_blocked_after_private_restore() {
        let directory = temp_dir();
        let path = directory.join("profile.json");
        let mut profile = policy_profile();
        profile.secret = true;
        profile.policy = None;
        save_enrolled_profile(&path, &profile).unwrap();
        let restored = read_enrolled_profile(&path).unwrap().unwrap();
        assert!(restored.secret);
        assert!(summarize_profile(&restored).secret);
        let inner = ClientInner {
            profile: Some(Arc::new(restored)),
            ..Default::default()
        };
        assert_eq!(
            export_client_config(&inner).unwrap_err(),
            "Secret profiles cannot be shared or copied"
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn secret_catalog_entry_blocks_export_even_when_public_entry_is_selected() {
        let public = policy_profile();
        let mut secret = public.clone();
        secret.secret = true;
        let mut inner = ClientInner {
            profile: Some(Arc::new(public.clone())),
            ..Default::default()
        };
        assert!(export_client_config(&inner).is_ok());
        inner.catalog = Some(Catalog {
            version: 1,
            manual_server: Some("public".into()),
            servers: vec![
                rays_network::catalog::ServerEntry {
                    id: "public".into(),
                    profile: public,
                },
                rays_network::catalog::ServerEntry {
                    id: "secret".into(),
                    profile: secret,
                },
            ],
        });
        assert!(export_client_config(&inner).is_err());
    }

    fn policy_profile() -> Profile {
        Profile {
            secret: false,
            version: 1,
            name: "test profile".into(),
            server_public_key: "ab".repeat(32),
            device_private_key: "cd".repeat(32),
            tunnel_token: "private-tunnel-token".repeat(3),
            endpoints: vec![rays_network::Endpoint {
                id: "edge".into(),
                url: "wss://edge.example/transport".into(),
                transport: rays_network::Transport::Websocket,
                certificate_der: None,
                ingress_token: None,
            }],
            manual_endpoint: None,
            policy: Some(rays_network::PolicySource::new(
                "https://control.example/policy".into(),
                "ef".repeat(32),
                0,
            )),
        }
    }

    #[test]
    fn worker_summary_is_readable_without_disclosing_endpoint_credentials() {
        let mut profile = policy_profile();
        profile.endpoints[0].url = "wss://example.account.workers.dev/transport?private=test-secret".into();
        profile.endpoints[0].id = "policy-worker".into();
        let summary = summarize_profile(&profile);
        assert_eq!(summary.endpoints[0].label, "WebSocket · Worker example.account.workers.dev");
        assert_eq!(summary.endpoints[0].id, "policy-worker");
        let serialized = serde_json::to_string(&summary).unwrap();
        assert!(!serialized.contains("test-secret"));
        assert!(!serialized.contains(&profile.tunnel_token));
        assert!(!serialized.contains(&profile.device_private_key));
    }

    #[test]
    fn manual_endpoint_selection_validates_ids_and_auto_clears_override() {
        let mut profile = Profile {
            secret: false,
            version: 1,
            name: "test".into(),
            server_public_key: "11".repeat(32),
            device_private_key: "22".repeat(32),
            tunnel_token: "x".repeat(43),
            endpoints: vec![
                rays_network::Endpoint {
                    id: "edge-ws".into(),
                    url: "wss://edge.example/transport".into(),
                    transport: rays_network::Transport::Websocket,
                    certificate_der: None,
                    ingress_token: None,
                },
                rays_network::Endpoint {
                    id: "edge-tls".into(),
                    url: "tls://edge.example:443".into(),
                    transport: rays_network::Transport::Tls,
                    certificate_der: Some("AA==".into()),
                    ingress_token: None,
                },
            ],
            manual_endpoint: None,
            policy: None,
        };
        set_manual_endpoint(&mut profile, Some("edge-tls".into())).unwrap();
        assert_eq!(profile.manual_endpoint.as_deref(), Some("edge-tls"));
        assert!(set_manual_endpoint(&mut profile, Some("unknown".into())).is_err());
        assert_eq!(profile.manual_endpoint.as_deref(), Some("edge-tls"));
        set_manual_endpoint(&mut profile, None).unwrap();
        assert_eq!(profile.manual_endpoint, None);
    }

    #[test]
    fn shutdown_cancels_a_waiting_serialized_cloudflare_operation() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let state = Arc::new(LocalServerState::default());
            let held = state.provisioning.lock().await;
            let queued_state = state.clone();
            let waiting = tokio::spawn(async move {
                tokio::select! {
                    _ = queued_state.shutdown.cancelled() => true,
                    _guard = queued_state.provisioning.lock() => false,
                }
            });
            state.shutdown.cancel();
            assert!(waiting.await.unwrap());
            drop(held);
        });
    }

    #[test]
    fn checkpoint_is_private_atomic_and_recoverable_without_credentials() {
        let directory = temp_dir();
        let plan_path = directory.join("plan.json");
        write_private_file(&plan_path, &plan_json("connect.example.com")).unwrap();
        let plan = read_cloudflare_plan(&directory).unwrap().unwrap();
        assert_eq!(plan.hostname(), "connect.example.com");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&plan_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }

        write_private_file(&plan_path, &plan_json("next.example.com")).unwrap();
        assert_eq!(
            read_cloudflare_plan(&directory)
                .unwrap()
                .unwrap()
                .hostname(),
            "next.example.com"
        );
        let status = CloudflareUiStatus {
            plan: Some(summarize_cloudflare_plan(
                &plan,
                &directory.join("connector-token"),
            )),
            connector: ConnectorUiStatus {
                state: "stopped".into(),
                metrics_address: None,
            },
        };
        let serialized = serde_json::to_string(&status).unwrap();
        assert!(!serialized.contains("connector-token"));
        assert!(!serialized.contains("secret"));
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_symlink_is_rejected() {
        use std::os::unix::fs::symlink;
        let directory = temp_dir();
        let elsewhere = temp_dir();
        fs::write(
            elsewhere.join("plan.json"),
            plan_json("connect.example.com"),
        )
        .unwrap();
        symlink(elsewhere.join("plan.json"), directory.join("plan.json")).unwrap();
        assert!(read_cloudflare_plan(&directory).is_err());
        fs::remove_dir_all(directory).unwrap();
        fs::remove_dir_all(elsewhere).unwrap();
    }

    #[test]
    fn oversized_checkpoint_is_rejected_before_deserialization() {
        let directory = temp_dir();
        let plan_path = directory.join("plan.json");
        write_private_file(&plan_path, &vec![b'x'; 65 * 1024]).unwrap();
        assert!(read_cloudflare_plan(&directory).is_err());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn client_policy_checkpoint_survives_restart_without_profile_credentials() {
        let directory = temp_dir();
        let path = directory.join(format!("{}.json", "ab".repeat(32)));
        let mut profile = policy_profile();
        profile.policy.as_mut().unwrap().checkpoint = PolicyCheckpoint {
            version: 3,
            issued_at: 120,
        };
        profile.policy.as_mut().unwrap().fallback_urls = vec!["https://backup.example/api/v1/policy".into()];
        store_client_checkpoint(&path, &profile).unwrap();

        let raw = fs::read(&path).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("private-tunnel-token"));
        assert!(!String::from_utf8_lossy(&raw).contains(&profile.device_private_key));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }

        let mut imported = policy_profile();
        imported.policy.as_mut().unwrap().checkpoint = PolicyCheckpoint {
            version: 2,
            issued_at: 90,
        };
        load_client_checkpoint(&mut imported, &path).unwrap();
        let checkpoint = imported.policy.as_ref().unwrap().checkpoint;
        assert_eq!(checkpoint.version, 3);
        assert_eq!(checkpoint.issued_at, 120);
        assert_eq!(imported.policy.as_ref().unwrap().fallback_urls, vec!["https://backup.example/api/v1/policy"]);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn older_checkpoint_save_cannot_overwrite_newer_persisted_values() {
        let directory = temp_dir();
        let path = directory.join(format!("{}.json", "cd".repeat(32)));
        let mut newer = policy_profile();
        newer.policy.as_mut().unwrap().checkpoint = PolicyCheckpoint {
            version: 9,
            issued_at: 900,
        };
        store_client_checkpoint(&path, &newer).unwrap();

        let mut late_older_callback = policy_profile();
        late_older_callback.policy.as_mut().unwrap().checkpoint = PolicyCheckpoint {
            version: 4,
            issued_at: 400,
        };
        store_client_checkpoint(&path, &late_older_callback).unwrap();

        let mut reloaded = policy_profile();
        load_client_checkpoint(&mut reloaded, &path).unwrap();
        assert_eq!(
            reloaded.policy.as_ref().unwrap().checkpoint,
            PolicyCheckpoint {
                version: 9,
                issued_at: 900,
            }
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn client_policy_checkpoint_rejects_symlinks() {
        use std::os::unix::fs::symlink;
        let directory = temp_dir();
        let elsewhere = temp_dir();
        fs::write(
            elsewhere.join("checkpoint.json"),
            serde_json::to_vec(&PolicyCheckpoint {
                version: 1,
                issued_at: 10,
            })
            .unwrap(),
        )
        .unwrap();
        symlink(
            elsewhere.join("checkpoint.json"),
            directory.join("checkpoint.json"),
        )
        .unwrap();
        let mut profile = policy_profile();
        assert!(load_client_checkpoint(&mut profile, &directory.join("checkpoint.json")).is_err());
        fs::remove_dir_all(directory).unwrap();
        fs::remove_dir_all(elsewhere).unwrap();
    }

    #[test]
    fn client_policy_checkpoint_rejects_oversized_files() {
        let directory = temp_dir();
        let path = directory.join("checkpoint.json");
        write_private_file(&path, &vec![b'x'; 65 * 1024]).unwrap();
        let mut profile = policy_profile();
        assert!(load_client_checkpoint(&mut profile, &path).is_err());
        fs::remove_dir_all(directory).unwrap();
    }
}
