//! Production-runtime capacity server for the authenticated network capacity harness.
//!
//! This creates real users in the runtime ControlStore, redeems their enrollment
//! codes through the runtime API, and starts the regular origin with its normal
//! AccessControl quota, expiry, and lease accounting. `allow_private_targets` is
//! deliberately enabled for this isolated test environment only.
use anyhow::{anyhow, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rays_control::ControlStore;
use rays_runtime::{start, NativeListeners, ServerLimits, ServerOptions};
use serde_json::{json, Value};
use std::{
    env, fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const API_BIND: &str = "127.0.0.1:0";
const DEFAULT_NATIVE_ORIGIN: &str = "127.0.0.1:40444";
const DEFAULT_RELAY: &str = "0.0.0.0:40443";
const MAX_RELAY_CONNECTIONS: usize = 128;
const DEVICE_QUOTA_BYTES: u64 = 10 * 1024 * 1024 * 1024;

#[tokio::main]
async fn main() -> Result<()> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    if arguments
        .iter()
        .any(|value| value == "--help" || value == "-h")
    {
        println!("usage: capacity_server --state-dir DIR --creds-out FILE [--clients 50] [--origin-bind 127.0.0.1:40444] [--relay-bind 0.0.0.0:40443]");
        return Ok(());
    }
    let mut args = arguments.into_iter();
    let mut options = std::collections::HashMap::new();
    while let Some(key) = args.next() {
        let key = key
            .strip_prefix("--")
            .ok_or_else(|| anyhow!("expected --option, got {key}"))?
            .to_owned();
        let value = args
            .next()
            .ok_or_else(|| anyhow!("missing value for --{key}"))?;
        ensure!(
            options.insert(key.clone(), value).is_none(),
            "duplicate --{key}"
        );
    }
    let state_dir = PathBuf::from(required(&options, "state-dir")?);
    let creds_out = PathBuf::from(required(&options, "creds-out")?);
    let clients = parse(&options, "clients", 50usize)?;
    ensure!((1..=50).contains(&clients), "--clients must be 1..=50");
    let origin_bind: SocketAddr = options
        .get("origin-bind")
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(DEFAULT_NATIVE_ORIGIN.parse()?);
    ensure!(
        origin_bind.ip().is_loopback(),
        "native origin must remain loopback-only"
    );
    let relay_bind: SocketAddr = options
        .get("relay-bind")
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(DEFAULT_RELAY.parse()?);

    prepare_private_directory(&state_dir)?;
    ensure!(
        !creds_out.exists(),
        "credentials output already exists; choose a new path"
    );
    let relay = TcpListener::bind(relay_bind)
        .await
        .with_context(|| format!("bind relay listener {relay_bind}"))?;

    // Fail closed if this is not a fresh benchmark database. The example must
    // never silently add test accounts to an existing operator database.
    let control = ControlStore::open(state_dir.join("control.db"))?;
    ensure!(
        control.list_users()?.is_empty(),
        "state directory already contains users; choose a fresh capacity-test directory"
    );
    let mut enrollments = Vec::with_capacity(clients);
    for index in 0..clients {
        let name = format!("capacity-client-{index:02}");
        let user = control.create_user(&name, DEVICE_QUOTA_BYTES, None, 1)?;
        let enrollment = control.issue_enrollment(&user, 3600)?;
        let (private, public) = rays_network::crypto::keypair()?;
        enrollments.push((name, enrollment, private, public));
    }
    drop(control);

    let certificate = rcgen::generate_simple_self_signed(vec!["capacity.local".to_owned()])?;
    let certificate_der = certificate.cert.der().to_vec();
    let certificate_private_key_der = certificate.key_pair.serialize_der();
    let options = ServerOptions {
        limits: ServerLimits {
            max_carriers: 256,
            max_flows: 60_000,
        },
        listen: API_BIND.parse()?,
        state_dir: state_dir.clone(),
        web_dir: None,
        public_base: None,
        admin_password: format!("capacity-{}", random_secret()),
        totp_seed: None,
        allow_private_targets: true,
        egress_socks: None,
        direct: Default::default(),
        native_listeners: Some(NativeListeners {
            tls_listen: Some(origin_bind),
            quic_listen: None,
            certificate_der: certificate_der.clone(),
            private_key_pkcs8_der: certificate_private_key_der.clone(),
        }),
        extra_public_origins: Vec::new(),
    };
    let server = start(options).await?;
    let native_origin = server
        .tls_address
        .context("runtime did not start its native TLS listener")?;
    let enrollment_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()?;
    let mut devices = Vec::with_capacity(clients);
    for (name, enrollment, private, public) in enrollments {
        let response = enrollment_client
            .post(format!("http://{}/api/v1/enroll", server.address))
            .json(&json!({"token": enrollment, "public_key": public}))
            .send()
            .await?;
        ensure!(
            response.status().is_success(),
            "runtime enrollment failed for {name}: {}",
            response.status()
        );
        let enrolled: Value = response.json().await?;
        devices.push(json!({
            "id": enrolled["device_id"].as_str().context("runtime omitted device id")?,
            "token": enrolled["tunnel_token"].as_str().context("runtime omitted tunnel token")?,
            "private": private,
            "public": public,
        }));
    }
    write_private_json(
        &creds_out,
        &json!({
            "server_private": fs::read_to_string(state_dir.join("server.key"))?.trim(),
            "server_public": server.server_public_key,
            "certificate_der": STANDARD.encode(&certificate_der),
            "certificate_private_key_der": STANDARD.encode(&certificate_private_key_der),
            "devices": devices,
        }),
    )?;

    let stop = CancellationToken::new();
    let relay_stop = stop.clone();
    let relay_active = Arc::new(AtomicUsize::new(0));
    let relay_worker_active = relay_active.clone();
    let mut relay_task = tokio::spawn(async move {
        relay_loop(relay, native_origin, relay_stop, relay_worker_active).await
    });
    let metrics_stop = stop.clone();
    let relay_metrics = relay_active.clone();
    let metrics_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = metrics_stop.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(1)) => println!(
                    "runtime_metrics pid={} rss_kb={} fds={} cgroup_memory_current={} cgroup_memory_max={} cgroup_cpu_max={} relay_active={}",
                    std::process::id(), rss_kb(), fd_count(), cgroup_value("memory.current"),
                    cgroup_value("memory.max"), cgroup_value("cpu.max"),
                    relay_metrics.load(Ordering::Relaxed),
                ),
            }
        }
    });
    println!(
        "capacity_runtime_ready api_loopback={} native_origin={} relay={} clients={} quota_per_user_bytes={} server_public={} creds_out={}",
        server.address,
        native_origin,
        relay_bind,
        clients,
        DEVICE_QUOTA_BYTES,
        server.server_public_key,
        creds_out.display(),
    );
    println!("private-target access is enabled for this isolated capacity test only");
    println!("press Ctrl-C to stop");
    tokio::select! {
        signal = tokio::signal::ctrl_c() => signal?,
        relay_result = &mut relay_task => {
            stop.cancel();
            metrics_task.abort();
            server.stop().await?;
            relay_result??;
            return Err(anyhow!("relay listener stopped unexpectedly"));
        }
    }
    stop.cancel();
    metrics_task.abort();
    let _ = relay_task.await;
    server.stop().await?;
    Ok(())
}

async fn relay_loop(
    listener: TcpListener,
    origin: SocketAddr,
    stop: CancellationToken,
    active: Arc<AtomicUsize>,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_RELAY_CONNECTIONS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = listener.accept() => {
                let (mut client, _) = accepted?;
                let permit = match permits.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => { drop(client); continue; }
                };
                let active = active.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    active.fetch_add(1, Ordering::Relaxed);
                    let _active = ActiveCounter(active);
                    let Ok(Ok(mut server)) = timeout(Duration::from_secs(5), TcpStream::connect(origin)).await else {
                        return;
                    };
                    let _ = client.set_nodelay(true);
                    let _ = server.set_nodelay(true);
                    let _ = copy_bidirectional(&mut client, &mut server).await;
                });
            },
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

struct ActiveCounter(Arc<AtomicUsize>);
impl Drop for ActiveCounter {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn required(options: &std::collections::HashMap<String, String>, key: &str) -> Result<String> {
    options
        .get(key)
        .cloned()
        .ok_or_else(|| anyhow!("missing --{key}"))
}
fn parse<T: std::str::FromStr>(
    options: &std::collections::HashMap<String, String>,
    key: &str,
    default: T,
) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    options
        .get(key)
        .map(|value| {
            value
                .parse()
                .map_err(|error| anyhow!("invalid --{key}: {error}"))
        })
        .unwrap_or(Ok(default))
}
fn prepare_private_directory(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}
fn write_private_json(path: &Path, value: &Value) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(&serde_json::to_vec_pretty(value)?)?;
    file.sync_all()?;
    Ok(())
}
fn random_secret() -> String {
    use rand::RngCore;
    let mut bytes = [0; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
fn rss_kb() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|contents| {
            contents.lines().find_map(|line| {
                line.strip_prefix("VmRSS:")
                    .and_then(|value| value.split_whitespace().next()?.parse().ok())
            })
        })
        .unwrap_or(0)
}
fn fd_count() -> usize {
    fs::read_dir("/proc/self/fd")
        .map(|entries| entries.count())
        .unwrap_or(0)
}
fn cgroup_value(name: &str) -> String {
    fs::read_to_string(format!("/sys/fs/cgroup/{name}"))
        .map(|value| value.trim().replace('\n', ","))
        .unwrap_or_else(|_| "unavailable".to_owned())
}
