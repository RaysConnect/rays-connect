//! Bounded local load harness. Run with:
//! `RAYS_SOAK_CLIENTS=4 RAYS_SOAK_SECONDS=10 cargo test -p rays-network --test soak -- --ignored --nocapture`
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use futures_util::future::join_all;
use rays_network::{
    client, crypto, AccessControl, DeviceIdentity, Endpoint, Profile, Server, ServerConfig,
    Transport,
};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddr},
    process::Command,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

struct Accounting {
    charged_bytes: AtomicU64,
    leased: tokio::sync::Mutex<HashSet<String>>,
    peak_leases: AtomicUsize,
    authenticators: HashMap<String, DeviceIdentity>,
    authenticated_devices: tokio::sync::Mutex<HashSet<String>>,
}
#[async_trait]
impl AccessControl for Accounting {
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
        let identity = self
            .authenticators
            .get(token)
            .cloned()
            .ok_or_else(|| anyhow!("unknown simulated device token"))?;
        self.authenticated_devices
            .lock()
            .await
            .insert(identity.id.clone());
        Ok(identity)
    }
    async fn lease(&self, _device: &str, id: &str) -> Result<()> {
        let mut leased = self.leased.lock().await;
        leased.insert(id.to_owned());
        self.peak_leases.fetch_max(leased.len(), Ordering::Relaxed);
        Ok(())
    }
    async fn charge(&self, _device: &str, bytes: usize) -> Result<()> {
        self.charged_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
        Ok(())
    }
    async fn release(&self, id: &str) {
        self.leased.lock().await.remove(id);
    }
}

#[derive(Default)]
struct EchoMetrics {
    active: AtomicUsize,
    peak: AtomicUsize,
}
#[derive(Default)]
struct ProcessMetrics {
    peak_rss_kib: AtomicUsize,
    peak_cpu_percent_milli: AtomicUsize,
}
#[derive(Default)]
struct ClientMetrics {
    echoed_bytes: u64,
    round_trips: Vec<u128>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "bounded local soak; invoke explicitly with --ignored --nocapture"]
async fn bounded_authenticated_socks_soak() -> Result<()> {
    let clients = env_bounded("RAYS_SOAK_CLIENTS", 4, 1, 32)?;
    let seconds = env_bounded("RAYS_SOAK_SECONDS", 10, 1, 120)?;
    let (server_private_key, server_public_key) = crypto::keypair()?;
    let server_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let server_addr = server_listener.local_addr()?;
    let mut profiles = Vec::with_capacity(clients);
    let mut authenticators = HashMap::with_capacity(clients);
    for i in 0..clients {
        let (device_private_key, device_public_key) = crypto::keypair()?;
        let device_id = format!("soak-device-{i:04}");
        let token = format!("soak-client-{i:04}-distinct-token-0123456789");
        authenticators.insert(
            token.clone(),
            DeviceIdentity {
                id: device_id,
                public_key: device_public_key,
            },
        );
        profiles.push(Profile {
            secret: false,
            version: 1,
            name: format!("bounded local soak client {i}"),
            server_public_key: server_public_key.clone(),
            device_private_key,
            tunnel_token: token,
            endpoints: vec![Endpoint {
                id: "local-ws".into(),
                url: format!("ws://{server_addr}/transport/v1/ws"),
                transport: Transport::Websocket,
                certificate_der: None,
                ingress_token: None,
            }],
            manual_endpoint: Some("local-ws".into()),
            policy: None,
        });
    }
    let accounting = Arc::new(Accounting {
        charged_bytes: AtomicU64::default(),
        leased: Default::default(),
        peak_leases: AtomicUsize::default(),
        authenticators,
        authenticated_devices: Default::default(),
    });
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(&server_private_key)?,
            allow_private_targets: true,
            max_carriers: 64,
            max_flows: 128,
        },
        accounting.clone(),
    )?;
    let server_router = server.clone();
    let server_task = tokio::spawn(async move {
        let ingress = rays_network::carrier::http_listener(server_listener);
        let _ = axum::serve(ingress, server_router.router()).await;
    });
    let (echo_addr, echo_metrics, echo_task) = start_echo().await?;
    let startup = Instant::now();
    let started = join_all(profiles.into_iter().map(|profile| async move {
        let handle = client::start(profile, "127.0.0.1:0".parse()?).await?;
        let socks = handle
            .status
            .borrow()
            .socks_address
            .as_deref()
            .context("SOCKS listener not ready")?
            .parse::<SocketAddr>()?;
        Ok::<_, anyhow::Error>((handle, socks))
    }))
    .await;
    let mut handles = Vec::with_capacity(clients);
    let mut socks_addresses = Vec::with_capacity(clients);
    for result in started {
        let (handle, address) = result?;
        handles.push(handle);
        socks_addresses.push(address);
    }
    let startup_ms = startup.elapsed().as_secs_f64() * 1000.0;

    let process_metrics = Arc::new(ProcessMetrics::default());
    let stop_monitor = CancellationToken::new();
    let monitor_metrics = process_metrics.clone();
    let monitor_cancel = stop_monitor.clone();
    let monitor = tokio::spawn(async move {
        sample_process(monitor_metrics, monitor_cancel).await;
    });
    let cancel_traffic = CancellationToken::new();
    let workers_started = Instant::now();
    let workers = socks_addresses
        .iter()
        .enumerate()
        .map(|(i, address)| {
            let address = *address;
            let cancel = cancel_traffic.clone();
            tokio::spawn(async move { traffic_worker(address, echo_addr, i as u8, cancel).await })
        })
        .collect::<Vec<_>>();
    let duration = Duration::from_secs(seconds as u64);
    tokio::time::sleep(duration).await;
    cancel_traffic.cancel();
    let mut total_echoed_bytes = 0u64;
    let mut round_trips = Vec::new();
    for worker in workers {
        let metrics = timeout(Duration::from_secs(5), worker)
            .await??
            .context("SOCKS traffic worker failed")?;
        total_echoed_bytes += metrics.echoed_bytes;
        round_trips.extend(metrics.round_trips);
    }
    let elapsed = workers_started.elapsed();
    for handle in handles {
        handle.stop().await?;
    }
    stop_monitor.cancel();
    let _ = timeout(Duration::from_secs(2), monitor).await;

    wait_until(Duration::from_secs(3), || async {
        echo_metrics.active.load(Ordering::Relaxed) == 0
    })
    .await
    .context("echo sockets remained after client cancellation")?;
    let listener_released = socks_addresses
        .iter()
        .all(|address| std::net::TcpListener::bind(address).is_ok());
    server.shutdown();
    wait_until(Duration::from_secs(3), || async {
        accounting.leased.lock().await.is_empty()
    })
    .await
    .context("server leases remained after shutdown")?;
    server_task.abort();
    echo_task.abort();

    round_trips.sort_unstable();
    let p50_ms = percentile_ms(&round_trips, 50);
    let p95_ms = percentile_ms(&round_trips, 95);
    let max_ms = round_trips.last().copied().unwrap_or(0) as f64 / 1000.0;
    let charged_bytes = accounting.charged_bytes.load(Ordering::Relaxed);
    let distinct_authenticated_devices = accounting.authenticated_devices.lock().await.len();
    let exact_accounting = charged_bytes == total_echoed_bytes.saturating_mul(2);
    let exact_peak_counts = accounting.peak_leases.load(Ordering::Relaxed) == clients
        && echo_metrics.peak.load(Ordering::Relaxed) == clients
        && distinct_authenticated_devices == clients;
    let report = serde_json::json!({
        "clients": clients,
        "distinct_authenticated_devices": distinct_authenticated_devices,
        "duration_seconds": seconds,
        "startup_ms": startup_ms,
        "traffic_elapsed_seconds": elapsed.as_secs_f64(),
        "successful_echo_round_trips": round_trips.len(),
        "echoed_payload_bytes": total_echoed_bytes,
        "echo_payload_goodput_mib_s": total_echoed_bytes as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0),
        "accounted_tunnel_bytes": charged_bytes,
        "accounting_matches_two_directions_per_echo": exact_accounting,
        "access_accounted_peak_leases": accounting.peak_leases.load(Ordering::Relaxed),
        "echo_peak_connections": echo_metrics.peak.load(Ordering::Relaxed),
        "peak_counts_match_clients": exact_peak_counts,
        "latency_ms": { "p50": p50_ms, "p95": p95_ms, "max": max_ms },
        "process_peak_rss_mib": process_metrics.peak_rss_kib.load(Ordering::Relaxed) as f64 / 1024.0,
        "process_peak_cpu_percent_sample": process_metrics.peak_cpu_percent_milli.load(Ordering::Relaxed) as f64 / 1000.0,
        "client_listeners_released": listener_released,
        "echo_connections_released": echo_metrics.active.load(Ordering::Relaxed) == 0,
        "server_leases_released": accounting.leased.lock().await.is_empty(),
    });
    println!("RAYS_SOAK_REPORT={report}");
    anyhow::ensure!(!round_trips.is_empty(), "no SOCKS traffic completed");
    anyhow::ensure!(
        distinct_authenticated_devices == clients,
        "not every distinct simulated device authenticated"
    );
    anyhow::ensure!(
        exact_accounting,
        "access accounting did not equal upload plus echoed download bytes"
    );
    anyhow::ensure!(
        exact_peak_counts,
        "peak flow, echo, or authenticated device count differed from client count"
    );
    anyhow::ensure!(
        listener_released,
        "one or more client listeners remained bound after stop"
    );
    anyhow::ensure!(
        echo_metrics.active.load(Ordering::Relaxed) == 0,
        "echo connections remained active after cancellation"
    );
    anyhow::ensure!(
        accounting.leased.lock().await.is_empty(),
        "server leases remained after shutdown"
    );
    Ok(())
}

async fn traffic_worker(
    address: SocketAddr,
    target: SocketAddr,
    tag: u8,
    cancel: CancellationToken,
) -> Result<ClientMetrics> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    timeout(Duration::from_secs(5), stream.read_exact(&mut method)).await??;
    anyhow::ensure!(method == [5, 0], "SOCKS auth negotiation failed");
    let ip = match target.ip() {
        std::net::IpAddr::V4(ip) => ip,
        _ => anyhow::bail!("test echo must use IPv4"),
    };
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0; 10];
    timeout(Duration::from_secs(5), stream.read_exact(&mut reply)).await??;
    anyhow::ensure!(reply[1] == 0, "SOCKS CONNECT failed with code {}", reply[1]);
    let payload = vec![tag; 4096];
    let mut returned = vec![0; payload.len()];
    let mut metrics = ClientMetrics::default();
    while !cancel.is_cancelled() {
        let started = Instant::now();
        stream.write_all(&payload).await?;
        stream.read_exact(&mut returned).await?;
        anyhow::ensure!(returned == payload, "SOCKS echo payload mismatch");
        metrics.round_trips.push(started.elapsed().as_micros());
        metrics.echoed_bytes += payload.len() as u64;
    }
    stream.shutdown().await?;
    let mut trailing = [0u8; 1];
    timeout(Duration::from_secs(3), async {
        loop {
            if stream.read(&mut trailing).await? == 0 {
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await
    .context("SOCKS stream did not close cleanly")??;
    Ok(metrics)
}

async fn start_echo() -> Result<(SocketAddr, Arc<EchoMetrics>, JoinHandle<()>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let metrics = Arc::new(EchoMetrics::default());
    let task_metrics = metrics.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let metrics = task_metrics.clone();
            let active = metrics.active.fetch_add(1, Ordering::Relaxed) + 1;
            metrics.peak.fetch_max(active, Ordering::Relaxed);
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
                metrics.active.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
    Ok((address, metrics, task))
}

async fn sample_process(metrics: Arc<ProcessMetrics>, cancel: CancellationToken) {
    let pid = std::process::id().to_string();
    loop {
        if let Ok(output) = Command::new("ps")
            .args(["-o", "rss=", "-o", "%cpu=", "-p", &pid])
            .output()
        {
            if output.status.success() {
                if let Ok(line) = String::from_utf8(output.stdout) {
                    let mut fields = line.split_whitespace();
                    if let (Some(rss), Some(cpu)) = (
                        fields.next().and_then(|v| v.parse::<usize>().ok()),
                        fields.next().and_then(|v| v.parse::<f64>().ok()),
                    ) {
                        metrics.peak_rss_kib.fetch_max(rss, Ordering::Relaxed);
                        metrics
                            .peak_cpu_percent_milli
                            .fetch_max((cpu * 1000.0) as usize, Ordering::Relaxed);
                    }
                }
            }
        }
        tokio::select! { _ = cancel.cancelled() => break, _ = tokio::time::sleep(Duration::from_millis(250)) => {} }
    }
}

fn percentile_ms(samples_micros: &[u128], percentile: usize) -> f64 {
    if samples_micros.is_empty() {
        return 0.0;
    }
    let index = (samples_micros.len() - 1) * percentile / 100;
    samples_micros[index] as f64 / 1000.0
}

fn env_bounded(name: &str, default: usize, min: usize, max: usize) -> Result<usize> {
    let value = std::env::var(name)
        .ok()
        .map(|v| v.parse::<usize>())
        .transpose()?
        .unwrap_or(default);
    anyhow::ensure!(
        (min..=max).contains(&value),
        "{name} must be in {min}..={max}"
    );
    Ok(value)
}

async fn wait_until<F, Fut>(duration: Duration, mut condition: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    timeout(duration, async {
        loop {
            if condition().await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .map_err(|_| anyhow!("resource cleanup did not complete before timeout"))
}
