//! Standalone authenticated capacity harness. Run `prepare`, then run `server`
//! and `client` in separate Linux processes (preferably separate Docker containers).
//! No benchmark-only transport or authentication shortcuts are used.
use anyhow::{anyhow, bail, ensure, Context, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use rays_network::{
    client,
    profile::{Endpoint, Profile, Transport},
    server::{AccessControl, DeviceIdentity, Server, ServerConfig},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Serialize, Deserialize)]
struct Device {
    id: String,
    token: String,
    private: String,
    public: String,
}
#[derive(Serialize, Deserialize)]
struct Credentials {
    server_private: String,
    server_public: String,
    certificate_der: String,
    certificate_private_key_der: String,
    devices: Vec<Device>,
}
struct BenchmarkAccess {
    by_token: HashMap<String, DeviceIdentity>,
    leases: Mutex<HashSet<String>>,
}
#[async_trait]
impl AccessControl for BenchmarkAccess {
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
        self.by_token
            .get(token)
            .cloned()
            .ok_or_else(|| anyhow!("invalid benchmark token"))
    }
    async fn lease(&self, _device: &str, id: &str) -> Result<()> {
        self.leases
            .lock()
            .expect("lease mutex poisoned")
            .insert(id.to_owned());
        Ok(())
    }
    async fn charge(&self, _device: &str, _bytes: usize) -> Result<()> {
        Ok(())
    }
    async fn release(&self, id: &str) {
        self.leases.lock().expect("lease mutex poisoned").remove(id);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let mode = args.next().unwrap_or_default();
    let opts = parse_options(args.collect())?;
    match mode.as_str() {
        "prepare" => prepare(&opts),
        "server" => server_mode(&opts).await,
        "target" => target_mode(&opts).await,
        "client" => client_mode(&opts).await,
        _ => bail!("usage: capacity prepare --out FILE [--clients 50]\n       capacity server --config FILE --bind IP:PORT [--max-flows N]\n       capacity target --bind IP:PORT --ports N\n       capacity client --config FILE --server IP:PORT --target IP:PORT [--target-ports N] [--clients 50] [--flows 1000] [--slow-readers N] [--hold-secs 30]"),
    }
}
fn parse_options(args: Vec<String>) -> Result<HashMap<String, String>> {
    let mut out = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let key = args[i]
            .strip_prefix("--")
            .ok_or_else(|| anyhow!("expected --option"))?
            .to_owned();
        let value = args
            .get(i + 1)
            .ok_or_else(|| anyhow!("missing value for --{key}"))?
            .clone();
        if out.insert(key.clone(), value).is_some() {
            bail!("duplicate --{key}");
        }
        i += 2;
    }
    Ok(out)
}
fn opt<T: std::str::FromStr>(opts: &HashMap<String, String>, key: &str, default: T) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    opts.get(key)
        .map(|v| v.parse().map_err(|e| anyhow!("invalid --{key}: {e}")))
        .unwrap_or(Ok(default))
}
fn required(opts: &HashMap<String, String>, key: &str) -> Result<String> {
    opts.get(key)
        .cloned()
        .ok_or_else(|| anyhow!("missing --{key}"))
}
fn read_config(opts: &HashMap<String, String>) -> Result<Credentials> {
    Ok(serde_json::from_slice(&fs::read(required(
        opts, "config",
    )?)?)?)
}
fn prepare(opts: &HashMap<String, String>) -> Result<()> {
    let clients: usize = opt(opts, "clients", 50)?;
    if !(1..=50).contains(&clients) {
        bail!("--clients must be 1..=50");
    }
    let (server_private, server_public) = rays_network::crypto::keypair()?;
    let certificate = rcgen::generate_simple_self_signed(vec!["capacity.local".to_owned()])?;
    let devices = (0..clients)
        .map(|i| {
            let (private, public) = rays_network::crypto::keypair()?;
            Ok(Device {
                id: format!("bench-{i:02}"),
                token: format!("capacity-token-{i:02}-012345678901234567890123456789"),
                private,
                public,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let config = Credentials {
        server_private,
        server_public,
        certificate_der: STANDARD.encode(certificate.cert.der()),
        certificate_private_key_der: STANDARD.encode(certificate.key_pair.serialize_der()),
        devices,
    };
    let path = PathBuf::from(required(opts, "out")?);
    fs::write(&path, serde_json::to_vec_pretty(&config)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    println!(
        "wrote local benchmark credentials for {clients} devices to {} (keep private)",
        path.display()
    );
    Ok(())
}
async fn server_mode(opts: &HashMap<String, String>) -> Result<()> {
    let config = read_config(opts)?;
    let bind: SocketAddr = required(opts, "bind")?.parse()?;
    let max_flows: usize = opt(opts, "max-flows", 60_000)?;
    let max_carriers: usize = opt(opts, "max-carriers", 256)?;
    let access = Arc::new(BenchmarkAccess {
        by_token: config
            .devices
            .iter()
            .map(|d| {
                (
                    d.token.clone(),
                    DeviceIdentity {
                        id: d.id.clone(),
                        public_key: d.public.clone(),
                    },
                )
            })
            .collect(),
        leases: Mutex::new(HashSet::new()),
    });
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(config.server_private)?,
            allow_private_targets: true,
            max_carriers,
            max_flows,
        },
        access.clone(),
    )?;
    let listener = TcpListener::bind(bind).await?;
    println!(
        "server_ready ingress={} max_carriers={} max_flows={}",
        listener.local_addr()?,
        max_carriers,
        max_flows
    );
    println!(
        "server_pid={} metrics: /proc/{}/status and /proc/{}/fd",
        std::process::id(),
        std::process::id(),
        std::process::id()
    );
    let stats_access = access.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            println!(
                "server_metrics rss_kb={} fds={} cgroup_memory_current={} cgroup_memory_max={} cgroup_memory_swap_current={} cgroup_memory_swap_max={} cgroup_cpu_max={} live_leases={}",
                rss_kb(),
                fd_count(),
                cgroup_value("memory.current"),
                cgroup_value("memory.max"),
                cgroup_value("memory.swap.current"),
                cgroup_value("memory.swap.max"),
                cgroup_value("cpu.max"),
                stats_access
                    .leases
                    .lock()
                    .expect("lease mutex poisoned")
                    .len()
            );
        }
    });
    rays_network::tls::serve(
        listener,
        server,
        STANDARD.decode(config.certificate_der)?,
        STANDARD.decode(config.certificate_private_key_der)?,
        CancellationToken::new(),
    )
    .await
}
async fn target_mode(opts: &HashMap<String, String>) -> Result<()> {
    let first: SocketAddr = required(opts, "bind")?.parse()?;
    let ports: u16 = opt(opts, "ports", 16)?;
    if ports == 0 || first.port().checked_add(ports - 1).is_none() {
        bail!("target port range is invalid");
    }
    let accepts = Arc::new(AtomicUsize::new(0));
    for offset in 0..ports {
        let address = SocketAddr::new(first.ip(), first.port() + offset);
        let listener = TcpListener::bind(address).await?;
        tokio::spawn(echo_loop(listener, accepts.clone()));
    }
    println!("target_ready first={} ports={ports}", first);
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        println!(
            "target_metrics rss_kb={} fds={} cgroup_memory_current={} cgroup_memory_max={} cgroup_memory_swap_current={} cgroup_memory_swap_max={} cgroup_cpu_max={} accepts={}",
            rss_kb(),
            fd_count(),
            cgroup_value("memory.current"),
            cgroup_value("memory.max"),
            cgroup_value("memory.swap.current"),
            cgroup_value("memory.swap.max"),
            cgroup_value("cpu.max"),
            accepts.load(Ordering::Relaxed)
        );
    }
}
async fn echo_loop(listener: TcpListener, accepts: Arc<AtomicUsize>) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            break;
        };
        accepts.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match socket.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if socket.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
}
async fn client_mode(opts: &HashMap<String, String>) -> Result<()> {
    let config = read_config(opts)?;
    let count: usize = opt(opts, "clients", 50)?;
    let flows_per_client: usize = opt(opts, "flows", 1000)?;
    let inflight: usize = opt(opts, "inflight", 1000)?;
    let hold: u64 = opt(opts, "hold-secs", 60)?;
    let slow_readers: usize = opt(opts, "slow-readers", 0)?;
    if count == 0
        || count > config.devices.len()
        || flows_per_client == 0
        || count * flows_per_client > 50_000
        || !(1..=5_000).contains(&inflight)
    {
        bail!("requested clients/flows outside benchmark bounds");
    }
    let server: SocketAddr = required(opts, "server")?.parse()?;
    let target: SocketAddr = opts
        .get("target")
        .map(|v| v.parse())
        .transpose()?
        .unwrap_or(SocketAddr::from((Ipv4Addr::LOCALHOST, 19090)));
    let target_ports: u16 = opt(opts, "target-ports", 1)?;
    if target_ports == 0 || target.port().checked_add(target_ports - 1).is_none() {
        bail!("target port range is invalid");
    }
    let mut handles = Vec::with_capacity(count);
    let socks_started = Instant::now();
    for d in config.devices.iter().take(count) {
        let profile = Profile {
            secret: false,
            version: 1,
            name: d.id.clone(),
            server_public_key: config.server_public.clone(),
            device_private_key: d.private.clone(),
            tunnel_token: d.token.clone(),
            endpoints: vec![Endpoint {
                id: "bench-ws".into(),
                url: format!("tls://capacity.local:{}", server.port()),
                transport: Transport::Tls,
                certificate_der: Some(config.certificate_der.clone()),
                ingress_token: None,
            }],
            manual_endpoint: Some("bench-ws".into()),
            policy: None,
        };
        handles.push(client::start(profile, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?);
    }
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let mut ready = true;
            for handle in &handles {
                let status = handle.status.borrow();
                if status.state == "failed" || status.state == "disconnected" {
                    bail!("client startup failed: {:?}", status.error);
                }
                ready &= status.state == "ready";
            }
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    let mut socks = Vec::with_capacity(count);
    for h in &handles {
        let addr: SocketAddr = h.status.borrow().socks_address.as_ref().unwrap().parse()?;
        socks.push(addr);
    }
    println!(
        "clients_ready={} startup_ms={}",
        count,
        socks_started.elapsed().as_millis()
    );
    let metrics_task = tokio::spawn(async {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            println!("client_metrics rss_kb={} fds={} cgroup_memory_current={} cgroup_memory_max={} cgroup_memory_swap_current={} cgroup_memory_swap_max={} cgroup_cpu_max={}",rss_kb(),fd_count(),cgroup_value("memory.current"),cgroup_value("memory.max"),cgroup_value("memory.swap.current"),cgroup_value("memory.swap.max"),cgroup_value("cpu.max"));
        }
    });
    let begin = Instant::now();
    let succeeded = Arc::new(AtomicUsize::new(0));
    let failed = Arc::new(AtomicUsize::new(0));
    let correct = Arc::new(AtomicUsize::new(0));
    let total = count * flows_per_client;
    let mut streams = Vec::with_capacity(total.min(4096));
    let mut latencies = Vec::new();
    let mut errors = Vec::new();
    for batch_start in (0..total).step_by(inflight) {
        let mut tasks = JoinSet::new();
        let batch_end = (batch_start + inflight).min(total);
        for index in batch_start..batch_end {
            let addr = socks[index / flows_per_client];
            let flow_target = SocketAddr::new(
                target.ip(),
                target.port() + (index % target_ports as usize) as u16,
            );
            let success = succeeded.clone();
            let failures = failed.clone();
            let valid = correct.clone();
            let slow = index < slow_readers;
            tasks.spawn(async move {
                let started = Instant::now();
                let result = async {
                    let mut s =
                        tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addr))
                            .await
                            .context("SOCKS TCP connect timed out")??;
                    s.write_all(&[5, 1, 0])
                        .await
                        .context("SOCKS greeting write failed")?;
                    let mut method = [0; 2];
                    s.read_exact(&mut method)
                        .await
                        .context("SOCKS method response read failed")?;
                    if method != [5, 0] {
                        bail!("SOCKS auth method rejected");
                    }
                    let ip = match flow_target.ip() {
                        IpAddr::V4(v) => v.octets(),
                        _ => bail!("benchmark target must be IPv4"),
                    };
                    let mut request = vec![5, 1, 0, 1];
                    request.extend_from_slice(&ip);
                    request.extend_from_slice(&flow_target.port().to_be_bytes());
                    s.write_all(&request)
                        .await
                        .context("SOCKS target request write failed")?;
                    let mut reply = [0u8; 10];
                    s.read_exact(&mut reply)
                        .await
                        .context("SOCKS target response read failed")?;
                    if reply[1] != 0 {
                        bail!("SOCKS connect rejected: {}", reply[1]);
                    }
                    let elapsed = started.elapsed();
                    let payload = challenge(index);
                    s.write_all(&payload)
                        .await
                        .context("initial echo payload write failed")?;
                    if slow {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    let mut got = vec![0; payload.len()];
                    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got))
                        .await
                        .context("initial echo response timed out")?
                        .context("initial echo response read failed")?;
                    if got == payload {
                        valid.fetch_add(1, Ordering::Relaxed);
                    } else {
                        bail!("echo data mismatch")
                    }
                    success.fetch_add(1, Ordering::Relaxed);
                    Ok::<_, anyhow::Error>((s, elapsed))
                }
                .await;
                match result {
                    Ok((stream, elapsed)) => Ok((index, stream, elapsed)),
                    Err(e) => {
                        failures.fetch_add(1, Ordering::Relaxed);
                        Err((index, e.to_string()))
                    }
                }
            });
        }
        while let Some(joined) = tasks.join_next().await {
            match joined? {
                Ok((_, s, latency)) => {
                    streams.push((latencies.len(), s));
                    latencies.push(latency)
                }
                Err(e) => errors.push(e),
            }
        }
    }
    latencies.sort();
    let percentile = |p: usize| -> u128 {
        if latencies.is_empty() {
            0
        } else {
            latencies[(latencies.len() - 1) * p / 100].as_millis()
        }
    };
    println!("flow_results requested={total} established={} failed={} data_correct={} setup_ms p50={} p95={} p99={} elapsed_ms={} client_rss_kb={} client_fds={}",succeeded.load(Ordering::Relaxed),failed.load(Ordering::Relaxed),correct.load(Ordering::Relaxed),percentile(50),percentile(95),percentile(99),begin.elapsed().as_millis(),rss_kb(),fd_count());
    for (i, e) in errors.iter().take(20) {
        eprintln!("failed_flow={i} error={e}");
    }
    println!("all established streams held idle for {hold}s; {} slow-reader flows delayed their echo reads",slow_readers.min(total));
    tokio::time::sleep(Duration::from_secs(hold)).await;
    println!(
        "idle_metrics client_rss_kb={} client_fds={} established={}",
        rss_kb(),
        fd_count(),
        streams.len()
    );
    let mut pending: std::collections::VecDeque<_> = streams.into();
    let late_total = pending.len();
    let max_late_rounds = late_total.div_ceil(inflight);
    let mut late_rounds = 0usize;
    let mut remaining = late_total;
    let mut verified = std::collections::VecDeque::with_capacity(late_total);
    let mut late_correct = 0usize;
    let mut late_failed = 0usize;
    while !pending.is_empty() {
        late_rounds += 1;
        ensure!(
            late_rounds <= max_late_rounds,
            "late-data verifier exceeded its bounded batch count"
        );
        let batch_len = next_late_batch_len(pending.len(), remaining, inflight)?;
        remaining -= batch_len;
        let mut tasks = JoinSet::new();
        for (index, mut stream) in pending.drain(..batch_len) {
            tasks.spawn(async move {
                let result = async {
                    let payload = challenge(index ^ 0x5a5a_5a5a);
                    tokio::time::timeout(Duration::from_secs(15), stream.write_all(&payload))
                        .await
                        .context("late echo payload write timed out")?
                        .context("late echo payload write failed")?;
                    let mut received = vec![0; payload.len()];
                    tokio::time::timeout(Duration::from_secs(15), stream.read_exact(&mut received))
                        .await??;
                    anyhow::ensure!(received == payload, "late echo mismatch");
                    Ok::<_, anyhow::Error>(())
                }
                .await;
                (index, stream, result)
            });
        }
        while let Some(joined) = tasks.join_next().await {
            let (index, stream, result) = joined?;
            match result {
                Ok(()) => {
                    late_correct += 1;
                    verified.push_back((index, stream));
                }
                Err(error) => {
                    late_failed += 1;
                    eprintln!("late_flow_failed={index} error={error}");
                }
            }
        }
    }
    ensure!(
        remaining <= late_failed,
        "late-data verifier stopped before accounting for all remaining streams"
    );
    ensure!(
        late_correct + late_failed == late_total,
        "late-data verifier did not account for every established stream"
    );
    println!("late_data_results checked={} correct={} failed={} client_rss_kb={} client_fds={} cgroup_memory_current={}",late_correct+late_failed,late_correct,late_failed,rss_kb(),fd_count(),cgroup_value("memory.current"));
    drop((pending, verified));
    for h in handles {
        let _ = h.stop().await;
    }
    metrics_task.abort();
    Ok(())
}
fn challenge(flow: usize) -> Vec<u8> {
    (0..4096)
        .map(|i| ((flow.wrapping_mul(31) + i * 17 + (i >> 3)) & 255) as u8)
        .collect()
}

fn next_late_batch_len(pending: usize, remaining: usize, limit: usize) -> Result<usize> {
    ensure!(pending > 0, "no streams remain for late-data verification");
    ensure!(remaining > 0, "late-data verification is already complete");
    ensure!(limit > 0, "late-data batch limit must be nonzero");
    Ok(pending.min(remaining).min(limit))
}

#[cfg(test)]
mod tests {
    use super::next_late_batch_len;

    #[test]
    fn late_verification_batches_partial_final_batch() {
        let total = 49_998;
        let limit = 1_000;
        let mut pending = total;
        let mut remaining = total;
        let mut batches = Vec::new();
        while pending > 0 {
            let batch = next_late_batch_len(pending, remaining, limit).unwrap();
            batches.push(batch);
            pending -= batch;
            remaining -= batch;
        }
        assert_eq!(batches.len(), 50);
        assert_eq!(batches.last(), Some(&998));
        assert_eq!(batches.iter().sum::<usize>(), total);
        assert_eq!(remaining, 0);
    }

    #[test]
    fn late_verification_stops_when_all_streams_failed() {
        assert!(next_late_batch_len(0, 10, 10).is_err());
        assert!(next_late_batch_len(10, 0, 10).is_err());
    }
}
fn rss_kb() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("VmRSS:")
                    .and_then(|v| v.split_whitespace().next()?.parse().ok())
            })
        })
        .unwrap_or(0)
}
fn fd_count() -> usize {
    fs::read_dir("/proc/self/fd")
        .map(|i| i.count())
        .unwrap_or(0)
}
fn cgroup_value(name: &str) -> String {
    fs::read_to_string(format!("/sys/fs/cgroup/{name}"))
        .map(|v| v.trim().replace('\n', ","))
        .unwrap_or_else(|_| "unavailable".to_owned())
}
