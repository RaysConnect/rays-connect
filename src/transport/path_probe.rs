use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use crossbeam::channel::{Receiver, Sender, TryRecvError};
use tokio::time::{sleep, timeout};

use crate::config;
use crate::icmp::payload::extract_icmp_payload;
use crate::icmp::protocol::{
    parse_icmp_packet, validate_tunnel_payload, MARKER_REPLY, MARKER_REQUEST,
};
use crate::icmp::socket::IcmpSocket;
use crate::transport::frame::{
    decode_frame, PathPayloadV1, FRAME_FLAG_PATH, PATH_MSG_CONFIG, PATH_MSG_CONFIG_ACK,
    PATH_MSG_PROBE, PATH_MSG_PROBE_ACK,
};
use crate::transport::path_config::{PathConfig, SharedPathConfig};
use crate::transport::relay::Relay;

/// PATH control reply delivered by the ICMP recv loop while probe is active.
#[derive(Clone, Debug)]
pub struct PathProbeEvent {
    pub probe_seq: u32,
    pub msg_type: u8,
    pub payload: Option<PathPayloadV1>,
}

/// Routes PATH frames from the recv loop to the probe task (avoids recv_batch stealing ACKs).
#[derive(Clone)]
pub struct ProbeReplyRouter {
    tx: Arc<Mutex<Option<Sender<PathProbeEvent>>>>,
}

impl ProbeReplyRouter {
    pub fn pair() -> (Self, Receiver<PathProbeEvent>) {
        let (tx, rx) = crossbeam::channel::unbounded();
        (
            Self {
                tx: Arc::new(Mutex::new(Some(tx))),
            },
            rx,
        )
    }

    /// If `frame_data` is a PATH frame, enqueue it for the probe task and return true.
    pub fn try_forward_path_frame(&self, frame_data: &[u8]) -> bool {
        let Some((hdr, body)) = decode_frame(frame_data) else {
            return false;
        };
        if hdr.stream_id != config::PATH_CONTROL_STREAM_ID || hdr.flags & FRAME_FLAG_PATH == 0 {
            return false;
        }
        let payload = PathPayloadV1::decode(body);
        let msg_type = payload.as_ref().map(|p| p.msg_type).unwrap_or(0);
        let event = PathProbeEvent {
            probe_seq: hdr.seq,
            msg_type,
            payload,
        };
        if let Ok(guard) = self.tx.lock() {
            if let Some(tx) = guard.as_ref() {
                let _ = tx.try_send(event);
                return true;
            }
        }
        false
    }

    pub fn deactivate(&self) {
        if let Ok(mut guard) = self.tx.lock() {
            *guard = None;
        }
    }
}

struct ProbeState {
    seq: u32,
    encrypted: bool,
    throughput_cli: bool,
    pingtunnel_cli: bool,
}

struct ProbeSampleResult {
    median_rtt: Duration,
    successes: u32,
    samples: u32,
}

struct MtuRampResult {
    last_good_mtu: u16,
    baseline_rtt: Duration,
}

struct BulkValidateResult {
    validated_mtu: u16,
    median_bulk_rtt: Duration,
    baseline_rtt: Duration,
}

/// One-shot path probe at client startup (parallel with SOCKS; PATH replies routed via ProbeReplyRouter).
pub async fn run(
    socket: Arc<IcmpSocket>,
    relay: Arc<Relay>,
    server: SocketAddr,
    crypto: Option<Arc<crate::crypto::EncryptionLayer>>,
    throughput_cli: bool,
    pingtunnel_cli: bool,
    path_config: SharedPathConfig,
    probe_rx: Receiver<PathProbeEvent>,
    router: ProbeReplyRouter,
) -> SharedPathConfig {
    let encrypted = crypto.is_some();
    let crypto_ref = crypto.as_deref();
    let deadline = Duration::from_millis(config::PATH_PROBE_TIMEOUT_MS);

    let mut state = ProbeState {
        seq: 1,
        encrypted,
        throughput_cli,
        pingtunnel_cli,
    };

    let result = async {
        let ramp =
            phase_mtu_ramp(&socket, &relay, server, &mut state, crypto_ref, &probe_rx).await?;
        let bulk = phase_bulk_validate(
            &socket,
            &relay,
            server,
            &mut state,
            crypto_ref,
            ramp.last_good_mtu,
            ramp.baseline_rtt,
            &probe_rx,
        )
        .await?;

        let ratio = bulk.median_bulk_rtt.as_secs_f64() / bulk.baseline_rtt.as_secs_f64().max(0.001);
        let probed_mtu = bulk.validated_mtu;
        let operational_mtu = PathConfig::operational_mtu_with_ratio(probed_mtu, ratio);

        let mut cfg = PathConfig::from_probed_mtu(
            operational_mtu,
            bulk.baseline_rtt,
            bulk.median_bulk_rtt,
            encrypted,
            throughput_cli,
            pingtunnel_cli,
        );
        cfg = phase_data_wire_confirm(
            &socket,
            &relay,
            server,
            &mut state,
            crypto_ref,
            &mut cfg,
            bulk.baseline_rtt,
            &probe_rx,
        )
        .await?;

        match phase_commit(
            &socket,
            &relay,
            server,
            &mut state,
            &mut cfg,
            crypto_ref,
            bulk.baseline_rtt,
            &probe_rx,
        )
        .await
        {
            Ok(()) => {}
            Err(e) => {
                tracing::warn!(
                    ?e,
                    chunk = cfg.chunk_plaintext,
                    wire = cfg.max_encrypted_wire,
                    "path probe CONFIG commit failed; applying probed config locally"
                );
                cfg.probe_ok = true;
            }
        }
        Ok::<(PathConfig, u16, u16, f64), anyhow::Error>((cfg, probed_mtu, operational_mtu, ratio))
    };

    match timeout(deadline, result).await {
        Ok(Ok((cfg, probed_mtu, operational_mtu, ratio))) => {
            tracing::warn!(
                probed_mtu,
                operational_mtu,
                bulk_ratio = ratio,
                chunk = cfg.chunk_plaintext,
                wire = cfg.max_encrypted_wire,
                rtt_ms = cfg.path_rtt_seed_ms,
                initial_cwnd = cfg.initial_cwnd,
                max_cwnd = cfg.max_cwnd,
                throughput_ack = cfg.throughput_ack_coalesce,
                "inferatunnel client: path probe complete"
            );
            println!(
                "inferatunnel client: path probe complete probed_mtu={probed_mtu} operational_mtu={operational_mtu} ratio={ratio:.2} chunk={} wire={} rtt_ms={} cwnd={}/{} ack_coalesce={}",
                cfg.chunk_plaintext,
                cfg.max_encrypted_wire,
                cfg.path_rtt_seed_ms,
                cfg.initial_cwnd,
                cfg.max_cwnd,
                cfg.throughput_ack_coalesce,
            );
            if let Ok(mut w) = path_config.write() {
                *w = cfg;
            }
        }
        Ok(Err(e)) => {
            tracing::warn!(
                ?e,
                "inferatunnel client: path probe failed, using conservative fallback"
            );
            println!("inferatunnel client: path probe failed ({e}), using conservative fallback");
            apply_fallback(&path_config, encrypted, pingtunnel_cli);
        }
        Err(_) => {
            tracing::warn!(
                "inferatunnel client: path probe timed out, using conservative fallback"
            );
            println!("inferatunnel client: path probe timed out, using conservative fallback");
            apply_fallback(&path_config, encrypted, pingtunnel_cli);
        }
    }

    router.deactivate();
    path_config
}

fn apply_fallback(path_config: &SharedPathConfig, encrypted: bool, pingtunnel_cli: bool) {
    let fallback = if pingtunnel_cli {
        PathConfig::pingtunnel_bootstrap(encrypted)
    } else {
        PathConfig::conservative_fallback(encrypted)
    };
    if let Ok(mut w) = path_config.write() {
        *w = fallback;
    }
}

async fn phase_mtu_ramp(
    socket: &IcmpSocket,
    relay: &Relay,
    server: SocketAddr,
    state: &mut ProbeState,
    crypto: Option<&crate::crypto::EncryptionLayer>,
    probe_rx: &Receiver<PathProbeEvent>,
) -> Result<MtuRampResult> {
    const COARSE_MTU_STEP: u16 = 64;

    let baseline = probe_mtu_samples(
        socket,
        relay,
        server,
        state,
        crypto,
        config::PATH_PROBE_MIN_MTU,
        None,
        None,
        config::PATH_PROBE_SAMPLES,
        config::PATH_PROBE_MIN_SUCCESSES,
        probe_rx,
    )
    .await?
    .ok_or_else(|| anyhow!("path probe failed at min mtu"))?;

    let baseline_rtt = baseline.median_rtt;
    let baseline_ms = baseline_rtt.as_millis();
    println!(
        "inferatunnel client: probe baseline mtu={} median_ms={baseline_ms} ok",
        config::PATH_PROBE_MIN_MTU
    );

    let mut last_good = config::PATH_PROBE_MIN_MTU;

    let min_idx = (last_good - config::PATH_PROBE_MIN_MTU) / COARSE_MTU_STEP;
    let max_idx = (config::PATH_PROBE_MAX_MTU - config::PATH_PROBE_MIN_MTU) / COARSE_MTU_STEP;
    let mut lo_idx = min_idx;
    let mut hi_idx = max_idx;

    while lo_idx < hi_idx {
        let mid_idx = (lo_idx + hi_idx + 1) / 2;
        let test_mtu = config::PATH_PROBE_MIN_MTU + mid_idx * COARSE_MTU_STEP;
        if probe_mtu_samples(
            socket,
            relay,
            server,
            state,
            crypto,
            test_mtu,
            None,
            Some(baseline_rtt),
            config::PATH_PROBE_SAMPLES,
            config::PATH_PROBE_MIN_SUCCESSES,
            probe_rx,
        )
        .await?
        .is_some()
        {
            last_good = test_mtu;
            lo_idx = mid_idx;
            println!("inferatunnel client: probe mtu={test_mtu} ok");
        } else {
            hi_idx = mid_idx - 1;
            println!(
                "inferatunnel client: probe mtu={test_mtu} limit reached, using mtu={last_good}"
            );
        }
    }

    let fine_end = (last_good + COARSE_MTU_STEP).min(config::PATH_PROBE_MAX_MTU);
    let mut mtu = last_good.saturating_add(config::PATH_PROBE_MTU_STEP);
    while mtu <= fine_end {
        if probe_mtu_samples(
            socket,
            relay,
            server,
            state,
            crypto,
            mtu,
            None,
            Some(baseline_rtt),
            config::PATH_PROBE_SAMPLES,
            config::PATH_PROBE_MIN_SUCCESSES,
            probe_rx,
        )
        .await?
        .is_some()
        {
            last_good = mtu;
            println!("inferatunnel client: probe mtu={mtu} ok");
            mtu = mtu.saturating_add(config::PATH_PROBE_MTU_STEP);
        } else {
            println!("inferatunnel client: probe mtu={mtu} limit reached, using mtu={last_good}");
            break;
        }
    }

    Ok(MtuRampResult {
        last_good_mtu: last_good,
        baseline_rtt,
    })
}

async fn phase_bulk_validate(
    socket: &IcmpSocket,
    relay: &Relay,
    server: SocketAddr,
    state: &mut ProbeState,
    crypto: Option<&crate::crypto::EncryptionLayer>,
    candidate_mtu: u16,
    baseline_rtt: Duration,
    probe_rx: &Receiver<PathProbeEvent>,
) -> Result<BulkValidateResult> {
    const COARSE_MTU_STEP: u16 = 64;

    let mut mtu = candidate_mtu;
    let baseline_ms = baseline_rtt.as_millis();

    loop {
        let result = probe_mtu_samples(
            socket,
            relay,
            server,
            state,
            crypto,
            mtu,
            None,
            Some(baseline_rtt),
            config::PATH_PROBE_BULK_VALIDATE_SAMPLES,
            config::PATH_PROBE_BULK_VALIDATE_SAMPLES
                .saturating_sub(1)
                .max(1),
            probe_rx,
        )
        .await?;

        let Some(sample) = result else {
            if mtu <= config::PATH_PROBE_MIN_MTU {
                return Ok(BulkValidateResult {
                    validated_mtu: config::PATH_PROBE_MIN_MTU,
                    median_bulk_rtt: baseline_rtt,
                    baseline_rtt,
                });
            }
            mtu = mtu
                .saturating_sub(COARSE_MTU_STEP)
                .max(config::PATH_PROBE_MIN_MTU);
            println!(
                "inferatunnel client: bulk validate mtu={} failed, trying mtu={mtu}",
                mtu.saturating_add(COARSE_MTU_STEP)
            );
            continue;
        };

        let loss_pct = ((sample.samples - sample.successes) * 100) / sample.samples.max(1);
        let median_ms = sample.median_rtt.as_millis();
        let ratio = sample.median_rtt.as_secs_f64() / baseline_rtt.as_secs_f64().max(0.001);
        let ratio_ok = ratio <= config::PATH_PROBE_MAX_LATENCY_RATIO
            && median_ms <= config::PATH_PROBE_BULK_ABSOLUTE_MS as u128;
        let loss_ok = loss_pct <= config::PATH_PROBE_LOSS_THRESHOLD_PCT;

        if ratio_ok && loss_ok {
            println!(
                "inferatunnel client: bulk validate mtu={mtu} median_ms={median_ms} baseline_ms={baseline_ms} ratio={ratio:.2} ok"
            );
            return Ok(BulkValidateResult {
                validated_mtu: mtu,
                median_bulk_rtt: sample.median_rtt,
                baseline_rtt,
            });
        }

        println!(
            "inferatunnel client: bulk validate mtu={mtu} median_ms={median_ms} baseline_ms={baseline_ms} ratio={ratio:.2} loss_pct={loss_pct} reject"
        );

        if mtu <= config::PATH_PROBE_MIN_MTU {
            return Ok(BulkValidateResult {
                validated_mtu: config::PATH_PROBE_MIN_MTU,
                median_bulk_rtt: baseline_rtt,
                baseline_rtt,
            });
        }
        mtu = mtu
            .saturating_sub(COARSE_MTU_STEP)
            .max(config::PATH_PROBE_MIN_MTU);
    }
}

async fn phase_data_wire_confirm(
    socket: &IcmpSocket,
    relay: &Relay,
    server: SocketAddr,
    state: &mut ProbeState,
    crypto: Option<&crate::crypto::EncryptionLayer>,
    cfg: &mut PathConfig,
    baseline_rtt: Duration,
    probe_rx: &Receiver<PathProbeEvent>,
) -> Result<PathConfig> {
    let encrypted = state.encrypted;
    let mut chunk = cfg.chunk_plaintext;
    let mut wire = PathConfig::worst_case_wire_size(chunk, encrypted);

    loop {
        let nominal_mtu = PathConfig::icmp_wire_to_mtu(wire);
        if probe_mtu_samples(
            socket,
            relay,
            server,
            state,
            crypto,
            nominal_mtu,
            Some(wire),
            Some(baseline_rtt),
            config::PATH_PROBE_SAMPLES,
            config::PATH_PROBE_MIN_SUCCESSES,
            probe_rx,
        )
        .await?
        .is_some()
        {
            cfg.chunk_plaintext = chunk;
            cfg.max_encrypted_wire = wire;
            println!("inferatunnel client: data wire confirm chunk={chunk} wire={wire} ok");
            return Ok(cfg.clone());
        }

        if chunk <= config::PATH_PROBE_MIN_CHUNK {
            println!(
                "inferatunnel client: data wire confirm failed at min chunk={chunk}, keeping conservative wire"
            );
            return Ok(cfg.clone());
        }

        chunk = chunk.saturating_sub(config::PATH_PROBE_MTU_STEP as usize);
        chunk = chunk.max(config::PATH_PROBE_MIN_CHUNK);
        wire = PathConfig::worst_case_wire_size(chunk, encrypted);
        println!(
            "inferatunnel client: data wire confirm failed, reducing chunk={chunk} wire={wire}"
        );
    }
}

async fn probe_mtu_samples(
    socket: &IcmpSocket,
    relay: &Relay,
    server: SocketAddr,
    state: &mut ProbeState,
    crypto: Option<&crate::crypto::EncryptionLayer>,
    mtu: u16,
    wire_override: Option<usize>,
    baseline_rtt: Option<Duration>,
    sample_count: u32,
    min_successes: u32,
    probe_rx: &Receiver<PathProbeEvent>,
) -> Result<Option<ProbeSampleResult>> {
    let wire = wire_override.unwrap_or_else(|| PathConfig::mtu_to_icmp_wire(mtu));
    let per_step = step_timeout(baseline_rtt, wire);
    let mut transfers = Vec::with_capacity(sample_count as usize);
    let mut successes = 0u32;

    for _ in 0..sample_count {
        let seq = state.seq;
        state.seq += 1;
        send_mtu_probe(relay, server, seq, mtu, wire).await?;
        match wait_path_reply(
            socket,
            server,
            seq,
            PATH_MSG_PROBE_ACK,
            per_step,
            crypto,
            probe_rx,
        )
        .await
        {
            Ok(rtt) => {
                successes += 1;
                transfers.push(rtt);
            }
            Err(e) => {
                tracing::debug!(mtu, wire, ?e, "path probe sample failed");
            }
        }
    }

    if successes < min_successes {
        tracing::info!(
            mtu,
            wire,
            successes,
            sample_count,
            "path probe mtu insufficient successes"
        );
        return Ok(None);
    }

    let median_rtt = median_duration(&mut transfers);
    let median_ms = median_rtt.as_millis();

    if median_ms > config::PATH_PROBE_BULK_ABSOLUTE_MS as u128 {
        tracing::info!(
            mtu,
            wire,
            median_ms,
            "path probe mtu absolute latency reject"
        );
        return Ok(None);
    }

    if let Some(baseline) = baseline_rtt {
        let ratio = median_rtt.as_secs_f64() / baseline.as_secs_f64().max(0.001);
        if ratio > config::PATH_PROBE_MAX_LATENCY_RATIO {
            tracing::info!(
                mtu,
                wire,
                median_ms,
                ratio,
                "path probe mtu latency ratio reject"
            );
            return Ok(None);
        }
    }

    Ok(Some(ProbeSampleResult {
        median_rtt,
        successes,
        samples: sample_count,
    }))
}

fn median_duration(samples: &mut [Duration]) -> Duration {
    if samples.is_empty() {
        return Duration::ZERO;
    }
    samples.sort();
    samples[samples.len() / 2]
}

fn step_timeout(measured_rtt: Option<Duration>, wire: usize) -> Duration {
    let wire_budget = Duration::from_millis((wire as u64 / 2).clamp(100, 1500));
    match measured_rtt {
        Some(rtt) => (rtt * 3)
            .max(wire_budget)
            .clamp(Duration::from_millis(300), Duration::from_secs(2)),
        None => Duration::from_secs(3),
    }
}

async fn phase_commit(
    socket: &IcmpSocket,
    relay: &Relay,
    server: SocketAddr,
    state: &mut ProbeState,
    cfg: &mut PathConfig,
    crypto: Option<&crate::crypto::EncryptionLayer>,
    baseline_rtt: Duration,
    probe_rx: &Receiver<PathProbeEvent>,
) -> Result<()> {
    let seq = state.seq;
    state.seq += 1;
    let seed_rtt = cfg.path_rtt_seed_ms;
    let payload = PathPayloadV1 {
        version: 1,
        msg_type: PATH_MSG_CONFIG,
        chunk_plaintext: cfg.chunk_plaintext as u16,
        max_wire: cfg.max_encrypted_wire as u16,
        initial_cwnd: cfg.initial_cwnd as u16,
        max_cwnd: cfg.max_cwnd as u16,
        flags: if cfg.throughput_ack_coalesce { 1 } else { 0 },
        probe_seq: seq,
        probe_ts_ms: seed_rtt,
    };
    relay.send_path_frame_direct(server, &payload).await?;

    let commit_wait =
        step_timeout(Some(baseline_rtt), cfg.max_encrypted_wire).max(Duration::from_secs(5));
    let reply = wait_path_payload(
        socket,
        server,
        seq,
        PATH_MSG_CONFIG_ACK,
        commit_wait,
        crypto,
        probe_rx,
    )
    .await?;

    *cfg = PathConfig::clamp_proposal(
        reply.chunk_plaintext as usize,
        reply.max_wire as usize,
        reply.initial_cwnd as usize,
        reply.max_cwnd as usize,
        cfg.min_cwnd,
        reply.flags & 1 != 0,
        state.encrypted,
        true,
    );
    cfg.probe_ok = true;
    cfg.path_rtt_seed_ms = seed_rtt;
    Ok(())
}

async fn send_mtu_probe(
    relay: &Relay,
    server: SocketAddr,
    seq: u32,
    mtu: u16,
    wire: usize,
) -> Result<()> {
    let payload = PathPayloadV1 {
        version: 1,
        msg_type: PATH_MSG_PROBE,
        chunk_plaintext: mtu,
        max_wire: wire as u16,
        initial_cwnd: 0,
        max_cwnd: 0,
        flags: 0,
        probe_seq: seq,
        probe_ts_ms: now_ms(),
    };
    relay.send_path_probe(server, &payload, wire).await
}

async fn wait_path_reply(
    socket: &IcmpSocket,
    server: SocketAddr,
    expect_seq: u32,
    expect_type: u8,
    wait: Duration,
    crypto: Option<&crate::crypto::EncryptionLayer>,
    probe_rx: &Receiver<PathProbeEvent>,
) -> Result<Duration> {
    let started = Instant::now();
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        while let Ok(ev) = probe_rx.try_recv() {
            if ev.probe_seq == expect_seq && ev.msg_type == expect_type {
                return Ok(started.elapsed());
            }
        }
        let batch = socket.drain_available(32)?;
        for (size, from, buf) in batch {
            if from.ip() != server.ip() {
                continue;
            }
            if let Some(payload) = parse_path_payload(&buf, size, true, crypto) {
                if payload.probe_seq == expect_seq && payload.msg_type == expect_type {
                    return Ok(started.elapsed());
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match probe_rx.recv_timeout(remaining.min(Duration::from_millis(10))) {
            Ok(ev) if ev.probe_seq == expect_seq && ev.msg_type == expect_type => {
                return Ok(started.elapsed());
            }
            Ok(_) => sleep(Duration::from_millis(5)).await,
            Err(crossbeam::channel::RecvTimeoutError::Timeout) => {
                sleep(Duration::from_millis(5)).await
            }
            Err(crossbeam::channel::RecvTimeoutError::Disconnected) => break,
        }
    }
    Err(anyhow!("probe ack timeout seq={expect_seq}"))
}

async fn wait_path_payload(
    socket: &IcmpSocket,
    server: SocketAddr,
    expect_seq: u32,
    expect_type: u8,
    wait: Duration,
    crypto: Option<&crate::crypto::EncryptionLayer>,
    probe_rx: &Receiver<PathProbeEvent>,
) -> Result<PathPayloadV1> {
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        while let Ok(ev) = probe_rx.try_recv() {
            if ev.probe_seq == expect_seq && ev.msg_type == expect_type {
                return ev
                    .payload
                    .ok_or_else(|| anyhow!("path payload missing body seq={expect_seq}"));
            }
        }
        let batch = socket.drain_available(32)?;
        for (size, from, buf) in batch {
            if from.ip() != server.ip() {
                continue;
            }
            if let Some(payload) = parse_path_payload(&buf, size, true, crypto) {
                if payload.probe_seq == expect_seq && payload.msg_type == expect_type {
                    return Ok(payload);
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match probe_rx.recv_timeout(remaining.min(Duration::from_millis(10))) {
            Ok(ev) if ev.probe_seq == expect_seq && ev.msg_type == expect_type => {
                return ev
                    .payload
                    .ok_or_else(|| anyhow!("path payload missing body seq={expect_seq}"));
            }
            Ok(_) => sleep(Duration::from_millis(5)).await,
            Err(crossbeam::channel::RecvTimeoutError::Timeout) => {
                sleep(Duration::from_millis(5)).await
            }
            Err(crossbeam::channel::RecvTimeoutError::Disconnected) => break,
        }
    }
    Err(anyhow!("path payload timeout seq={expect_seq}"))
}

fn parse_path_payload(
    buf: &[u8],
    size: usize,
    expect_reply: bool,
    crypto: Option<&crate::crypto::EncryptionLayer>,
) -> Option<PathPayloadV1> {
    let payload = extract_icmp_payload(buf, size)?;
    let (_ty, _m, _id, _seq, icmp_payload) = parse_icmp_packet(payload)?;
    let decrypted_owned;
    let decrypted: &[u8] = if let Some(c) = crypto {
        decrypted_owned = c.decrypt(icmp_payload).ok()?;
        &decrypted_owned
    } else {
        icmp_payload
    };
    let marker = if expect_reply {
        MARKER_REPLY
    } else {
        MARKER_REQUEST
    };
    let (_m, frame) = validate_tunnel_payload(decrypted)?;
    if _m != marker {
        return None;
    }
    let (hdr, body) = decode_frame(frame)?;
    if hdr.stream_id != config::PATH_CONTROL_STREAM_ID {
        return None;
    }
    if hdr.flags & FRAME_FLAG_PATH == 0 {
        return None;
    }
    PathPayloadV1::decode(body)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Server-side: handle PATH_PROBE / PATH_CONFIG from client.
pub async fn handle_server_path_message(
    relay: &Relay,
    client_addr: SocketAddr,
    body: &[u8],
    client_path_configs: &dashmap::DashMap<std::net::IpAddr, SharedPathConfig>,
) -> bool {
    let Some(mut msg) = PathPayloadV1::decode(body) else {
        return false;
    };

    match msg.msg_type {
        PATH_MSG_PROBE => {
            msg.msg_type = PATH_MSG_PROBE_ACK;
            let reply_wire = if msg.max_wire > 0 {
                msg.max_wire as usize
            } else {
                PathConfig::mtu_to_icmp_wire(msg.chunk_plaintext)
            };
            msg.max_wire = reply_wire as u16;
            tracing::debug!(
                client = %client_addr,
                seq = msg.probe_seq,
                mtu = msg.chunk_plaintext,
                wire = reply_wire,
                "path probe ack"
            );
            if let Err(e) = relay
                .send_path_probe_reply(client_addr, &msg, reply_wire)
                .await
            {
                tracing::warn!(client = %client_addr, ?e, "path probe ack send failed");
            }
            true
        }
        PATH_MSG_CONFIG => {
            let encrypted = relay.crypto.is_some();
            let mut cfg = PathConfig::clamp_proposal(
                msg.chunk_plaintext as usize,
                msg.max_wire as usize,
                msg.initial_cwnd as usize,
                msg.max_cwnd as usize,
                config::RESTRICTED_MIN_CWND,
                msg.flags & 1 != 0,
                encrypted,
                true,
            );
            cfg.probe_ok = true;
            cfg.path_rtt_seed_ms = msg.probe_ts_ms;
            cfg.piggyback_acks = msg.flags & 1 != 0;
            if cfg.max_cwnd >= config::PINGTUNNEL_INITIAL_CWND {
                cfg.disable_hot_stream_cwnd_scale = true;
            }
            client_path_configs.insert(
                client_addr.ip(),
                Arc::new(std::sync::RwLock::new(cfg.clone())),
            );
            tracing::info!(
                client = %client_addr,
                chunk = cfg.chunk_plaintext,
                wire = cfg.max_encrypted_wire,
                cwnd = cfg.initial_cwnd,
                max_cwnd = cfg.max_cwnd,
                ack_coalesce = cfg.throughput_ack_coalesce,
                piggyback = cfg.piggyback_acks,
                "server stored client PATH_CONFIG (per-client chunk only)"
            );

            msg.msg_type = PATH_MSG_CONFIG_ACK;
            msg.chunk_plaintext = cfg.chunk_plaintext as u16;
            msg.max_wire = cfg.max_encrypted_wire as u16;
            msg.initial_cwnd = cfg.initial_cwnd as u16;
            msg.max_cwnd = cfg.max_cwnd as u16;
            msg.flags = if cfg.throughput_ack_coalesce { 1 } else { 0 };
            let _ = relay.send_path_frame_reply(client_addr, &msg).await;
            true
        }
        _ => false,
    }
}

/// Apply per-client path config on server for chunk sizing (download to client).
pub fn server_chunk_for_client(
    client_path_configs: &dashmap::DashMap<std::net::IpAddr, SharedPathConfig>,
    client_ip: std::net::IpAddr,
) -> usize {
    client_path_configs
        .get(&client_ip)
        .and_then(|e| e.read().ok().map(|c| c.chunk_plaintext))
        .unwrap_or(config::PINGTUNNEL_TARGET_CHUNK)
}
