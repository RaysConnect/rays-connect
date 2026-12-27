use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use anyhow::{anyhow, Result};
use dashmap::DashMap;
use tokio::sync::{mpsc, Mutex as AsyncMutex};

use crate::{
    icmp::{protocol::build_icmp_outbound, socket::IcmpSocket},
    transport::ack::{AckManager, PacketInfo},
    transport::ack_coalesce::{count_hot_streams, is_bulk_stream},
    transport::congestion::CongestionControl,
    transport::path_config::SharedPathConfig,
    transport::path_rtt::{PathProfile, PathRttEstimator},
    transport::retransmit::{InFlightPacket, RetransmissionQueue},
};

#[derive(Clone, Debug)]
pub struct OutboundPacket {
    pub stream_id: u32,
    pub seq: u32,      // frame sequence number (for reliability)
    pub icmp_id: u16,  // ICMP echo identifier — mirrors the client's id so NAT can match it
    pub icmp_seq: u16, // ICMP echo sequence — mirrors the client's seq so stateful firewalls allow it
    pub data: Vec<u8>,
    pub created_at: Instant,
    pub dst: std::net::SocketAddr,
    pub icmp_type: u8,
    /// Interactive/control frames use the high-priority sender lane.
    pub high_priority: bool,
}

impl From<OutboundPacket> for InFlightPacket {
    fn from(pkt: OutboundPacket) -> Self {
        InFlightPacket {
            stream_id: pkt.stream_id,
            seq: pkt.seq,
            icmp_id: pkt.icmp_id,
            icmp_seq: pkt.icmp_seq,
            data: pkt.data,
            sent_at: Instant::now(),
            retransmits: 0,
            dst: pkt.dst,
            icmp_type: pkt.icmp_type,
        }
    }
}

#[derive(Clone)]
pub struct SenderEngine {
    tx: mpsc::UnboundedSender<OutboundPacket>,
    socket: Arc<IcmpSocket>,
    inflight: Arc<DashMap<(u32, u32), PacketInfo>>,
    congestion: Arc<DashMap<u32, CongestionControl>>,
    retransmit_queue: Arc<DashMap<u32, RetransmissionQueue>>,
    pending_count: Arc<AtomicUsize>,
    pub pending_per_stream: Arc<DashMap<u32, usize>>,
    max_pending_per_stream: usize,
    closed_streams: Arc<DashMap<u32, bool>>,
    pub last_client_icmp: Arc<DashMap<(std::net::SocketAddr, u32), (u16, u16)>>,
    /// ICMP headers from the first CONNECT — not overwritten by later DATA.
    connect_icmp: Arc<DashMap<(std::net::SocketAddr, u32), (u16, u16)>>,
    next_server_icmp_seq: Arc<DashMap<(std::net::SocketAddr, u32), u16>>,
    path_rtt: Arc<PathRttEstimator>,
    handshake_pending: Arc<DashMap<u32, ()>>,
    max_retries: u32,
    cc_profile: (usize, usize, usize),
    path_config: SharedPathConfig,
    disable_cwnd_scaling: Arc<AtomicBool>,
    bulk_pump_tx: Arc<DashMap<u32, mpsc::UnboundedSender<OutboundPacket>>>,
    /// Serializes retransmit/congestion/inflight mutations (prevents DashMap deadlocks).
    state_lock: Arc<AsyncMutex<()>>,
}

#[derive(Debug, Clone)]
pub struct ThroughputStats {
    pub global_inflight: usize,
    pub hot_streams: usize,
    pub max_stream_cwnd: usize,
    pub max_stream_inflight: usize,
}

#[derive(Clone)]
pub struct SenderConfig {
    pub initial_cwnd: usize,
    pub max_cwnd: usize,
    pub min_cwnd: usize,
    pub max_batch: usize,
    pub rtt_timeout: Duration,
    pub max_retries: u32,
    pub max_pending_per_stream: usize,
    pub path_rtt: Arc<PathRttEstimator>,
    pub throughput_mode: bool,
    pub disable_cwnd_scaling: bool,
}

impl SenderConfig {
    /// Profile for restricted paths with adaptive low/high RTT timers.
    pub fn restricted(path_rtt: Arc<PathRttEstimator>) -> Self {
        Self::for_profile(path_rtt, false, false)
    }

    /// Xray / multi-user proxy: larger windows, deferred ACKs enabled on relay.
    pub fn throughput(path_rtt: Arc<PathRttEstimator>) -> Self {
        Self::for_profile(path_rtt, true, false)
    }

    /// Pingtunnel-style: large cwnd, no hot-stream scaling penalty.
    pub fn pingtunnel(path_rtt: Arc<PathRttEstimator>) -> Self {
        Self::for_profile(path_rtt, true, true)
    }

    fn for_profile(
        path_rtt: Arc<PathRttEstimator>,
        throughput_mode: bool,
        pingtunnel_mode: bool,
    ) -> Self {
        let timers = path_rtt.timer_set();
        let (initial_cwnd, max_cwnd, min_cwnd) = if pingtunnel_mode {
            (
                crate::config::PINGTUNNEL_INITIAL_CWND,
                crate::config::PINGTUNNEL_MAX_CWND,
                crate::config::PINGTUNNEL_MIN_CWND,
            )
        } else if throughput_mode {
            (
                crate::config::THROUGHPUT_INITIAL_CWND,
                crate::config::THROUGHPUT_MAX_CWND,
                crate::config::THROUGHPUT_MIN_CWND,
            )
        } else {
            (
                crate::config::RESTRICTED_INITIAL_CWND,
                crate::config::RESTRICTED_MAX_CWND,
                crate::config::RESTRICTED_MIN_CWND,
            )
        };
        Self {
            initial_cwnd,
            max_cwnd,
            min_cwnd,
            max_batch: crate::config::RESTRICTED_MAX_BATCH,
            rtt_timeout: timers.rtt_timeout_floor,
            max_retries: 12,
            max_pending_per_stream: crate::config::MAX_PENDING_PER_STREAM,
            path_rtt,
            throughput_mode,
            disable_cwnd_scaling: pingtunnel_mode,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StreamTimingStats {
    pub stream_id: u32,
    pub rtt_ms: u64,
    pub rto_ms: u64,
    pub inflight: usize,
}

/// Per-stream send cap: split pump budget across active streams; boost deep queues (video).
fn adaptive_per_stream_cap(stream_queue_len: usize, num_streams: usize, max_send: usize) -> usize {
    let share = (max_send / num_streams.max(1)).clamp(
        crate::config::MAX_PACKETS_PER_STREAM_MIN,
        crate::config::MAX_PACKETS_PER_STREAM_MAX,
    );
    if stream_queue_len > 200 {
        share.max(crate::config::MAX_PACKETS_PER_STREAM_MAX)
    } else if stream_queue_len > 64 {
        share.max(crate::config::MAX_PACKETS_PER_STREAM_MAX * 3 / 4)
    } else {
        share
    }
}

fn fair_schedule_send_batch(
    queue: VecDeque<OutboundPacket>,
    max_send: usize,
    closed_streams: &DashMap<u32, bool>,
    congestion: &DashMap<u32, CongestionControl>,
    pending_per_stream: &DashMap<u32, usize>,
    handshake_pending: &DashMap<u32, ()>,
    hot_streams_hint: usize,
    disable_cwnd_scaling: bool,
) -> (Vec<OutboundPacket>, VecDeque<OutboundPacket>, usize) {
    let mut by_stream: HashMap<u32, VecDeque<OutboundPacket>> = HashMap::new();
    for pkt in queue {
        by_stream.entry(pkt.stream_id).or_default().push_back(pkt);
    }

    let mut stream_ids: Vec<u32> = by_stream.keys().copied().collect();
    stream_ids.sort_unstable();
    static RR_OFFSET: AtomicUsize = AtomicUsize::new(0);
    let offset = if stream_ids.is_empty() {
        0
    } else {
        RR_OFFSET.fetch_add(1, Ordering::Relaxed) % stream_ids.len()
    };
    stream_ids.rotate_left(offset);

    let queue_ids: HashSet<u32> = stream_ids.iter().copied().collect();
    let hot_streams = count_hot_streams(
        congestion,
        pending_per_stream,
        &queue_ids,
        handshake_pending,
    )
    .max(hot_streams_hint)
    .max(1);

    let num_streams = stream_ids.len().max(1);
    let mut send_batch = Vec::with_capacity(max_send.min(64));
    let mut sent_per_stream: HashMap<u32, usize> = HashMap::new();
    let mut total_stuck = 0usize;

    while send_batch.len() < max_send {
        let mut progressed = false;
        for stream_id in &stream_ids {
            if send_batch.len() >= max_send {
                break;
            }
            let Some(stream_q) = by_stream.get_mut(stream_id) else {
                continue;
            };
            if stream_q.is_empty() {
                continue;
            }
            let cap = adaptive_per_stream_cap(stream_q.len(), num_streams, max_send);
            if *sent_per_stream.get(stream_id).unwrap_or(&0) >= cap {
                continue;
            }

            let bulk_exempt = is_bulk_stream(*stream_id, congestion, pending_per_stream);
            let mut deferred = VecDeque::new();
            let mut selected = None;
            while let Some(pkt) = stream_q.pop_front() {
                if closed_streams.contains_key(stream_id) {
                    continue;
                }
                let can_send = if handshake_pending.contains_key(stream_id) {
                    true
                } else {
                    congestion
                        .get(stream_id)
                        .map(|c| {
                            if disable_cwnd_scaling {
                                c.can_send()
                            } else {
                                c.can_send_scaled(hot_streams, bulk_exempt)
                            }
                        })
                        .unwrap_or(true)
                };
                if can_send {
                    selected = Some(pkt);
                    break;
                }
                deferred.push_back(pkt);
                total_stuck += 1;
            }
            while let Some(pkt) = deferred.pop_front() {
                stream_q.push_back(pkt);
            }

            if let Some(pkt) = selected {
                send_batch.push(pkt);
                *sent_per_stream.entry(*stream_id).or_insert(0) += 1;
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    let mut remaining = VecDeque::new();
    for stream_id in stream_ids {
        if let Some(q) = by_stream.remove(&stream_id) {
            remaining.extend(q);
        }
    }

    (send_batch, remaining, total_stuck)
}

/// Drain high-priority lane first, then bulk, each with fair scheduling.
fn schedule_priority_lanes(
    hi_queue: VecDeque<OutboundPacket>,
    lo_queue: VecDeque<OutboundPacket>,
    max_send: usize,
    closed_streams: &DashMap<u32, bool>,
    congestion: &DashMap<u32, CongestionControl>,
    pending_per_stream: &DashMap<u32, usize>,
    handshake_pending: &DashMap<u32, ()>,
    disable_cwnd_scaling: bool,
) -> (
    Vec<OutboundPacket>,
    VecDeque<OutboundPacket>,
    VecDeque<OutboundPacket>,
    usize,
) {
    let mut queue_ids = HashSet::new();
    for pkt in hi_queue.iter().chain(lo_queue.iter()) {
        queue_ids.insert(pkt.stream_id);
    }
    let hot_streams = count_hot_streams(
        congestion,
        pending_per_stream,
        &queue_ids,
        handshake_pending,
    );
    let (mut batch, hi_rem, stuck_hi) = fair_schedule_send_batch(
        hi_queue,
        max_send,
        closed_streams,
        congestion,
        pending_per_stream,
        handshake_pending,
        hot_streams,
        disable_cwnd_scaling,
    );
    let remaining_budget = max_send.saturating_sub(batch.len());
    let (batch_lo, lo_rem, stuck_lo) = if remaining_budget > 0 && !lo_queue.is_empty() {
        fair_schedule_send_batch(
            lo_queue,
            remaining_budget,
            closed_streams,
            congestion,
            pending_per_stream,
            handshake_pending,
            hot_streams,
            disable_cwnd_scaling,
        )
    } else {
        (Vec::new(), lo_queue, 0)
    };
    batch.extend(batch_lo);
    (batch, hi_rem, lo_rem, stuck_hi + stuck_lo)
}

impl SenderEngine {
    pub fn new(
        socket: Arc<IcmpSocket>,
        config: SenderConfig,
        path_config: SharedPathConfig,
    ) -> Self {
        // Unbounded channel: producers never block.
        let (tx, mut rx) = mpsc::unbounded_channel::<OutboundPacket>();

        let inflight: Arc<DashMap<(u32, u32), PacketInfo>> = Arc::new(DashMap::new());
        let congestion: Arc<DashMap<u32, CongestionControl>> = Arc::new(DashMap::new());
        let retransmit_queue: Arc<DashMap<u32, RetransmissionQueue>> = Arc::new(DashMap::new());
        let pending_count = Arc::new(AtomicUsize::new(0));
        let pending_per_stream: Arc<DashMap<u32, usize>> = Arc::new(DashMap::new());
        let closed_streams: Arc<DashMap<u32, bool>> = Arc::new(DashMap::new());
        let last_client_icmp: Arc<DashMap<(std::net::SocketAddr, u32), (u16, u16)>> =
            Arc::new(DashMap::new());
        let connect_icmp: Arc<DashMap<(std::net::SocketAddr, u32), (u16, u16)>> =
            Arc::new(DashMap::new());
        let next_server_icmp_seq: Arc<DashMap<(std::net::SocketAddr, u32), u16>> =
            Arc::new(DashMap::new());
        let handshake_pending: Arc<DashMap<u32, ()>> = Arc::new(DashMap::new());
        let state_lock = Arc::new(AsyncMutex::new(()));

        // ============================
        // RETRANSMISSION + ACK TASK
        // ============================
        let initial_cwnd = config.initial_cwnd;
        let max_cwnd = config.max_cwnd;
        let min_cwnd = config.min_cwnd;
        let max_retries = config.max_retries;
        let path_rtt_retransmit = config.path_rtt.clone();
        let cc_profile = (initial_cwnd, max_cwnd, min_cwnd);
        let disable_cwnd_scaling = Arc::new(AtomicBool::new(config.disable_cwnd_scaling));
        let bulk_pump_tx: Arc<DashMap<u32, mpsc::UnboundedSender<OutboundPacket>>> =
            Arc::new(DashMap::new());

        {
            let inflight = inflight.clone();
            let congestion = congestion.clone();
            let retransmit_queue = retransmit_queue.clone();
            let mut ack = AckManager::new(config.rtt_timeout);
            let socket = socket.clone();
            let path_rtt = path_rtt_retransmit.clone();
            let state_lock_retransmit = state_lock.clone();
            let last_client_icmp_retransmit = last_client_icmp.clone();
            let connect_icmp_retransmit = connect_icmp.clone();

            tokio::spawn(async move {
                let mut ticker =
                    tokio::time::interval(Duration::from_millis(crate::config::ACK_TICKER_MS));
                let mut retransmit_ticker = tokio::time::interval(Duration::from_millis(
                    crate::config::RETRANSMIT_TICKER_MS,
                ));

                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            let ack_timeout = path_rtt.effective_ack_timeout();
                            let _g = state_lock_retransmit.lock().await;
                            let timed_out = ack.tick_with_timeout(&inflight, ack_timeout);
                            if !timed_out.is_empty() {
                                for (stream_id, seq) in timed_out {
                                    let still_in_rq = retransmit_queue
                                        .get(&stream_id)
                                        .map(|rq| rq.inflight.contains_key(&(stream_id, seq)))
                                        .unwrap_or(false);
                                    if !still_in_rq
                                        && inflight.remove(&(stream_id, seq)).is_some()
                                    {
                                        if let Some(mut cong) = congestion.get_mut(&stream_id) {
                                            cong.on_abandon();
                                        }
                                    }
                                }
                            }
                        }

                        _ = retransmit_ticker.tick() => {
                            let (mut to_retransmit_vec, empty_stream_ids, had_loss) = {
                                let _g = state_lock_retransmit.lock().await;
                                let stream_ids: Vec<u32> =
                                    retransmit_queue.iter().map(|e| *e.key()).collect();
                                let mut to_retransmit_vec = Vec::new();
                                let mut empty_stream_ids: Vec<u32> = Vec::new();
                                let mut had_loss = false;
                                for stream_id in stream_ids {
                                    let Some(mut rq) = retransmit_queue.get_mut(&stream_id) else {
                                        continue;
                                    };
                                    if let Some(mut cong) = congestion.get_mut(&stream_id) {
                                        let (to_retransmit, abandoned) =
                                            rq.check_timeouts(cong.value_mut());
                                        for key in abandoned {
                                            inflight.remove(&key);
                                        }
                                        if !to_retransmit.is_empty() {
                                            had_loss = true;
                                        }
                                        to_retransmit_vec.extend(to_retransmit);
                                    }
                                    if rq.is_fully_idle() {
                                        empty_stream_ids.push(stream_id);
                                    }
                                }
                                if !empty_stream_ids.is_empty() {
                                    for sid in &empty_stream_ids {
                                        retransmit_queue.remove(sid);
                                        congestion.remove(sid);
                                    }
                                }
                                (to_retransmit_vec, empty_stream_ids, had_loss)
                            };
                            let _ = empty_stream_ids;

                            if had_loss {
                                path_rtt.record_rto_event();
                            }

                            to_retransmit_vec.sort_by_key(|pkt| {
                                if pkt.seq == crate::config::SEQ_CONNECT {
                                    0
                                } else {
                                    1
                                }
                            });

                            for pkt in to_retransmit_vec {
                                // Client CONNECT retries reuse the original ICMP headers.
                                // Server CONNECTED retries mirror the client's latest packet
                                // so NAT/conntrack matches the most recent echo request.
                                let (icmp_id, icmp_seq) = if pkt.icmp_type
                                    == crate::config::ICMP_TUNNEL_REPLY
                                    && pkt.seq == crate::config::SEQ_CONNECTED
                                {
                                    connect_icmp_retransmit
                                        .get(&(pkt.dst, pkt.stream_id))
                                        .map(|e| *e)
                                        .or_else(|| {
                                            last_client_icmp_retransmit
                                                .get(&(pkt.dst, pkt.stream_id))
                                                .map(|e| *e)
                                        })
                                        .unwrap_or((pkt.icmp_id, pkt.icmp_seq))
                                } else {
                                    (pkt.icmp_id, pkt.icmp_seq)
                                };
                                let icmp =
                                    build_icmp_outbound(pkt.icmp_type, icmp_id, icmp_seq, &pkt.data);
                                let is_handshake = (pkt.icmp_type
                                    == crate::config::ICMP_TUNNEL_REQUEST
                                    && pkt.seq == crate::config::SEQ_CONNECT)
                                    || (pkt.icmp_type == crate::config::ICMP_TUNNEL_REPLY
                                        && pkt.seq == crate::config::SEQ_CONNECTED);
                                if is_handshake {
                                    let socket = socket.clone();
                                    let dst = pkt.dst;
                                    tokio::spawn(async move {
                                        if let Err(e) = socket.send_to(&icmp, dst).await {
                                            tracing::warn!(?e, "handshake retransmit failed");
                                        }
                                    });
                                } else {
                                    match socket.send_to(&icmp, pkt.dst).await {
                                        Ok(_) => {
                                            tracing::debug!(
                                                stream_id = pkt.stream_id,
                                                seq = pkt.seq,
                                                icmp_id,
                                                icmp_seq,
                                                size = pkt.data.len(),
                                                retransmits = pkt.retransmits,
                                                dst = %pkt.dst,
                                                "sender retransmit"
                                            );
                                        }
                                        Err(e) => {
                                            tracing::warn!(
                                                stream_id = pkt.stream_id,
                                                seq = pkt.seq,
                                                dst = %pkt.dst,
                                                ?e,
                                                "sender retransmit failed"
                                            );
                                        }
                                    }
                                }
                                {
                                    let _g = state_lock_retransmit.lock().await;
                                    inflight.insert((pkt.stream_id, pkt.seq), PacketInfo::new());
                                }
                            }
                        }
                    }
                }
            });
        }

        // ============================
        // SENDER TASK (unbounded queue)
        // ============================
        {
            let inflight = inflight.clone();
            let socket = socket.clone();
            let congestion = congestion.clone();
            let retransmit_queue = retransmit_queue.clone();
            let pending_count = pending_count.clone();
            let pending_per_stream = pending_per_stream.clone();
            let closed_streams = closed_streams.clone();
            let max_batch = config.max_batch;
            let path_rtt_pump = config.path_rtt.clone();
            let cc_profile_spawn = cc_profile;
            let max_retries_spawn = max_retries;
            let path_config_pump = path_config.clone();
            let handshake_pending_pump = handshake_pending.clone();
            let disable_cwnd_scaling_pump = disable_cwnd_scaling.clone();
            let state_lock_pump = state_lock.clone();

            tokio::spawn(async move {
                let mut send_batch = Vec::with_capacity(64);

                loop {
                    match rx.recv().await {
                        Some(pkt) => {
                            pending_count.fetch_sub(1, Ordering::Relaxed);
                            let mut remove_stream_entry = false;
                            if let Some(mut count) = pending_per_stream.get_mut(&pkt.stream_id) {
                                if *count > 1 {
                                    *count -= 1;
                                } else {
                                    remove_stream_entry = true;
                                }
                            }
                            if remove_stream_entry {
                                pending_per_stream.remove(&pkt.stream_id);
                            }
                            let mut hi_queue: VecDeque<OutboundPacket> = VecDeque::new();
                            let mut lo_queue: VecDeque<OutboundPacket> = VecDeque::new();
                            if pkt.high_priority {
                                hi_queue.push_back(pkt);
                            } else {
                                lo_queue.push_back(pkt);
                            }
                            while let Ok(pkt) = rx.try_recv() {
                                pending_count.fetch_sub(1, Ordering::Relaxed);
                                let mut remove_stream_entry = false;
                                if let Some(mut count) = pending_per_stream.get_mut(&pkt.stream_id)
                                {
                                    if *count > 1 {
                                        *count -= 1;
                                    } else {
                                        remove_stream_entry = true;
                                    }
                                }
                                if remove_stream_entry {
                                    pending_per_stream.remove(&pkt.stream_id);
                                }
                                if pkt.high_priority {
                                    hi_queue.push_back(pkt);
                                } else {
                                    lo_queue.push_back(pkt);
                                }
                            }

                            let max_send = max_batch * crate::config::SEND_BATCH_MULTIPLIER;
                            tracing::trace!(
                                hi_queue = hi_queue.len(),
                                lo_queue = lo_queue.len(),
                                inflight = inflight.len(),
                                retransmit_streams = retransmit_queue.len(),
                                congestion_streams = congestion.len(),
                                "sender pump"
                            );

                            let timers = path_rtt_pump.timer_set();
                            let seed_rto = path_rtt_pump.suggested_seed_rto();

                            while !hi_queue.is_empty() || !lo_queue.is_empty() {
                                let no_scale = disable_cwnd_scaling_pump.load(Ordering::Relaxed)
                                    || path_config_pump
                                        .read()
                                        .map(|c| c.disable_hot_stream_cwnd_scale)
                                        .unwrap_or(false);
                                let (batch, hi_rem, lo_rem, total_stuck) = schedule_priority_lanes(
                                    hi_queue,
                                    lo_queue,
                                    max_send,
                                    &closed_streams,
                                    &congestion,
                                    &pending_per_stream,
                                    &handshake_pending_pump,
                                    no_scale,
                                );
                                hi_queue = hi_rem;
                                lo_queue = lo_rem;
                                send_batch = batch;

                                if send_batch.is_empty() {
                                    tracing::debug!(
                                        hi_remaining = hi_queue.len(),
                                        lo_remaining = lo_queue.len(),
                                        inflight_count = inflight.len(),
                                        stuck_streams = total_stuck,
                                        "sender pump: all packets blocked by congestion"
                                    );
                                    let backoff_ms = path_rtt_pump.path_rtt_ms() / 16;
                                    tokio::time::sleep(
                                        Duration::from_millis(backoff_ms)
                                            .min(Duration::from_millis(2))
                                            .max(Duration::from_micros(100)),
                                    )
                                    .await;
                                    continue;
                                }

                                let mut prepared = Vec::new();
                                {
                                    let _g = state_lock_pump.lock().await;
                                    for pkt in send_batch.drain(..) {
                                        if closed_streams.contains_key(&pkt.stream_id) {
                                            continue;
                                        }

                                        let inflight_pkt: InFlightPacket = pkt.clone().into();
                                        {
                                            let mut rq = retransmit_queue
                                                .entry(pkt.stream_id)
                                                .or_insert_with(|| {
                                                    RetransmissionQueue::with_timers(
                                                        max_retries_spawn,
                                                        timers,
                                                    )
                                                });
                                            rq.seed_from_path(seed_rto);
                                            rq.on_send_full(inflight_pkt);
                                        }

                                        congestion
                                            .entry(pkt.stream_id)
                                            .or_insert_with(|| {
                                                let profile = path_config_pump
                                                    .read()
                                                    .map(|c| c.cwnd_tuple())
                                                    .unwrap_or(cc_profile_spawn);
                                                CongestionControl::with_profile(
                                                    profile.0, profile.1, profile.2,
                                                )
                                            })
                                            .on_send();

                                        inflight
                                            .insert((pkt.stream_id, pkt.seq), PacketInfo::new());
                                        prepared.push(pkt);
                                    }
                                }

                                for chunk in prepared.chunks(crate::config::ICMP_SEND_IO_BATCH) {
                                    for pkt in chunk {
                                        let icmp = build_icmp_outbound(
                                            pkt.icmp_type,
                                            pkt.icmp_id,
                                            pkt.icmp_seq,
                                            &pkt.data,
                                        );
                                        if let Err(e) = socket.send_to(&icmp, pkt.dst).await {
                                            tracing::warn!(
                                                stream_id = pkt.stream_id,
                                                seq = pkt.seq,
                                                dst = %pkt.dst,
                                                ?e,
                                                "icmp send failed"
                                            );
                                        } else {
                                            tracing::trace!(
                                                icmp_type = icmp[0],
                                                stream_id = pkt.stream_id,
                                                seq = pkt.seq,
                                                icmp_id = pkt.icmp_id,
                                                icmp_seq = pkt.icmp_seq,
                                                size = pkt.data.len(),
                                                dst = %pkt.dst,
                                                "icmp sent"
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        None => {
                            // Channel closed; exit.
                            break;
                        }
                    }
                }
            });
        }

        Self {
            tx,
            socket: socket.clone(),
            inflight: inflight.clone(),
            congestion: congestion.clone(),
            retransmit_queue: retransmit_queue.clone(),
            pending_count: pending_count.clone(),
            pending_per_stream: pending_per_stream.clone(),
            max_pending_per_stream: config.max_pending_per_stream,
            closed_streams: closed_streams.clone(),
            last_client_icmp: last_client_icmp.clone(),
            connect_icmp: connect_icmp.clone(),
            next_server_icmp_seq: next_server_icmp_seq.clone(),
            path_rtt: config.path_rtt.clone(),
            handshake_pending: handshake_pending.clone(),
            max_retries,
            cc_profile,
            path_config: path_config.clone(),
            disable_cwnd_scaling,
            bulk_pump_tx,
            state_lock,
        }
    }

    fn ensure_bulk_pump(&self, stream_id: u32) {
        use dashmap::mapref::entry::Entry;

        if self.bulk_pump_tx.contains_key(&stream_id) {
            return;
        }

        let (tx, mut rx) = mpsc::unbounded_channel();
        match self.bulk_pump_tx.entry(stream_id) {
            Entry::Occupied(_) => return,
            Entry::Vacant(entry) => {
                entry.insert(tx);
            }
        }

        let inflight = self.inflight.clone();
        let socket = self.socket.clone();
        let congestion = self.congestion.clone();
        let retransmit_queue = self.retransmit_queue.clone();
        let pending_count = self.pending_count.clone();
        let pending_per_stream = self.pending_per_stream.clone();
        let closed_streams = self.closed_streams.clone();
        let path_rtt = self.path_rtt.clone();
        let cc_profile = self.cc_profile;
        let max_retries = self.max_retries;
        let path_config = self.path_config.clone();
        let disable_cwnd_scaling = self.disable_cwnd_scaling.clone();
        let bulk_pump_tx = self.bulk_pump_tx.clone();
        let state_lock_bulk = self.state_lock.clone();
        let max_send = crate::config::RESTRICTED_MAX_BATCH * crate::config::SEND_BATCH_MULTIPLIER;

        tokio::spawn(async move {
            let mut local_queue: VecDeque<OutboundPacket> = VecDeque::new();
            loop {
                if local_queue.is_empty() {
                    match rx.recv().await {
                        Some(pkt) => {
                            pending_count.fetch_sub(1, Ordering::Relaxed);
                            if let Some(mut count) = pending_per_stream.get_mut(&stream_id) {
                                if *count > 1 {
                                    *count -= 1;
                                } else {
                                    pending_per_stream.remove(&stream_id);
                                }
                            }
                            local_queue.push_back(pkt);
                        }
                        None => break,
                    }
                }
                while let Ok(pkt) = rx.try_recv() {
                    pending_count.fetch_sub(1, Ordering::Relaxed);
                    if let Some(mut count) = pending_per_stream.get_mut(&stream_id) {
                        if *count > 1 {
                            *count -= 1;
                        } else {
                            pending_per_stream.remove(&stream_id);
                        }
                    }
                    local_queue.push_back(pkt);
                }

                let timers = path_rtt.timer_set();
                let seed_rto = path_rtt.suggested_seed_rto();
                let no_scale = disable_cwnd_scaling.load(Ordering::Relaxed)
                    || path_config
                        .read()
                        .map(|c| c.disable_hot_stream_cwnd_scale)
                        .unwrap_or(false);

                let mut prepared = Vec::new();
                {
                    let _g = state_lock_bulk.lock().await;
                    while prepared.len() < max_send && !local_queue.is_empty() {
                        let pkt = local_queue.pop_front().unwrap();
                        if closed_streams.contains_key(&stream_id) {
                            continue;
                        }
                        let can_send = congestion
                            .get(&stream_id)
                            .map(|c| {
                                if no_scale {
                                    c.can_send()
                                } else {
                                    c.can_send_scaled(1, true)
                                }
                            })
                            .unwrap_or(true);
                        if !can_send {
                            local_queue.push_front(pkt);
                            break;
                        }

                        let inflight_pkt: InFlightPacket = pkt.clone().into();
                        {
                            let mut rq = retransmit_queue.entry(stream_id).or_insert_with(|| {
                                RetransmissionQueue::with_timers(max_retries, timers)
                            });
                            rq.seed_from_path(seed_rto);
                            rq.on_send_full(inflight_pkt);
                        }
                        congestion
                            .entry(stream_id)
                            .or_insert_with(|| {
                                let profile = path_config
                                    .read()
                                    .map(|c| c.cwnd_tuple())
                                    .unwrap_or(cc_profile);
                                CongestionControl::with_profile(profile.0, profile.1, profile.2)
                            })
                            .on_send();
                        inflight.insert((pkt.stream_id, pkt.seq), PacketInfo::new());
                        prepared.push(pkt);
                    }
                }

                if prepared.is_empty() {
                    if local_queue.is_empty() {
                        continue;
                    }
                    let backoff_ms = path_rtt.path_rtt_ms() / 16;
                    tokio::time::sleep(
                        Duration::from_millis(backoff_ms)
                            .min(Duration::from_millis(2))
                            .max(Duration::from_micros(100)),
                    )
                    .await;
                    continue;
                }

                for chunk in prepared.chunks(crate::config::ICMP_SEND_IO_BATCH) {
                    for pkt in chunk {
                        let icmp = build_icmp_outbound(
                            pkt.icmp_type,
                            pkt.icmp_id,
                            pkt.icmp_seq,
                            &pkt.data,
                        );
                        let _ = socket.send_to(&icmp, pkt.dst).await;
                    }
                }
            }
            bulk_pump_tx.remove(&stream_id);
        });
    }

    pub fn path_config(&self) -> SharedPathConfig {
        self.path_config.clone()
    }

    pub async fn apply_path_config(&self, cfg: &crate::transport::path_config::PathConfig) {
        if let Ok(mut w) = self.path_config.write() {
            *w = cfg.clone();
        }
        self.disable_cwnd_scaling
            .store(cfg.disable_hot_stream_cwnd_scale, Ordering::Relaxed);
        if cfg.path_rtt_seed_ms > 0 {
            self.path_rtt
                .record_rtt_sample(Duration::from_millis(cfg.path_rtt_seed_ms));
        }
        let (_, max_cwnd, min_cwnd) = cfg.cwnd_tuple();
        let stream_ids: Vec<u32> = self.congestion.iter().map(|e| *e.key()).collect();
        let _g = self.state_lock.lock().await;
        for stream_id in stream_ids {
            if let Some(mut entry) = self.congestion.get_mut(&stream_id) {
                entry.clamp_limits(max_cwnd, min_cwnd);
            }
        }
    }

    pub fn path_rtt(&self) -> Arc<PathRttEstimator> {
        self.path_rtt.clone()
    }

    pub fn path_rtt_ms(&self) -> u64 {
        self.path_rtt.path_rtt_ms()
    }

    pub fn path_profile(&self) -> PathProfile {
        self.path_rtt.path_profile()
    }

    /// Disable deferred ACKs and cap cwnd when the path enters Unstable profile.
    pub async fn tighten_for_unstable_path(&self) -> bool {
        let pingtunnel = self.disable_cwnd_scaling.load(Ordering::Relaxed);
        let mut changed = false;
        if let Ok(mut w) = self.path_config.write() {
            changed = if pingtunnel {
                w.soften_for_unstable()
            } else {
                w.tighten_for_unstable()
            };
        }
        if changed {
            let max = if pingtunnel {
                crate::config::BALANCED_MAX_CWND
            } else {
                crate::config::RESTRICTED_MAX_CWND
            };
            let min = if pingtunnel {
                crate::config::BALANCED_MIN_CWND
            } else {
                crate::config::RESTRICTED_MIN_CWND
            };
            let stream_ids: Vec<u32> = self.congestion.iter().map(|e| *e.key()).collect();
            let _g = self.state_lock.lock().await;
            for stream_id in stream_ids {
                if let Some(mut entry) = self.congestion.get_mut(&stream_id) {
                    entry.clamp_limits(max, min);
                }
            }
            if pingtunnel {
                tracing::warn!(
                    "inferatunnel client: unstable path — capped cwnd to {} (piggyback kept)",
                    max
                );
            } else {
                tracing::warn!(
                    "inferatunnel client: unstable path — disabled ACK coalesce, capped cwnd to {}",
                    max
                );
            }
        }
        changed
    }

    /// Record the ICMP (id, seq) from a client's packet for a specific stream.
    pub fn update_client_icmp(
        &self,
        addr: std::net::SocketAddr,
        stream_id: u32,
        icmp_id: u16,
        icmp_seq: u16,
    ) {
        self.last_client_icmp
            .insert((addr, stream_id), (icmp_id, icmp_seq));
        // Do NOT reset next_server_icmp_seq here — duplicate CONNECT retries
        // reuse the same client seq and would collide with an in-flight CONNECTED.
    }

    /// Pin ICMP headers from the first CONNECT (optimistic SOCKS DATA must not overwrite).
    pub fn record_connect_icmp(
        &self,
        addr: std::net::SocketAddr,
        stream_id: u32,
        icmp_id: u16,
        icmp_seq: u16,
    ) {
        self.connect_icmp
            .entry((addr, stream_id))
            .or_insert((icmp_id, icmp_seq));
    }

    /// ICMP (id, seq) for server→client — mirror the client's last packet (pingtunnel model).
    pub fn alloc_server_icmp(&self, addr: std::net::SocketAddr, stream_id: u32) -> (u16, u16) {
        self.icmp_headers_for_stream(addr, stream_id)
    }

    /// ICMP headers for CONNECTED — prefer pinned CONNECT echo (id, seq).
    pub fn alloc_connected_icmp(&self, addr: std::net::SocketAddr, stream_id: u32) -> (u16, u16) {
        if let Some(entry) = self.connect_icmp.get(&(addr, stream_id)) {
            return *entry;
        }
        self.alloc_server_icmp(addr, stream_id)
    }

    /// Remove a stream from the closed-streams set so it can be reused.
    ///
    /// Called on the server when a new CONNECT arrives for a stream ID that
    /// was previously cleaned up (e.g. after a TCP-connect timeout), so the
    /// next CONNECTED / DATA sends are not rejected with "already closed".
    pub fn reopen_stream(&self, stream_id: u32) {
        self.closed_streams.remove(&stream_id);
    }

    fn on_ack_locked(&self, stream_id: u32, seq: u32) {
        let (acked_count, sample) = {
            let Some(mut retransmit) = self.retransmit_queue.get_mut(&stream_id) else {
                return;
            };
            retransmit.on_ack_cumulative(stream_id, seq)
        };
        if acked_count == 0 {
            return;
        }
        if let Some(sample) = sample {
            self.path_rtt.record_rtt_sample(sample);
        }
        let keys: Vec<(u32, u32)> = self
            .inflight
            .iter()
            .filter(|entry| entry.key().0 == stream_id && entry.key().1 <= seq)
            .map(|entry| *entry.key())
            .collect();
        for key in keys {
            self.inflight.remove(&key);
        }
        if let Some(mut congestion) = self.congestion.get_mut(&stream_id) {
            for _ in 0..acked_count {
                congestion.on_ack();
            }
        }
    }

    pub async fn on_ack(&self, stream_id: u32, seq: u32) {
        let _g = self.state_lock.lock().await;
        self.on_ack_locked(stream_id, seq);
    }

    /// CONNECTED arrived — clear handshake CONNECT from inflight without a wire ACK.
    pub async fn complete_handshake(&self, stream_id: u32) {
        let _g = self.state_lock.lock().await;
        self.handshake_pending.remove(&stream_id);
        if let Some(mut rq) = self.retransmit_queue.get_mut(&stream_id) {
            let _ = rq.on_ack(stream_id, crate::config::SEQ_CONNECT);
        }
        self.inflight
            .remove(&(stream_id, crate::config::SEQ_CONNECT));
    }

    pub fn handshake_pending_count(&self) -> usize {
        self.handshake_pending.len()
    }

    /// Send CONNECT immediately (bypass sender queue) and track for CONNECTED completion.
    pub async fn send_handshake_immediate(&self, pkt: OutboundPacket) -> Result<()> {
        if self.closed_streams.contains_key(&pkt.stream_id) {
            return Err(anyhow!("stream {} is already closed", pkt.stream_id));
        }

        let wire = {
            let _g = self.state_lock.lock().await;
            self.handshake_pending.insert(pkt.stream_id, ());

            let timers = self.path_rtt.timer_set();
            let seed_rto = self.path_rtt.suggested_seed_rto();
            let inflight_pkt: InFlightPacket = pkt.clone().into();
            {
                let mut rq = self
                    .retransmit_queue
                    .entry(pkt.stream_id)
                    .or_insert_with(|| RetransmissionQueue::with_timers(self.max_retries, timers));
                rq.seed_from_path(seed_rto);
                rq.on_send_full(inflight_pkt);
            }

            self.inflight
                .insert((pkt.stream_id, pkt.seq), PacketInfo::new());

            build_icmp_outbound(pkt.icmp_type, pkt.icmp_id, pkt.icmp_seq, &pkt.data)
        };

        self.socket.send_to(&wire, pkt.dst).await?;
        tracing::trace!(
            stream_id = pkt.stream_id,
            seq = pkt.seq,
            icmp_id = pkt.icmp_id,
            icmp_seq = pkt.icmp_seq,
            size = pkt.data.len(),
            dst = %pkt.dst,
            "connect handshake sent immediately"
        );
        Ok(())
    }

    pub fn pending_queue_len(&self) -> usize {
        self.pending_count.load(Ordering::Relaxed)
    }

    pub fn inflight_len(&self) -> usize {
        self.inflight.len()
    }

    pub fn retransmit_streams(&self) -> usize {
        self.retransmit_queue.len()
    }

    pub fn congestion_streams(&self) -> usize {
        self.congestion.len()
    }

    pub fn throughput_stats(&self) -> ThroughputStats {
        let mut global_inflight = 0usize;
        let mut hot_streams = 0usize;
        let mut max_stream_cwnd = 0usize;
        let mut max_stream_inflight = 0usize;
        for entry in self.congestion.iter() {
            let stream_id = *entry.key();
            if self.handshake_pending.contains_key(&stream_id) {
                continue;
            }
            let c = entry.value();
            global_inflight += c.in_flight;
            if c.in_flight > 0 {
                hot_streams += 1;
            }
            max_stream_cwnd = max_stream_cwnd.max(c.cwnd);
            max_stream_inflight = max_stream_inflight.max(c.in_flight);
        }
        ThroughputStats {
            global_inflight,
            hot_streams,
            max_stream_cwnd,
            max_stream_inflight,
        }
    }

    pub fn retransmit_keys(&self) -> Vec<u32> {
        self.retransmit_queue.iter().map(|e| *e.key()).collect()
    }

    pub fn congestion_keys(&self) -> Vec<u32> {
        self.congestion.iter().map(|e| *e.key()).collect()
    }

    pub fn stream_timing_stats(&self) -> Vec<StreamTimingStats> {
        self.retransmit_queue
            .iter()
            .map(|entry| {
                let stream_id = *entry.key();
                let (rtt_ms, rto_ms) = entry.value().timing_stats();
                StreamTimingStats {
                    stream_id,
                    rtt_ms,
                    rto_ms,
                    inflight: entry.value().inflight_count(),
                }
            })
            .collect()
    }

    pub fn stream_rto(&self, stream_id: u32) -> Duration {
        self.retransmit_queue
            .get(&stream_id)
            .map(|q| Duration::from_millis(q.timing_stats().1))
            .unwrap_or(self.path_rtt.timer_set().initial_rto)
    }

    pub async fn on_nack(&self, stream_id: u32, seq: u32) {
        let maybe_pkt = {
            let _g = self.state_lock.lock().await;
            let timers = self.path_rtt.timer_set();
            let mut retransmit = self
                .retransmit_queue
                .entry(stream_id)
                .or_insert_with(|| RetransmissionQueue::with_timers(self.max_retries, timers));
            if let Some(mut pkt) = retransmit.on_nack(stream_id, seq) {
                pkt.sent_at = Instant::now();
                retransmit
                    .inflight
                    .insert((pkt.stream_id, pkt.seq), pkt.clone());
                self.inflight
                    .insert((pkt.stream_id, pkt.seq), PacketInfo::new());
                Some(pkt)
            } else {
                None
            }
        };
        if let Some(pkt) = maybe_pkt {
            let icmp = build_icmp_outbound(pkt.icmp_type, pkt.icmp_id, pkt.icmp_seq, &pkt.data);
            let _ = self.socket.send_to(&icmp, pkt.dst).await;
        }
    }

    /// ICMP (id, seq) to use when sending server→client for this stream.
    pub fn icmp_headers_for_stream(
        &self,
        addr: std::net::SocketAddr,
        stream_id: u32,
    ) -> (u16, u16) {
        self.last_client_icmp
            .get(&(addr, stream_id))
            .map(|e| *e)
            .unwrap_or((crate::config::ICMP_TUNNEL_ID, 0))
    }

    /// Synchronous, non-blocking send (unbounded channel).
    pub fn send(&self, pkt: OutboundPacket) -> Result<()> {
        if self.closed_streams.contains_key(&pkt.stream_id) {
            return Err(anyhow!("stream {} is already closed", pkt.stream_id));
        }

        let stream_id = pkt.stream_id;
        {
            let mut pending_entry = self.pending_per_stream.entry(stream_id).or_insert(0);
            if *pending_entry >= self.max_pending_per_stream {
                return Err(anyhow!(
                    "stream {} exceeded pending packet limit ({})",
                    stream_id,
                    self.max_pending_per_stream
                ));
            }
            *pending_entry += 1;
        }

        tracing::debug!(
            stream_id,
            seq = pkt.seq,
            dst = %pkt.dst,
            size = pkt.data.len(),
            "sender queue packet"
        );

        let use_bulk_pump = !pkt.high_priority
            && (is_bulk_stream(stream_id, &self.congestion, &self.pending_per_stream) || {
                self.pending_per_stream
                    .get(&stream_id)
                    .map(|p| *p >= crate::config::BULK_STREAM_CWND_EXEMPT_THRESHOLD)
                    .unwrap_or(false)
            });

        let res = if use_bulk_pump {
            self.ensure_bulk_pump(stream_id);
            self.bulk_pump_tx
                .get(&stream_id)
                .ok_or_else(|| anyhow!("bulk pump missing for stream {}", stream_id))?
                .send(pkt)
        } else {
            self.tx.send(pkt)
        };
        if res.is_ok() {
            self.pending_count.fetch_add(1, Ordering::Relaxed);
        } else if let Some(mut count) = self.pending_per_stream.get_mut(&stream_id) {
            if *count > 0 {
                *count -= 1;
            }
            tracing::error!(stream_id, "sender failed to queue packet");
        }
        res.map_err(|e| anyhow!(e.to_string()))
    }

    pub fn try_send(
        &self,
        pkt: OutboundPacket,
    ) -> Result<(), mpsc::error::TrySendError<OutboundPacket>> {
        let res = self.tx.send(pkt);
        if res.is_ok() {
            self.pending_count.fetch_add(1, Ordering::Relaxed);
        }
        res.map_err(|e| mpsc::error::TrySendError::Closed(e.0))
    }

    /// Remove all inflight state for a stream to stop retransmissions.
    /// Marks the stream as closed FIRST so the sender task skips any
    /// in-flight packets already in the channel, closing the race window.
    pub async fn cleanup_stream(&self, stream_id: u32) {
        let _g = self.state_lock.lock().await;
        self.handshake_pending.remove(&stream_id);
        self.closed_streams.insert(stream_id, true);
        let keys: Vec<(u32, u32)> = self
            .inflight
            .iter()
            .filter(|entry| entry.key().0 == stream_id)
            .map(|entry| *entry.key())
            .collect();
        for k in keys {
            self.inflight.remove(&k);
        }
        self.retransmit_queue.remove(&stream_id);
        self.congestion.remove(&stream_id);
        self.pending_per_stream.remove(&stream_id);
        self.bulk_pump_tx.remove(&stream_id);

        // Remove per-stream ICMP tracking entries to prevent unbounded map growth.
        let icmp_keys: Vec<(std::net::SocketAddr, u32)> = self
            .last_client_icmp
            .iter()
            .filter(|e| e.key().1 == stream_id)
            .map(|e| *e.key())
            .collect();
        for k in icmp_keys {
            self.last_client_icmp.remove(&k);
            self.connect_icmp.remove(&k);
            self.next_server_icmp_seq.remove(&k);
        }
    }
}
