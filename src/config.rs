use std::time::Duration;

// ICMP packets are limited! Don't exceed ~1500 bytes
pub const MAX_PACKET_SIZE: usize = 1500; // Back to normal size
pub const ICMP_HEADER_SIZE: usize = 8;
pub const TUNNEL_HEADER_SIZE: usize = 24;

pub const MAX_PAYLOAD_SIZE: usize = MAX_PACKET_SIZE - ICMP_HEADER_SIZE - TUNNEL_HEADER_SIZE; // ~1468 bytes

/// Max application bytes per DATA frame (before 15-byte frame header + encryption).
pub const MAX_ICMP_CHUNK_PLAINTEXT: usize = 888;

/// Hard cap on encrypted bytes inside ICMP (nonce + ciphertext + tag + INFR + padding).
pub const MAX_ENCRYPTED_ICMP_WIRE: usize = 1050;

/// Reserved stream id for path-level probe/config (never used by SOCKS).
pub const PATH_CONTROL_STREAM_ID: u32 = 0;
/// IPv4 header size for MTU ↔ ICMP wire conversion.
pub const IPV4_HEADER_SIZE: usize = 20;
/// Active startup probe total timeout (MTU ramp + commit).
pub const PATH_PROBE_TIMEOUT_MS: u64 = 30_000;
/// Linear MTU ramp: minimum IP datagram size to test.
pub const PATH_PROBE_MIN_MTU: u16 = 576;
/// Linear MTU ramp: maximum IP datagram size to test.
pub const PATH_PROBE_MAX_MTU: u16 = 1500;
/// Linear MTU ramp: bytes to add per successful step.
pub const PATH_PROBE_MTU_STEP: u16 = 8;
/// Safety margin subtracted from probed MTU before DATA traffic (one step).
pub const PATH_PROBE_MTU_MARGIN: u16 = PATH_PROBE_MTU_STEP;
/// RTT threshold for low-latency cwnd profile during probe result.
pub const PATH_PROBE_LOSS_THRESHOLD_PCT: u32 = 5;
/// Probes per MTU step during ramp.
pub const PATH_PROBE_SAMPLES: u32 = 3;
/// Minimum successful probes required per MTU step.
pub const PATH_PROBE_MIN_SUCCESSES: u32 = 2;
/// Max large-packet transfer time vs baseline (median ratio).
pub const PATH_PROBE_MAX_LATENCY_RATIO: f64 = 2.5;
/// Hard cap on large-packet transfer time (milliseconds).
pub const PATH_PROBE_BULK_ABSOLUTE_MS: u64 = 2000;
/// Extra bulk validation probes at final candidate MTU.
pub const PATH_PROBE_BULK_VALIDATE_SAMPLES: u32 = 5;
/// Enable deferred ACKs on auto profile only below this bulk/baseline ratio.
pub const PATH_PROBE_COALESCE_RATIO: f64 = 2.0;
/// Use restricted cwnd when bulk/baseline ratio exceeds this.
pub const PATH_PROBE_RESTRICTED_CWND_RATIO: f64 = 2.0;
/// Subtract extra MTU margin when ratio exceeds this.
pub const PATH_PROBE_DYNAMIC_MARGIN_RATIO: f64 = 1.5;
/// Minimum chunk size the probe may negotiate.
pub const PATH_PROBE_MIN_CHUNK: usize = 400;

pub const BATCH_SIZE: usize = 64;
pub const SEND_INTERVAL_MICROS: u64 = 100;

// Match pingtunnel: client→server uses echo request (8), server→client uses
// echo reply (0).  With icmp_echo_ignore_all=0 (default in many pods), the
// kernel auto-answers incoming echo *requests* and userspace never sees them;
// echo *replies* are delivered to the raw ICMP socket.
pub const ICMP_TUNNEL_REQUEST: u8 = 8;
pub const ICMP_TUNNEL_REPLY: u8 = 0;
pub const ICMP_TUNNEL_MAGIC: [u8; 4] = *b"INFR";
/// Fixed ICMP echo identifier for all client→server packets.
/// Using one id (like pingtunnel) avoids NAT/k8s collapsing per-stream ids into
/// conflicting mappings; streams are multiplexed in the frame header instead.
pub const ICMP_TUNNEL_ID: u16 = 0x4946; // "IF" in ASCII

/// Frame sequence for CONNECT; CONNECTED also uses 1; DATA starts at 2.
pub const SEQ_CONNECT: u32 = 1;
pub const SEQ_CONNECTED: u32 = 1;
pub const SEQ_DATA_START: u32 = 2;

/// Tunables for high concurrency (1000+ parallel SOCKS streams).
pub const MAX_PENDING_PER_STREAM: usize = 4096;
pub const SOCKS_CHANNEL_SIZE: usize = 256;
/// Max wait for CONNECTED after CONNECT (pingtunnel-style apps open many parallel TCPs).
pub const CONNECT_TIMEOUT_SECS: u64 = 60;
/// Max simultaneous SOCKS→tunnel handshakes (Instagram/Telegram page loads).
pub const MAX_PENDING_CONNECTS: usize = 4096;
/// Max wait for a connect admission slot before failing SOCKS (queue, do not reject early).
pub const CONNECT_ADMISSION_TIMEOUT_SECS: u64 = 300;
/// Server-side outbound TCP connect (YouTube opens many hosts in parallel).
pub const SERVER_TCP_CONNECT_TIMEOUT_SECS: u64 = 15;
/// Max wait for server-side outbound connect semaphore under load.
/// Must stay below client CONNECT timeout so a saturated server fails fast instead
/// of leaving the client waiting until its own deadline.
pub const SERVER_CONNECT_SEMAPHORE_TIMEOUT_SECS: u64 = 30;
/// Cap simultaneous server TCP dials (pingtunnel handles thousands of streams).
pub const SERVER_MAX_CONCURRENT_CONNECTS: usize = 4096;
pub const STREAM_IDLE_TIMEOUT_SECS: u64 = 300;

/// Max out-of-order packets to buffer per stream before giving up on delivery.
pub const MAX_REORDER_BUFFER: usize = 512;

/// NACK throttle for high-RTT / lossy paths (milliseconds).
pub const NACK_THROTTLE_MS: u64 = 30;
/// Faster NACKs when reorder buffer is already backing up (video / bulk transfers).
pub const NACK_THROTTLE_BURST_MS: u64 = 10;
/// Send NACK on every gap frame once reorder depth reaches this (bulk download recovery).
pub const NACK_UNTHROTTLED_BUFFER: usize = 128;

/// Timers for restricted paths. Floors apply before RTT is measured; after that use 2×RTT.
pub const RTT_TIMEOUT_FLOOR: Duration = Duration::from_millis(800);
pub const INITIAL_RTO: Duration = Duration::from_millis(800);
pub const RTO_MIN: Duration = Duration::from_millis(250);
pub const RTO_MAX: Duration = Duration::from_secs(5);

/// Low-latency profile (path EMA RTT < 250ms).
pub const LOW_RTT_TIMEOUT_FLOOR: Duration = Duration::from_millis(350);
pub const LOW_INITIAL_RTO: Duration = Duration::from_millis(350);
pub const LOW_RTO_MIN: Duration = Duration::from_millis(120);
/// RTO floor when path RTT is sub-millisecond (same-host / loopback).
pub const LOOPBACK_RTO_MIN: Duration = Duration::from_millis(50);
pub const LOOPBACK_RTT_THRESHOLD_MS: u64 = 5;

/// High-latency profile (path EMA RTT > 600ms or unstable).
pub const HIGH_RTT_TIMEOUT_FLOOR: Duration = Duration::from_millis(1500);
pub const HIGH_INITIAL_RTO: Duration = Duration::from_millis(1500);
pub const HIGH_RTO_MIN: Duration = Duration::from_millis(700);

/// Path RTT estimator thresholds (milliseconds).
pub const PATH_RTT_LOW_THRESHOLD_MS: u64 = 250;
pub const PATH_RTT_HIGH_THRESHOLD_MS: u64 = 600;
pub const PATH_RTT_UNSTABLE_VAR_MS: f64 = 400.0;
pub const PATH_PROFILE_HYSTERESIS_SECS: u64 = 5;

/// DATA frames at or below this payload size use the high-priority sender lane.
pub const PRIORITY_DATA_MAX_BYTES: usize = 512;

/// Scale per-stream cwnd when more than this many hot streams are active.
pub const CWND_SCALE_STREAM_THRESHOLD: usize = 64;
/// Streams with in_flight or pending queue above this use full cwnd (bulk download).
pub const BULK_STREAM_CWND_EXEMPT_THRESHOLD: usize = 8;
/// Max ICMP packets processed per recv wakeup (drains kernel queue).
pub const ICMP_RECV_BATCH: usize = 512;
/// Server recv → dispatch queue depth (recv task never awaits packet handling).
pub const SERVER_PACKET_QUEUE: usize = 8192;
/// Sequential send_to calls per sender pump slice (avoids per-packet task spawn).
pub const ICMP_SEND_IO_BATCH: usize = 48;
/// Deferred ACK: flush after this many contiguous DATA packets (bulk download).
pub const ACK_COALESCE_MAX_PACKETS: u32 = 8;
/// Deferred ACK: max wait before flushing highest seq (milliseconds).
pub const ACK_COALESCE_MAX_DELAY_MS: u64 = 10;
pub const RETRANSMIT_TICKER_MS: u64 = 10;
pub const ACK_TICKER_MS: u64 = 10;

/// Congestion control profile for restricted networks (smaller windows reduce self-induced loss).
pub const RESTRICTED_INITIAL_CWND: usize = 96;
pub const RESTRICTED_MAX_CWND: usize = 768;
pub const RESTRICTED_MIN_CWND: usize = 64;
pub const RESTRICTED_MAX_BATCH: usize = 512;
/// Sender pump: `max_send = RESTRICTED_MAX_BATCH * SEND_BATCH_MULTIPLIER`.
pub const SEND_BATCH_MULTIPLIER: usize = 4;

/// Per-stream cap in one pump round (floor/ceiling for adaptive fair scheduling).
pub const MAX_PACKETS_PER_STREAM_MIN: usize = 48;
pub const MAX_PACKETS_PER_STREAM_MAX: usize = 512;

/// Throughput/proxy profile congestion windows (Xray multi-user deployments).
pub const THROUGHPUT_INITIAL_CWND: usize = 256;
pub const THROUGHPUT_MAX_CWND: usize = 2048;
pub const THROUGHPUT_MIN_CWND: usize = 128;

/// Pingtunnel-style profile: large windows, 888-byte frames, no hot-stream cwnd scaling.
pub const PINGTUNNEL_INITIAL_CWND: usize = 512;
pub const PINGTUNNEL_MAX_CWND: usize = 4096;
pub const PINGTUNNEL_MIN_CWND: usize = 256;
pub const PINGTUNNEL_TARGET_CHUNK: usize = 888;

/// Balanced profile after successful path probe (auto CLI default).
pub const BALANCED_INITIAL_CWND: usize = 192;
pub const BALANCED_MAX_CWND: usize = 1536;
pub const BALANCED_MIN_CWND: usize = 96;

/// Max encrypted wire when path probe succeeds (MTU 1500 path).
pub const PROBED_MAX_ENCRYPTED_ICMP_WIRE: usize =
    (PATH_PROBE_MAX_MTU as usize).saturating_sub(IPV4_HEADER_SIZE + ICMP_HEADER_SIZE);

/// Max packets sent per stream in one sender pump cycle (legacy default).
pub const MAX_PACKETS_PER_STREAM_PER_ROUND: usize = MAX_PACKETS_PER_STREAM_MIN;

/// Require this many connect failures before fast-failing new streams to the same target.
pub const FAILED_TARGET_MIN_FAILURES: u32 = 3;
/// After enough failures, block new connects to that target for this long.
pub const FAILED_TARGET_BLOCK_SECS: u64 = 2;

/// Reorder-buffer circuit breaker: only abort after sustained gaps at high depth.
pub const CIRCUIT_BREAKER_BUFFER: usize = 512;
/// Minimum time a sequence gap may persist before aborting (bulk/video tolerant).
pub const GAP_ABORT_MIN_SECS: u64 = 45;
/// Faster abort when reorder buffer is half full.
pub const GAP_ABORT_MED_SECS: u64 = 15;
/// Faster abort when reorder buffer exceeds the circuit-breaker threshold.
pub const GAP_ABORT_FAST_SECS: u64 = 8;
/// Hard cap on cached sent packets for NACK replay after RTO exhaustion.
pub const SENT_CACHE_MAX: usize = 512;

/// Gap abort timeout scales down as the reorder buffer fills (returns seconds floor).
pub fn gap_abort_timeout_secs(buffer_depth: usize) -> u64 {
    if buffer_depth >= CIRCUIT_BREAKER_BUFFER {
        GAP_ABORT_FAST_SECS
    } else if buffer_depth >= CIRCUIT_BREAKER_BUFFER / 2 {
        GAP_ABORT_MED_SECS
    } else {
        GAP_ABORT_MIN_SECS
    }
}
