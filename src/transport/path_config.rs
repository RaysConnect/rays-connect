use std::sync::{Arc, RwLock};

use std::time::Duration;

use crate::config;

/// Runtime path parameters negotiated at client startup (or defaults).
#[derive(Clone, Debug)]
pub struct PathConfig {
    pub chunk_plaintext: usize,
    pub max_encrypted_wire: usize,
    pub initial_cwnd: usize,
    pub max_cwnd: usize,
    pub min_cwnd: usize,
    pub throughput_ack_coalesce: bool,
    /// Piggyback cumulative ACKs on DATA frames instead of separate ICMP ACK packets.
    pub piggyback_acks: bool,
    /// When true, bulk streams always use full cwnd (no hot-stream scaling penalty).
    pub disable_hot_stream_cwnd_scale: bool,
    pub probe_ok: bool,
    pub path_rtt_seed_ms: u64,
}

pub type SharedPathConfig = Arc<RwLock<PathConfig>>;

impl Default for PathConfig {
    fn default() -> Self {
        Self {
            chunk_plaintext: config::MAX_ICMP_CHUNK_PLAINTEXT,
            max_encrypted_wire: config::MAX_ENCRYPTED_ICMP_WIRE,
            initial_cwnd: config::RESTRICTED_INITIAL_CWND,
            max_cwnd: config::RESTRICTED_MAX_CWND,
            min_cwnd: config::RESTRICTED_MIN_CWND,
            throughput_ack_coalesce: false,
            piggyback_acks: false,
            disable_hot_stream_cwnd_scale: false,
            probe_ok: false,
            path_rtt_seed_ms: 0,
        }
    }
}

impl PathConfig {
    /// ICMP payload bytes for a given IP MTU (IPv4 header + ICMP header subtracted).
    pub fn mtu_to_icmp_wire(mtu: u16) -> usize {
        (mtu as usize)
            .saturating_sub(crate::config::IPV4_HEADER_SIZE + crate::config::ICMP_HEADER_SIZE)
    }

    /// IP MTU implied by an ICMP payload size.
    pub fn icmp_wire_to_mtu(wire: usize) -> u16 {
        (wire + crate::config::IPV4_HEADER_SIZE + crate::config::ICMP_HEADER_SIZE) as u16
    }

    /// IP MTU to use for DATA after probe (probed max minus safety margin).
    pub fn operational_mtu(probed_mtu: u16) -> u16 {
        probed_mtu
            .saturating_sub(crate::config::PATH_PROBE_MTU_MARGIN)
            .max(crate::config::PATH_PROBE_MIN_MTU)
    }

    /// Apply extra margin when bulk transfer is slow relative to baseline.
    pub fn operational_mtu_with_ratio(probed_mtu: u16, bulk_baseline_ratio: f64) -> u16 {
        let mut mtu = Self::operational_mtu(probed_mtu);
        if bulk_baseline_ratio > crate::config::PATH_PROBE_DYNAMIC_MARGIN_RATIO {
            mtu = mtu
                .saturating_sub(crate::config::PATH_PROBE_MTU_STEP)
                .max(crate::config::PATH_PROBE_MIN_MTU);
        }
        mtu
    }

    /// Build runtime path config from probed IP MTU and bulk transfer metrics.
    pub fn from_probed_mtu(
        mtu: u16,
        baseline_rtt: Duration,
        median_bulk_rtt: Duration,
        encrypted: bool,
        throughput_cli: bool,
        pingtunnel_cli: bool,
    ) -> Self {
        let wire = Self::mtu_to_icmp_wire(mtu);
        let mut chunk = Self::chunk_from_max_wire(wire, encrypted);
        if pingtunnel_cli {
            chunk = chunk.min(crate::config::PINGTUNNEL_TARGET_CHUNK);
        }
        let rtt_ms = median_bulk_rtt.as_millis() as u64;

        let baseline_ms = baseline_rtt.as_secs_f64().max(0.001);
        let ratio = median_bulk_rtt.as_secs_f64() / baseline_ms;

        let (initial, max, min, ack_coalesce, piggyback, no_scale) = if pingtunnel_cli {
            (
                crate::config::PINGTUNNEL_INITIAL_CWND,
                crate::config::PINGTUNNEL_MAX_CWND,
                crate::config::PINGTUNNEL_MIN_CWND,
                true,
                true,
                true,
            )
        } else if throughput_cli {
            (
                crate::config::THROUGHPUT_INITIAL_CWND,
                crate::config::THROUGHPUT_MAX_CWND,
                crate::config::THROUGHPUT_MIN_CWND,
                true,
                true,
                false,
            )
        } else if ratio > crate::config::PATH_PROBE_RESTRICTED_CWND_RATIO {
            (
                crate::config::RESTRICTED_INITIAL_CWND,
                crate::config::RESTRICTED_MAX_CWND,
                crate::config::RESTRICTED_MIN_CWND,
                false,
                false,
                false,
            )
        } else {
            let coalesce = ratio <= crate::config::PATH_PROBE_COALESCE_RATIO;
            (
                crate::config::BALANCED_INITIAL_CWND,
                crate::config::BALANCED_MAX_CWND,
                crate::config::BALANCED_MIN_CWND,
                coalesce,
                coalesce,
                false,
            )
        };

        let mut cfg = Self::clamp_proposal(
            chunk,
            wire,
            initial,
            max,
            min,
            ack_coalesce,
            encrypted,
            true,
        );
        cfg.piggyback_acks = piggyback;
        cfg.disable_hot_stream_cwnd_scale = no_scale;
        if throughput_cli && !pingtunnel_cli {
            cfg = cfg.with_throughput_cwnd();
            cfg.throughput_ack_coalesce = true;
            cfg.piggyback_acks = true;
        } else if pingtunnel_cli && ack_coalesce {
            cfg.disable_hot_stream_cwnd_scale = true;
        }
        cfg.probe_ok = true;
        cfg.path_rtt_seed_ms = rtt_ms;
        cfg
    }

    pub fn shared_default() -> SharedPathConfig {
        Arc::new(RwLock::new(Self::default()))
    }

    pub fn shared_conservative(encrypted: bool) -> SharedPathConfig {
        Arc::new(RwLock::new(Self::conservative_fallback(encrypted)))
    }

    /// Safe baseline when probe fails or is disabled — smallest probe chunk.
    pub fn conservative_fallback(encrypted: bool) -> Self {
        let chunk = config::PATH_PROBE_MIN_CHUNK;
        let wire = Self::worst_case_wire_size(chunk, encrypted);
        Self {
            chunk_plaintext: chunk,
            max_encrypted_wire: wire,
            initial_cwnd: config::RESTRICTED_INITIAL_CWND,
            max_cwnd: config::RESTRICTED_MAX_CWND,
            min_cwnd: config::RESTRICTED_MIN_CWND,
            throughput_ack_coalesce: false,
            piggyback_acks: false,
            disable_hot_stream_cwnd_scale: false,
            probe_ok: false,
            path_rtt_seed_ms: 0,
        }
    }

    /// Profile for pingtunnel-style deployments (no probe).
    pub fn pingtunnel_bootstrap(encrypted: bool) -> Self {
        let chunk = config::PINGTUNNEL_TARGET_CHUNK;
        let wire = Self::worst_case_wire_size(chunk, encrypted);
        let mut cfg = Self::clamp_proposal(
            chunk,
            wire,
            config::PINGTUNNEL_INITIAL_CWND,
            config::PINGTUNNEL_MAX_CWND,
            config::PINGTUNNEL_MIN_CWND,
            true,
            encrypted,
            false,
        );
        cfg.throughput_ack_coalesce = true;
        cfg.piggyback_acks = true;
        cfg.disable_hot_stream_cwnd_scale = true;
        cfg.probe_ok = true;
        cfg
    }

    /// Worst-case encrypted wire bytes for a DATA frame of `chunk_plaintext` bytes.
    pub fn worst_case_wire_size(chunk_plaintext: usize, encrypted: bool) -> usize {
        let frame_len = 15 + chunk_plaintext;
        let inner = 5 + frame_len; // INFR + marker + frame
        if encrypted {
            // 12 nonce + 16 tag + 1 pad_len + 63 max pad + inner plaintext
            12 + 16 + 1 + 63 + inner
        } else {
            inner
        }
    }

    /// Largest chunk plaintext that fits in `max_wire` (conservative, encrypted path).
    pub fn chunk_from_max_wire(max_wire: usize, encrypted: bool) -> usize {
        let mut lo = config::PATH_PROBE_MIN_CHUNK;
        let mut hi = config::MAX_ICMP_CHUNK_PLAINTEXT;
        let mut best = lo;
        while lo <= hi {
            let mid = (lo + hi) / 2;
            if Self::worst_case_wire_size(mid, encrypted) <= max_wire {
                best = mid;
                lo = mid + 1;
            } else {
                if mid == 0 {
                    break;
                }
                hi = mid - 1;
            }
        }
        best.clamp(
            config::PATH_PROBE_MIN_CHUNK,
            config::MAX_ICMP_CHUNK_PLAINTEXT,
        )
    }

    pub fn clamp_proposal(
        chunk: usize,
        max_wire: usize,
        initial_cwnd: usize,
        max_cwnd: usize,
        min_cwnd: usize,
        throughput_ack: bool,
        encrypted: bool,
        probe_ok: bool,
    ) -> Self {
        let chunk = chunk.clamp(
            config::PATH_PROBE_MIN_CHUNK,
            config::MAX_ICMP_CHUNK_PLAINTEXT,
        );
        let wire_cap = if probe_ok {
            config::PROBED_MAX_ENCRYPTED_ICMP_WIRE
        } else {
            config::MAX_ENCRYPTED_ICMP_WIRE
        };
        let wire = max_wire.clamp(Self::worst_case_wire_size(chunk, encrypted), wire_cap);
        let chunk = Self::chunk_from_max_wire(wire, encrypted);
        Self {
            chunk_plaintext: chunk,
            max_encrypted_wire: wire,
            initial_cwnd: initial_cwnd
                .clamp(config::RESTRICTED_MIN_CWND, config::THROUGHPUT_MAX_CWND),
            max_cwnd: max_cwnd.clamp(initial_cwnd, config::PINGTUNNEL_MAX_CWND),
            min_cwnd: min_cwnd.clamp(config::RESTRICTED_MIN_CWND, config::THROUGHPUT_MIN_CWND),
            throughput_ack_coalesce: throughput_ack,
            piggyback_acks: throughput_ack,
            disable_hot_stream_cwnd_scale: false,
            probe_ok,
            path_rtt_seed_ms: 0,
        }
    }

    pub fn with_pingtunnel_cwnd(mut self) -> Self {
        self.initial_cwnd = config::PINGTUNNEL_INITIAL_CWND;
        self.max_cwnd = config::PINGTUNNEL_MAX_CWND;
        self.min_cwnd = config::PINGTUNNEL_MIN_CWND;
        self
    }

    pub fn with_throughput_cwnd(mut self) -> Self {
        self.initial_cwnd = config::THROUGHPUT_INITIAL_CWND;
        self.max_cwnd = config::THROUGHPUT_MAX_CWND;
        self.min_cwnd = config::THROUGHPUT_MIN_CWND;
        self
    }

    pub fn cwnd_tuple(&self) -> (usize, usize, usize) {
        (self.initial_cwnd, self.max_cwnd, self.min_cwnd)
    }

    /// Runtime tuning when path_profile becomes Unstable (loss/reorder under parallel load).
    pub fn tighten_for_unstable(&mut self) -> bool {
        let aggressive =
            self.throughput_ack_coalesce || self.max_cwnd > crate::config::RESTRICTED_MAX_CWND;
        if !aggressive {
            return false;
        }
        self.throughput_ack_coalesce = false;
        self.piggyback_acks = false;
        self.max_cwnd = self.max_cwnd.min(crate::config::RESTRICTED_MAX_CWND);
        self.initial_cwnd = self
            .initial_cwnd
            .min(crate::config::RESTRICTED_INITIAL_CWND);
        self.min_cwnd = crate::config::RESTRICTED_MIN_CWND;
        true
    }

    /// Pingtunnel-style paths: cap cwnd but keep piggyback for download throughput.
    pub fn soften_for_unstable(&mut self) -> bool {
        if self.max_cwnd <= crate::config::BALANCED_MAX_CWND {
            return false;
        }
        self.max_cwnd = crate::config::BALANCED_MAX_CWND;
        self.initial_cwnd = self.initial_cwnd.min(crate::config::BALANCED_INITIAL_CWND);
        self.min_cwnd = crate::config::BALANCED_MIN_CWND;
        true
    }
}
