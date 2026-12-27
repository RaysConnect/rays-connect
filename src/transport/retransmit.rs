use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::transport::congestion::CongestionControl;
use crate::transport::path_rtt::TimerSet;

static SPURIOUS_RETRANSMITS: AtomicU64 = AtomicU64::new(0);

pub fn spurious_retransmit_count() -> u64 {
    SPURIOUS_RETRANSMITS.load(Ordering::Relaxed)
}

#[derive(Debug, Clone)]
pub struct InFlightPacket {
    pub stream_id: u32,
    pub seq: u32,
    pub icmp_id: u16,
    pub icmp_seq: u16,
    pub data: Vec<u8>,
    pub sent_at: Instant,
    pub retransmits: u32,
    pub dst: std::net::SocketAddr,
    pub icmp_type: u8,
}

#[derive(Debug, Clone)]
pub struct RetransmissionQueue {
    pub inflight: HashMap<(u32, u32), InFlightPacket>,
    /// Recently sent payloads kept for NACK replay after RTO exhaustion.
    sent_cache: HashMap<(u32, u32), InFlightPacket>,
    pub rtt: Duration,
    pub rto: Duration,
    pub max_retries: u32,
    has_rtt_sample: bool,
    rto_min: Duration,
    rto_max: Duration,
    initial_rto: Duration,
}

impl RetransmissionQueue {
    pub fn new() -> Self {
        Self::with_config(8)
    }

    pub fn with_config(max_retries: u32) -> Self {
        Self::with_timers(max_retries, TimerSet::default_unknown())
    }

    pub fn with_timers(max_retries: u32, timers: TimerSet) -> Self {
        Self {
            inflight: HashMap::new(),
            sent_cache: HashMap::new(),
            rtt: Duration::from_millis(200),
            rto: timers.initial_rto,
            max_retries,
            has_rtt_sample: false,
            rto_min: timers.rto_min,
            rto_max: crate::config::RTO_MAX,
            initial_rto: timers.initial_rto,
        }
    }

    fn update_rto_from_sample(&mut self, sample: Duration) {
        self.rtt = self.rtt.mul_f32(0.8) + sample.mul_f32(0.2);
        self.has_rtt_sample = true;
        let adaptive = self.rtt.saturating_mul(2);
        // After measurement, follow 2×RTT (not a fixed 800ms floor — that stalled gap recovery at ~175ms RTT).
        self.rto = adaptive.max(self.rto_min).min(self.rto_max);
    }

    pub fn has_measured_rtt(&self) -> bool {
        self.has_rtt_sample
    }

    pub fn current_rto(&self) -> Duration {
        self.rto
    }

    /// Seed a new stream's RTO from an already-warm path (avoids 800ms cold-start per connection).
    pub fn seed_from_path(&mut self, path_rto: Duration) {
        if !self.has_rtt_sample && self.inflight.is_empty() {
            self.rto = path_rto.min(self.rto_max);
            self.rtt = (path_rto / 2).max(self.rto_min);
        }
    }

    pub fn on_send(&mut self, stream_id: u32, seq: u32, data: Vec<u8>) {
        let pkt = InFlightPacket {
            stream_id,
            seq,
            icmp_id: 0,
            icmp_seq: seq as u16,
            data,
            sent_at: Instant::now(),
            retransmits: 0,
            dst: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            icmp_type: 0,
        };

        self.inflight.insert((stream_id, seq), pkt);
    }

    pub fn on_send_full(&mut self, pkt: InFlightPacket) {
        let key = (pkt.stream_id, pkt.seq);
        self.inflight.insert(key, pkt.clone());
        self.sent_cache.insert(key, pkt);
        while self.sent_cache.len() > crate::config::SENT_CACHE_MAX {
            if let Some(oldest) = self.sent_cache.keys().min_by_key(|(_, seq)| *seq).copied() {
                self.sent_cache.remove(&oldest);
            } else {
                break;
            }
        }
    }

    pub fn on_ack(&mut self, stream_id: u32, seq: u32) -> Option<Duration> {
        self.on_ack_cumulative(stream_id, seq).1
    }

    /// Cumulative ACK: clear all inflight packets with seq <= ack_seq.
    pub fn on_ack_cumulative(&mut self, stream_id: u32, ack_seq: u32) -> (usize, Option<Duration>) {
        let keys: Vec<(u32, u32)> = self
            .inflight
            .keys()
            .filter(|(sid, seq)| *sid == stream_id && *seq <= ack_seq)
            .copied()
            .collect();

        let mut count = 0usize;
        let mut latest_sample = None;
        for key in keys {
            if let Some(pkt) = self.inflight.remove(&key) {
                count += 1;
                let sample = pkt.sent_at.elapsed();
                self.update_rto_from_sample(sample);
                latest_sample = Some(sample);
            }
        }
        (count, latest_sample)
    }

    pub fn on_nack(&mut self, stream_id: u32, seq: u32) -> Option<InFlightPacket> {
        let key = (stream_id, seq);
        if let Some(pkt) = self.inflight.get(&key).cloned() {
            tracing::trace!(stream_id, seq, "NACK received, will retransmit");
            return Some(pkt);
        }
        if let Some(pkt) = self.sent_cache.get(&key).cloned() {
            tracing::trace!(stream_id, seq, "NACK replay from sent cache");
            return Some(pkt);
        }
        None
    }

    pub fn check_timeouts(
        &mut self,
        congestion: &mut CongestionControl,
    ) -> (Vec<InFlightPacket>, Vec<(u32, u32)>) {
        let mut to_retransmit = Vec::new();
        let mut abandoned = Vec::new();
        let now = Instant::now();
        let rto = self.rto;

        let keys: Vec<(u32, u32)> = self.inflight.keys().cloned().collect();
        let mut fresh_losses = 0usize;

        for key in keys {
            if let Some(pkt) = self.inflight.get_mut(&key) {
                let elapsed = now.duration_since(pkt.sent_at);
                let backoff = 1u32 << pkt.retransmits.min(3);
                if elapsed > rto.saturating_mul(backoff) {
                    if pkt.retransmits == 0 && !self.has_rtt_sample {
                        SPURIOUS_RETRANSMITS.fetch_add(1, Ordering::Relaxed);
                    }
                    if pkt.retransmits == 0 {
                        fresh_losses += 1;
                    }
                    pkt.retransmits += 1;

                    if pkt.retransmits > self.max_retries {
                        // Stop wire retransmits; sent_cache retains payload for NACK replay.
                        self.inflight.remove(&key);
                        congestion.on_abandon();
                        abandoned.push(key);
                        continue;
                    }

                    pkt.sent_at = now;
                    to_retransmit.push(pkt.clone());
                }
            }
        }

        if fresh_losses > 0 {
            congestion.on_loss();
        }

        (to_retransmit, abandoned)
    }

    pub fn inflight_count(&self) -> usize {
        self.inflight.len()
    }

    pub fn is_fully_idle(&self) -> bool {
        self.inflight.is_empty() && self.sent_cache.is_empty()
    }

    pub fn timing_stats(&self) -> (u64, u64) {
        (self.rtt.as_millis() as u64, self.rto.as_millis() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rto_exhaustion_releases_congestion_window() {
        let mut rq = RetransmissionQueue::with_config(0);
        rq.rto = Duration::from_millis(1);
        let mut cc = CongestionControl::with_profile(1, 1, 1);

        rq.on_send_full(InFlightPacket {
            stream_id: 1,
            seq: 2,
            icmp_id: 0,
            icmp_seq: 0,
            data: vec![1],
            sent_at: Instant::now() - Duration::from_millis(10),
            retransmits: 0,
            dst: "127.0.0.1:0".parse().unwrap(),
            icmp_type: 8,
        });
        cc.on_send();
        assert_eq!(cc.in_flight, 1);
        assert!(!cc.can_send());

        let (retransmit, abandoned) = rq.check_timeouts(&mut cc);
        assert!(retransmit.is_empty());
        assert_eq!(abandoned.len(), 1);
        assert_eq!(cc.in_flight, 0);
        assert!(cc.can_send());
    }
}
