use std::time::{Duration, Instant};

use dashmap::DashMap;

#[derive(Clone, Debug)]
pub struct PacketInfo {
    pub sent_at: Instant,
    pub retries: u8,
}

impl PacketInfo {
    pub fn new() -> Self {
        Self {
            sent_at: Instant::now(),
            retries: 0,
        }
    }
}

#[derive(Clone)]
pub struct AckManager {
    timeout: Duration,
}

impl AckManager {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    /// Detect timed-out inflight packets using the configured default timeout.
    pub fn tick(&mut self, inflight: &DashMap<(u32, u32), PacketInfo>) -> Vec<(u32, u32)> {
        self.tick_with_timeout(inflight, self.timeout)
    }

    /// Detect timed-out inflight packets using a per-tick adaptive timeout.
    /// Returns keys that exceeded the timeout; caller decides removal and congestion sync.
    pub fn tick_with_timeout(
        &mut self,
        inflight: &DashMap<(u32, u32), PacketInfo>,
        timeout: Duration,
    ) -> Vec<(u32, u32)> {
        let now = Instant::now();
        let mut timed_out = Vec::new();

        for entry in inflight.iter() {
            let key = *entry.key();
            let pkt = entry.value();

            if now.duration_since(pkt.sent_at) > timeout {
                timed_out.push(key);
            }
        }

        timed_out
    }
}
