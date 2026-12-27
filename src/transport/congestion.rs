use std::time::Instant;

#[derive(Debug, Clone)]
pub struct CongestionControl {
    pub cwnd: usize,
    pub ssthresh: usize,
    pub in_flight: usize,
    pub last_update: Instant,
    min_cwnd: usize,
    max_cwnd: usize,
}

impl CongestionControl {
    pub fn new() -> Self {
        Self::with_profile(
            crate::config::RESTRICTED_INITIAL_CWND,
            crate::config::RESTRICTED_MAX_CWND,
            crate::config::RESTRICTED_MIN_CWND,
        )
    }

    pub fn with_initial(initial_cwnd: usize) -> Self {
        Self::with_profile(
            initial_cwnd,
            crate::config::RESTRICTED_MAX_CWND,
            crate::config::RESTRICTED_MIN_CWND,
        )
    }

    pub fn with_profile(initial_cwnd: usize, max_cwnd: usize, min_cwnd: usize) -> Self {
        let initial_cwnd = initial_cwnd.clamp(min_cwnd, max_cwnd);
        Self {
            cwnd: initial_cwnd,
            ssthresh: max_cwnd,
            in_flight: 0,
            last_update: Instant::now(),
            min_cwnd,
            max_cwnd,
        }
    }

    pub fn on_send(&mut self) {
        self.in_flight += 1;
    }

    pub fn on_ack(&mut self) {
        if self.in_flight > 0 {
            self.in_flight -= 1;
        }

        if self.cwnd < self.ssthresh {
            self.cwnd = (self.cwnd * 2).min(self.max_cwnd);
        } else {
            self.cwnd = (self.cwnd + self.cwnd / 8).min(self.max_cwnd);
        }
    }

    pub fn on_loss(&mut self) {
        // Gentle decrease: keep more throughput for video/bulk on lossy ICMP paths.
        self.ssthresh = (self.cwnd * 3 / 4).max(self.min_cwnd);
        self.cwnd = self.ssthresh.max(self.min_cwnd);

        if self.in_flight > 0 {
            self.in_flight = (self.in_flight * 3 / 4).max(1);
        }
    }

    /// Packet abandoned after RTO exhaustion or stale tracking cleanup.
    pub fn on_abandon(&mut self) {
        if self.in_flight > 0 {
            self.in_flight -= 1;
        }
    }

    pub fn can_send(&self) -> bool {
        self.in_flight < self.cwnd
    }

    /// Reduce effective window when many hot streams are active (limits self-induced ICMP loss).
    pub fn can_send_scaled(&self, active_hot_streams: usize, bulk_exempt: bool) -> bool {
        if bulk_exempt {
            return self.can_send();
        }
        let threshold = crate::config::CWND_SCALE_STREAM_THRESHOLD;
        if active_hot_streams <= threshold {
            return self.can_send();
        }
        let effective = (self.cwnd * threshold / active_hot_streams).max(self.min_cwnd);
        self.in_flight < effective
    }

    pub fn stats(&self) -> (usize, usize, usize) {
        (self.cwnd, self.ssthresh, self.in_flight)
    }

    /// Tighten limits when the path becomes lossy (runtime Unstable adaptation).
    pub fn clamp_limits(&mut self, max_cwnd: usize, min_cwnd: usize) {
        self.max_cwnd = max_cwnd;
        self.min_cwnd = min_cwnd;
        self.cwnd = self.cwnd.clamp(min_cwnd, max_cwnd);
        self.ssthresh = self.ssthresh.clamp(min_cwnd, max_cwnd);
    }
}
