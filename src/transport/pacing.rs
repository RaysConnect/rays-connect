use std::time::{Duration, Instant};

use crate::transport::congestion::CongestionControl;

/// Token-bucket pacer for packet transmission.
///
/// Each token = permission to send 1 packet (or chunk).
#[derive(Debug)]
pub struct Pacer {
    /// Tokens available
    tokens: f64,

    /// Maximum burst capacity
    burst_size: f64,

    /// Tokens added per second
    refill_rate: f64,

    /// Last update time
    last_update: Instant,
}

impl Pacer {
    /// Create a new pacer
    ///
    /// `rate` = packets per second
    pub fn new(rate: f64, burst: usize) -> Self {
        Self {
            tokens: burst as f64,
            burst_size: burst as f64,
            refill_rate: rate,
            last_update: Instant::now(),
        }
    }

    /// Refill token bucket
    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_update).as_secs_f64();

        self.last_update = now;

        self.tokens += elapsed * self.refill_rate;

        if self.tokens > self.burst_size {
            self.tokens = self.burst_size;
        }
    }

    /// Check if we can send now
    pub fn can_send(&mut self) -> bool {
        self.refill();

        if self.tokens >= 1.0 {
            true
        } else {
            false
        }
    }

    /// Consume one token (send permission)
    pub fn consume(&mut self) {
        self.tokens -= 1.0;

        if self.tokens < 0.0 {
            self.tokens = 0.0;
        }
    }

    /// Compute adaptive delay based on congestion window
    ///
    /// This ties pacing directly to congestion control.
    pub fn adaptive_delay(cc: &CongestionControl) -> Duration {
        let (cwnd, _ssthresh, in_flight) = cc.stats();

        // If congested → slow down heavily
        if in_flight >= cwnd {
            return Duration::from_micros(500);
        }

        // Normal pacing: higher cwnd = faster sending
        let base = 200u64;

        let scale = cwnd.max(1) as u64;

        let micros = base.saturating_div(scale);

        Duration::from_micros(micros.max(20))
    }

    /// Force slow mode (used on loss events)
    pub fn enter_slow_mode(&mut self) {
        self.refill_rate *= 0.5;
        self.burst_size = self.burst_size.max(4.0);
    }

    /// Recover to normal mode
    pub fn exit_slow_mode(&mut self) {
        self.refill_rate *= 2.0;
    }
}
