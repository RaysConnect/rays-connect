use std::time::{Duration, Instant};

pub struct TokenBucket {
    capacity: u64,
    tokens: u64,
    refill_rate: u64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(capacity: u64, refill_rate: u64) -> Self {
        Self {
            capacity,
            tokens: capacity,
            refill_rate,
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self) {
        let elapsed = self.last_refill.elapsed().as_secs_f64();

        let refill = (elapsed * self.refill_rate as f64) as u64;

        if refill > 0 {
            self.tokens = (self.tokens + refill).min(self.capacity);

            self.last_refill = Instant::now();
        }
    }

    pub fn allow(&mut self, amount: u64) -> bool {
        self.refill();

        if self.tokens >= amount {
            self.tokens -= amount;
            true
        } else {
            false
        }
    }

    pub async fn wait(&mut self, amount: u64) {
        while !self.allow(amount) {
            tokio::time::sleep(Duration::from_micros(100)).await;
        }
    }
}
