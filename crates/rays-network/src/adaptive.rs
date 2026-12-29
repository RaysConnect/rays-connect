//! Bounded, destination-free endpoint measurements. No payloads or hostnames are retained.
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

pub(crate) const PROBE_BYTES: usize = 128 * 1024;
const FRESH: Duration = Duration::from_secs(10 * 60);
const COMPARISON_INTERVAL: Duration = Duration::from_secs(5 * 60);

#[derive(Default)]
struct Observation {
    cost: Option<f64>,
    updated: Option<Instant>,
    passive_cost: Option<f64>,
    passive_updated: Option<Instant>,
    failures: u8,
    retry: Option<Instant>,
    unsupported_until: Option<Instant>,
    slow_samples: u8,
    passive_slow_samples: u8,
}

#[derive(Default)]
pub(crate) struct Performance {
    observations: HashMap<String, Observation>,
    fingerprints: HashMap<String, u64>,
    last_compare: Option<Instant>,
    last_switch: Option<Instant>,
    preferred: Option<String>,
    cursor: usize,
    urgent: bool,
}
impl Performance {
    pub fn retain(&mut self, keys: &[String]) {
        self.observations.retain(|k, _| keys.contains(k));
        self.fingerprints.retain(|k, _| keys.contains(k));
    }
    pub fn version(&mut self, key: &str, fingerprint: u64) {
        if self
            .fingerprints
            .get(key)
            .is_some_and(|old| *old != fingerprint)
        {
            self.observations.remove(key);
        }
        if self.fingerprints.contains_key(key) || self.fingerprints.len() < 32 {
            self.fingerprints.insert(key.into(), fingerprint);
        }
    }
    fn entry(&mut self, key: &str) -> Option<&mut Observation> {
        if !self.observations.contains_key(key) && self.observations.len() >= 32 {
            return None;
        }
        Some(self.observations.entry(key.into()).or_default())
    }
    pub fn record(
        &mut self,
        key: &str,
        first: Duration,
        transfer: Duration,
        bytes: usize,
        passive: bool,
        now: Instant,
    ) {
        if bytes < PROBE_BYTES || transfer.is_zero() {
            return;
        }
        // Predict delivery of a fixed-size response rather than favoring tiny pings.
        let cost = first.as_secs_f64() + transfer.as_secs_f64() * PROBE_BYTES as f64 / bytes as f64;
        let mut slow = false;
        if let Some(o) = self.entry(key) {
            let (previous, slow_samples) = if passive {
                (o.passive_cost, &mut o.passive_slow_samples)
            } else {
                (o.cost, &mut o.slow_samples)
            };
            let next = if let Some(previous) = previous {
                if cost > (previous * 1.75).max(previous + 0.25) {
                    *slow_samples = slow_samples.saturating_add(1);
                } else {
                    *slow_samples = 0;
                }
                slow = *slow_samples >= 2;
                let weight = if passive { 0.15 } else { 0.6 };
                previous * (1.0 - weight) + cost * weight
            } else {
                cost
            };
            if passive {
                o.passive_cost = Some(next);
                o.passive_updated = Some(now);
            } else {
                o.cost = Some(next);
                o.updated = Some(now);
            }
            o.failures = 0;
            o.retry = None;
        }
        self.urgent |= slow;
    }
    pub fn failed(&mut self, key: &str, now: Instant) {
        self.cooldown(key, now);
        self.urgent = true;
    }
    pub fn cooldown(&mut self, key: &str, now: Instant) {
        if let Some(o) = self.entry(key) {
            o.failures = o.failures.saturating_add(1).min(5);
            o.retry = Some(now + Duration::from_secs((5u64 << o.failures).min(120)));
        }
    }
    pub fn unsupported(&mut self, key: &str, now: Instant) {
        if let Some(o) = self.entry(key) {
            o.unsupported_until = Some(now + Duration::from_secs(15 * 60));
        }
    }
    pub fn eligible(&self, key: &str, now: Instant) -> bool {
        self.observations
            .get(key)
            .is_none_or(|o| o.retry.is_none_or(|r| now >= r))
    }
    pub fn has_score(&self, key: &str, now: Instant) -> bool {
        self.score(key, now).is_some()
    }
    pub fn preferred(&self, now: Instant) -> Option<String> {
        self.preferred
            .as_ref()
            .filter(|key| self.has_score(key, now))
            .cloned()
    }
    fn score(&self, key: &str, now: Instant) -> Option<f64> {
        let o = self.observations.get(key)?;
        if !self.eligible(key, now) {
            return None;
        }
        if o.updated.is_some_and(|t| now.duration_since(t) < FRESH) {
            return o.cost;
        }
        o.passive_updated
            .filter(|t| now.duration_since(*t) < FRESH)
            .and(o.passive_cost)
    }
    pub fn supports_probe(&self, key: &str, now: Instant) -> bool {
        self.observations
            .get(key)
            .is_none_or(|o| o.unsupported_until.is_none_or(|t| now >= t))
    }
    pub fn comparison(&mut self, keys: &[String], now: Instant) -> Option<Vec<String>> {
        let interval = if self.urgent {
            Duration::from_secs(30)
        } else {
            COMPARISON_INTERVAL
        };
        if self
            .last_compare
            .is_some_and(|t| now.duration_since(t) < interval)
        {
            return None;
        }
        self.last_compare = Some(now);
        self.urgent = false;
        let current = keys.first()?;
        let mut result = Vec::with_capacity(2);
        if self.eligible(current, now) && self.supports_probe(current, now) {
            result.push(current.clone());
        }
        // Rotate exploration instead of repeatedly spending requests on the same blocked pair.
        if keys.len() > 1 {
            for _ in 1..keys.len() {
                let index = 1 + self.cursor % (keys.len() - 1);
                self.cursor = self.cursor.wrapping_add(1);
                let key = &keys[index];
                if self.eligible(key, now) && self.supports_probe(key, now) {
                    result.push(key.clone());
                    break;
                }
            }
        }
        Some(result)
    }
    pub fn choose(&mut self, keys: &[String], now: Instant) -> Option<String> {
        let current = keys.first()?;
        let score = |key: &str| self.score(key, now);
        let best = keys
            .iter()
            .filter_map(|k| score(k).map(|s| (k, s)))
            .min_by(|a, b| a.1.total_cmp(&b.1))?;
        if best.0 == current {
            return None;
        }
        let failed = !self.eligible(current, now);
        if !failed
            && self
                .last_switch
                .is_some_and(|t| now.duration_since(t) < Duration::from_secs(60))
        {
            return None;
        }
        if failed || score(current).is_some_and(|s| best.1 * 1.25 + 0.020 < s) {
            let selected = best.0.clone();
            self.last_switch = Some(now);
            self.preferred = Some(selected.clone());
            return Some(selected);
        }
        None
    }
}

/// Only continuously consumed bulk traffic contributes passive throughput.
/// Idle WebSockets, paced streams and slow local consumers aren't treated as path failures.
#[derive(Default)]
pub(crate) struct TransferSample {
    first: Option<Instant>,
    last: Option<Instant>,
    bytes: usize,
    invalid: bool,
}
impl TransferSample {
    pub fn received(&mut self, bytes: usize, now: Instant) {
        if self
            .last
            .is_some_and(|last| now.duration_since(last) > Duration::from_secs(2))
        {
            self.invalid = true;
        }
        self.first.get_or_insert(now);
        self.last = Some(now);
        self.bytes = self.bytes.saturating_add(bytes);
    }
    pub fn backpressure(&mut self) {
        self.invalid = true;
    }
    pub fn checkpoint(&mut self) -> Option<(Duration, usize)> {
        if self.bytes < 512 * 1024 {
            return None;
        }
        let result = self.sample();
        *self = Self::default();
        result
    }
    pub fn sample(&self) -> Option<(Duration, usize)> {
        let elapsed = self.last?.duration_since(self.first?);
        (!self.invalid
            && self.bytes >= PROBE_BYTES
            && elapsed >= Duration::from_millis(50)
            && elapsed < Duration::from_secs(15))
        .then_some((elapsed, self.bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn observe(p: &mut Performance, key: &str, ms: u64, now: Instant) {
        p.record(
            key,
            Duration::from_millis(30),
            Duration::from_millis(ms),
            PROBE_BYTES,
            false,
            now,
        );
    }
    #[test]
    fn bandwidth_beats_ping_and_hysteresis_prevents_flapping() {
        let now = Instant::now();
        let mut p = Performance::default();
        let keys = vec!["a".into(), "b".into()];
        observe(&mut p, "a", 1000, now);
        observe(&mut p, "b", 100, now);
        assert_eq!(p.choose(&keys, now).as_deref(), Some("b"));
        observe(&mut p, "a", 20, now);
        observe(&mut p, "b", 2000, now);
        assert!(p
            .choose(&["b".into(), "a".into()], now + Duration::from_secs(5))
            .is_none());
        assert_eq!(
            p.choose(&["b".into(), "a".into()], now + Duration::from_secs(65))
                .as_deref(),
            Some("a")
        );
    }
    #[test]
    fn failure_cooldown_expires_and_does_not_make_last_path_ineligible_forever() {
        let now = Instant::now();
        let mut p = Performance::default();
        p.failed("a", now);
        assert!(!p.eligible("a", now));
        assert!(p.eligible("a", now + Duration::from_secs(11)));
        for _ in 0..20 {
            p.failed("a", now);
        }
        assert!(p.eligible("a", now + Duration::from_secs(121)));
    }
    #[test]
    fn comparisons_are_bounded_rotate_and_accelerate_only_on_repeated_degradation() {
        let now = Instant::now();
        let mut p = Performance::default();
        let keys = vec!["a".into(), "b".into(), "c".into()];
        assert_eq!(p.comparison(&keys, now).unwrap(), vec!["a", "b"]);
        assert!(p.comparison(&keys, now + Duration::from_secs(31)).is_none());
        observe(&mut p, "a", 100, now);
        observe(&mut p, "a", 1500, now);
        observe(&mut p, "a", 3000, now);
        assert_eq!(
            p.comparison(&keys, now + Duration::from_secs(32)).unwrap(),
            vec!["a", "c"]
        );
        p.unsupported("b", now);
        assert!(!p.supports_probe("b", now));
        assert!(p.supports_probe("b", now + Duration::from_secs(901)));
    }
    #[test]
    fn idle_streams_and_slow_consumers_do_not_supply_bandwidth_scores() {
        let now = Instant::now();
        let mut s = TransferSample::default();
        s.received(PROBE_BYTES / 2, now);
        s.received(PROBE_BYTES / 2, now + Duration::from_millis(200));
        assert!(s.sample().is_some());
        s.backpressure();
        assert!(s.sample().is_none());
        let mut s = TransferSample::default();
        s.received(PROBE_BYTES / 2, now);
        s.received(PROBE_BYTES / 2, now + Duration::from_secs(10));
        assert!(s.sample().is_none());
    }
    #[test]
    fn policy_endpoint_change_discards_old_measurement_and_fallback_priority() {
        let now = Instant::now();
        let mut p = Performance::default();
        p.version("same-id", 1);
        observe(&mut p, "same-id", 100, now);
        assert!(p.has_score("same-id", now));
        p.version("same-id", 2);
        assert!(!p.has_score("same-id", now));
        p.retain(&[]);
        assert!(p.observations.is_empty());
        assert!(p.fingerprints.is_empty());
    }
    #[test]
    fn slow_destination_latency_does_not_poison_active_probe_baseline() {
        let now = Instant::now();
        let mut p = Performance::default();
        let keys = vec!["a".into(), "b".into()];
        observe(&mut p, "a", 100, now);
        observe(&mut p, "b", 200, now);
        for _ in 0..3 {
            p.record(
                "a",
                Duration::from_secs(3),
                Duration::from_millis(100),
                PROBE_BYTES,
                true,
                now,
            );
        }
        assert!(p.choose(&keys, now).is_none());
        assert!(
            !p.urgent,
            "different sampling classes need independent baselines"
        );
    }
}
