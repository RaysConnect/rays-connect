use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config;

/// Active latency profile derived from measured path RTT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathProfile {
    Unknown,
    Low,
    High,
    Unstable,
}

impl PathProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Low => "Low",
            Self::High => "High",
            Self::Unstable => "Unstable",
        }
    }
}

/// CLI override for timer profile selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProfileOverride {
    #[default]
    Auto,
    Low,
    High,
}

impl ProfileOverride {
    pub fn from_cli(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "low" => Self::Low,
            "high" => Self::High,
            _ => Self::Auto,
        }
    }
}

/// RTO / ACK timer set for a latency profile.
#[derive(Debug, Clone, Copy)]
pub struct TimerSet {
    pub initial_rto: Duration,
    pub rto_min: Duration,
    pub rtt_timeout_floor: Duration,
}

impl TimerSet {
    pub fn for_profile(profile: PathProfile, override_profile: ProfileOverride) -> Self {
        let effective = match override_profile {
            ProfileOverride::Low => PathProfile::Low,
            ProfileOverride::High => PathProfile::High,
            ProfileOverride::Auto => profile,
        };
        match effective {
            PathProfile::High => Self::high(),
            // Unstable = loss/reorder bursts, not necessarily high RTT — avoid 700ms+ RTO floor.
            PathProfile::Unstable => Self::default_unknown(),
            PathProfile::Low => Self::low(),
            PathProfile::Unknown => Self::default_unknown(),
        }
    }

    pub fn low() -> Self {
        Self {
            initial_rto: config::LOW_INITIAL_RTO,
            rto_min: config::LOW_RTO_MIN,
            rtt_timeout_floor: config::LOW_RTT_TIMEOUT_FLOOR,
        }
    }

    pub fn high() -> Self {
        Self {
            initial_rto: config::HIGH_INITIAL_RTO,
            rto_min: config::HIGH_RTO_MIN,
            rtt_timeout_floor: config::HIGH_RTT_TIMEOUT_FLOOR,
        }
    }

    pub fn default_unknown() -> Self {
        Self {
            initial_rto: config::INITIAL_RTO,
            rto_min: config::RTO_MIN,
            rtt_timeout_floor: config::RTT_TIMEOUT_FLOOR,
        }
    }
}

#[derive(Debug)]
struct PathRttState {
    rtt_ema_ms: f64,
    var_ema_ms: f64,
    samples: u64,
    profile: PathProfile,
    candidate: PathProfile,
    candidate_since: Instant,
    recent_rto_events: u32,
    last_rto_event: Instant,
}

impl Default for PathRttState {
    fn default() -> Self {
        Self {
            rtt_ema_ms: 0.0,
            var_ema_ms: 0.0,
            samples: 0,
            profile: PathProfile::Unknown,
            candidate: PathProfile::Unknown,
            candidate_since: Instant::now(),
            recent_rto_events: 0,
            last_rto_event: Instant::now(),
        }
    }
}

#[derive(Clone)]
pub struct PathRttEstimator {
    inner: Arc<Mutex<PathRttState>>,
    override_profile: ProfileOverride,
}

impl PathRttEstimator {
    pub fn new(override_profile: ProfileOverride) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PathRttState::default())),
            override_profile,
        }
    }

    pub fn override_profile(&self) -> ProfileOverride {
        self.override_profile
    }

    pub fn record_rtt_sample(&self, sample: Duration) {
        let sample_ms = sample.as_secs_f64() * 1000.0;
        let mut s = self.inner.lock().unwrap();
        if s.samples == 0 {
            s.rtt_ema_ms = sample_ms;
            s.var_ema_ms = 0.0;
        } else {
            let diff = (sample_ms - s.rtt_ema_ms).abs();
            s.rtt_ema_ms = s.rtt_ema_ms * 0.8 + sample_ms * 0.2;
            s.var_ema_ms = s.var_ema_ms * 0.8 + diff * 0.2;
        }
        s.samples += 1;
        Self::refresh_profile(&mut s);
    }

    pub fn record_rto_event(&self) {
        let mut s = self.inner.lock().unwrap();
        if s.last_rto_event.elapsed() > Duration::from_secs(10) {
            s.recent_rto_events = 0;
        }
        s.recent_rto_events += 1;
        s.last_rto_event = Instant::now();
        Self::refresh_profile(&mut s);
    }

    fn refresh_profile(s: &mut PathRttState) {
        if s.samples == 0 {
            return;
        }

        let target = if s.rtt_ema_ms > config::PATH_RTT_HIGH_THRESHOLD_MS as f64 {
            PathProfile::High
        } else if s.recent_rto_events >= 5
            && s.rtt_ema_ms > config::PATH_RTT_LOW_THRESHOLD_MS as f64
        {
            PathProfile::Unstable
        } else if s.rtt_ema_ms < config::PATH_RTT_LOW_THRESHOLD_MS as f64 {
            PathProfile::Low
        } else {
            s.profile
        };

        if target != s.candidate {
            s.candidate = target;
            s.candidate_since = Instant::now();
        } else if s.candidate_since.elapsed()
            >= Duration::from_secs(config::PATH_PROFILE_HYSTERESIS_SECS)
        {
            s.profile = s.candidate;
        }
    }

    pub fn path_rtt_ms(&self) -> u64 {
        let s = self.inner.lock().unwrap();
        s.rtt_ema_ms.round() as u64
    }

    pub fn path_profile(&self) -> PathProfile {
        let s = self.inner.lock().unwrap();
        s.profile
    }

    pub fn timer_set(&self) -> TimerSet {
        TimerSet::for_profile(self.path_profile(), self.override_profile)
    }

    pub fn suggested_seed_rto(&self) -> Duration {
        let timers = self.timer_set();
        let s = self.inner.lock().unwrap();
        if s.samples == 0 {
            return timers.initial_rto;
        }
        let adaptive = Duration::from_millis((s.rtt_ema_ms * 2.0).round() as u64);
        let floor = if s.rtt_ema_ms < crate::config::LOOPBACK_RTT_THRESHOLD_MS as f64 {
            crate::config::LOOPBACK_RTO_MIN
        } else {
            timers.rto_min
        };
        adaptive.max(floor).min(config::RTO_MAX)
    }

    pub fn effective_ack_timeout(&self) -> Duration {
        let timers = self.timer_set();
        let s = self.inner.lock().unwrap();
        let base = if s.samples == 0 {
            timers.initial_rto
        } else {
            Duration::from_millis((s.rtt_ema_ms * 2.0).round() as u64)
        };
        let floor =
            if s.samples > 0 && s.rtt_ema_ms < crate::config::LOOPBACK_RTT_THRESHOLD_MS as f64 {
                crate::config::LOOPBACK_RTO_MIN
            } else {
                timers.rtt_timeout_floor
            };
        base.max(floor).min(config::RTO_MAX)
    }
}
