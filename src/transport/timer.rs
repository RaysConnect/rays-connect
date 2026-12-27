use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

/// Timer event types in your tunnel
#[derive(Debug, Clone)]
pub enum TimerEvent {
    Retransmit { stream_id: u32, seq: u32 },
    FlushSendQueue,
    CongestionTick,
    CleanupStream { stream_id: u32 },
    AckTimeout { stream_id: u32, seq: u32 },
}

/// A scheduled item
#[derive(Debug, Clone)]
struct Scheduled {
    at: Instant,
    event: TimerEvent,
}

/// High-performance timer scheduler.
///
/// Design:
/// - BTreeMap sorted by time (cheap ordering)
/// - batch pop for efficiency
/// - no per-task wakeups
#[derive(Debug)]
pub struct TimerWheel {
    schedule: BTreeMap<Instant, VecDeque<TimerEvent>>,
}

impl TimerWheel {
    pub fn new() -> Self {
        Self {
            schedule: BTreeMap::new(),
        }
    }

    /// Schedule a future event
    pub fn schedule(&mut self, delay: Duration, event: TimerEvent) {
        let at = Instant::now() + delay;

        self.schedule
            .entry(at)
            .or_insert_with(VecDeque::new)
            .push_back(event);
    }

    /// Schedule at exact time
    pub fn schedule_at(&mut self, at: Instant, event: TimerEvent) {
        self.schedule
            .entry(at)
            .or_insert_with(VecDeque::new)
            .push_back(event);
    }

    /// Pop all due events
    pub fn poll(&mut self) -> Vec<TimerEvent> {
        let now = Instant::now();

        let mut out = Vec::new();

        let due_keys: Vec<Instant> = self
            .schedule
            .keys()
            .take_while(|t| **t <= now)
            .cloned()
            .collect();

        for key in due_keys {
            if let Some(mut events) = self.schedule.remove(&key) {
                while let Some(ev) = events.pop_front() {
                    out.push(ev);
                }
            }
        }

        out
    }

    /// number of scheduled events
    pub fn len(&self) -> usize {
        self.schedule.len()
    }

    /// clear all timers for shutdown
    pub fn clear(&mut self) {
        self.schedule.clear();
    }
}
