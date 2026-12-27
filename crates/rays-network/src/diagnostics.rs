//! Bounded, payload-free transport lifecycle diagnostics.
use serde::Serialize;
use std::{
    collections::VecDeque,
    sync::{Mutex, OnceLock},
    time::Instant,
};

#[derive(Clone, Serialize)]
pub struct Event {
    pub elapsed_ms: u64,
    pub carrier: u64,
    pub kind: &'static str,
}
static START: OnceLock<Instant> = OnceLock::new();
static EVENTS: Mutex<VecDeque<Event>> = Mutex::new(VecDeque::new());

pub(crate) fn record(carrier: u64, kind: &'static str) {
    let elapsed_ms = START.get_or_init(Instant::now).elapsed().as_millis() as u64;
    if let Ok(mut events) = EVENTS.lock() {
        if events.len() == 64 {
            events.pop_front();
        }
        events.push_back(Event {
            elapsed_ms,
            carrier,
            kind,
        });
    }
}
pub fn snapshot() -> Vec<Event> {
    EVENTS
        .lock()
        .map(|events| events.iter().cloned().collect())
        .unwrap_or_default()
}
