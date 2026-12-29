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
static STDERR_LOG: OnceLock<bool> = OnceLock::new();
static EVENTS: Mutex<VecDeque<Event>> = Mutex::new(VecDeque::new());

pub(crate) fn record(carrier: u64, kind: &'static str) {
    let elapsed_ms = START.get_or_init(Instant::now).elapsed().as_millis() as u64;
    // Explicit, local troubleshooting only. Events contain no credentials,
    // target names or application bytes; normal clients perform no log I/O.
    if *STDERR_LOG.get_or_init(|| {
        let enabled =
            std::env::var_os("RAYS_TRANSPORT_LOG").as_deref() == Some(std::ffi::OsStr::new("1"));
        #[cfg(target_os = "android")]
        let enabled = enabled || android_logging_enabled();
        enabled
    }) {
        #[cfg(not(target_os = "android"))]
        eprintln!("transport elapsed_ms={elapsed_ms} carrier={carrier} event={kind}");
        #[cfg(target_os = "android")]
        android_log(elapsed_ms, carrier, kind);
    }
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

// Opt-in local Android diagnostics. The property is read once per process;
// ordinary releases perform no log I/O. Values contain lifecycle events only.
#[cfg(target_os = "android")]
fn android_logging_enabled() -> bool {
    unsafe extern "C" {
        fn __system_property_get(
            name: *const std::ffi::c_char,
            value: *mut std::ffi::c_char,
        ) -> std::ffi::c_int;
    }
    let mut value = [0 as std::ffi::c_char; 92];
    // Android property_get requires PROP_VALUE_MAX bytes and writes a terminator.
    unsafe {
        __system_property_get(c"debug.rays.transport_log".as_ptr(), value.as_mut_ptr()) == 1
            && value[0] == b'1' as std::ffi::c_char
    }
}
#[cfg(target_os = "android")]
fn android_log(elapsed_ms: u64, carrier: u64, kind: &str) {
    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(
            priority: std::ffi::c_int,
            tag: *const std::ffi::c_char,
            text: *const std::ffi::c_char,
        ) -> std::ffi::c_int;
    }
    if let Ok(text) = std::ffi::CString::new(format!(
        "transport elapsed_ms={elapsed_ms} carrier={carrier} event={kind}"
    )) {
        unsafe {
            __android_log_write(4, c"RaysTransport".as_ptr(), text.as_ptr());
        }
    }
}
