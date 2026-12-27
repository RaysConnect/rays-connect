use std::sync::atomic::{AtomicU32, Ordering};

pub struct SessionManager {
    next_stream: AtomicU32,
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            next_stream: AtomicU32::new(1),
        }
    }

    pub fn allocate(&self) -> u32 {
        self.next_stream.fetch_add(1, Ordering::Relaxed)
    }
}
