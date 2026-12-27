use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// A reusable packet buffer.
///
/// We avoid reallocations by keeping a fixed capacity buffer.
#[derive(Debug)]
pub struct PacketBuffer {
    pub data: Vec<u8>,
}

impl PacketBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            data: Vec::with_capacity(capacity),
        }
    }

    pub fn reset(&mut self) {
        self.data.clear();
    }

    pub fn write(&mut self, slice: &[u8]) {
        self.data.extend_from_slice(slice);
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }
}

/// Thread-safe packet pool.
///
/// This is intentionally simple and fast.
/// You can upgrade it later to shard-per-core for better performance.
#[derive(Debug)]
pub struct PacketPool {
    pool: VecDeque<PacketBuffer>,
    capacity: usize,
    buffer_size: usize,
}

impl PacketPool {
    /// Create pool with N buffers
    pub fn new(pool_size: usize, buffer_size: usize) -> Self {
        let mut pool = VecDeque::with_capacity(pool_size);

        for _ in 0..pool_size {
            pool.push_back(PacketBuffer::new(buffer_size));
        }

        Self {
            pool,
            capacity: pool_size,
            buffer_size,
        }
    }

    /// Acquire a buffer from pool
    pub fn acquire(&mut self) -> PacketBuffer {
        self.pool
            .pop_front()
            .unwrap_or_else(|| PacketBuffer::new(self.buffer_size))
    }

    /// Return buffer back to pool
    pub fn release(&mut self, mut buf: PacketBuffer) {
        if self.pool.len() < self.capacity {
            buf.reset();
            self.pool.push_back(buf);
        }
        // else drop silently (prevents unbounded growth)
    }
}

/// Shared pool wrapper (safe across tasks)
#[derive(Clone, Debug)]
pub struct SharedPacketPool {
    inner: Arc<Mutex<PacketPool>>,
}

impl SharedPacketPool {
    pub fn new(pool_size: usize, buffer_size: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PacketPool::new(pool_size, buffer_size))),
        }
    }

    pub fn acquire(&self) -> PacketBuffer {
        self.inner.lock().unwrap().acquire()
    }

    pub fn release(&self, buf: PacketBuffer) {
        self.inner.lock().unwrap().release(buf);
    }
}
