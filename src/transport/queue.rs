use std::collections::VecDeque;
use std::sync::Mutex;

/// Bounded MPSC queue optimized for packet pipelines.
///
/// Design goals:
/// - low contention
/// - batch dequeue (important for ICMP throughput)
/// - backpressure (drop or block safely)
#[derive(Debug)]
pub struct PacketQueue<T> {
    inner: Mutex<Inner<T>>,
    capacity: usize,
}

#[derive(Debug)]
struct Inner<T> {
    queue: VecDeque<T>,
}

impl<T> PacketQueue<T> {
    /// Create a bounded queue
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                queue: VecDeque::with_capacity(capacity),
            }),
            capacity,
        }
    }

    /// Enqueue item.
    ///
    /// Returns false if queue is full (backpressure signal).
    pub fn push(&self, item: T) -> bool {
        let mut inner = self.inner.lock().unwrap();

        if inner.queue.len() >= self.capacity {
            return false;
        }

        inner.queue.push_back(item);
        true
    }

    /// Non-blocking pop
    pub fn pop(&self) -> Option<T> {
        let mut inner = self.inner.lock().unwrap();
        inner.queue.pop_front()
    }

    /// Batch pop (VERY IMPORTANT for ICMP throughput)
    ///
    /// This reduces lock overhead dramatically.
    pub fn pop_batch(&self, max_items: usize) -> Vec<T> {
        let mut inner = self.inner.lock().unwrap();

        let mut out = Vec::with_capacity(max_items);

        for _ in 0..max_items {
            match inner.queue.pop_front() {
                Some(v) => out.push(v),
                None => break,
            }
        }

        out
    }

    /// Current size
    pub fn len(&self) -> usize {
        let inner = self.inner.lock().unwrap();
        inner.queue.len()
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.queue.is_empty()
    }

    /// Remaining capacity
    pub fn remaining(&self) -> usize {
        let inner = self.inner.lock().unwrap();
        self.capacity.saturating_sub(inner.queue.len())
    }
}
