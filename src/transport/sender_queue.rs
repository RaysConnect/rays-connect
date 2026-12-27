use bytes::BytesMut;
use std::collections::VecDeque;

pub struct SendQueue {
    pub q: VecDeque<BytesMut>,
}

impl SendQueue {
    pub fn new() -> Self {
        Self { q: VecDeque::new() }
    }

    pub fn push(&mut self, pkt: BytesMut) {
        self.q.push_back(pkt);
    }

    pub fn pop(&mut self) -> Option<BytesMut> {
        self.q.pop_front()
    }

    pub fn is_empty(&self) -> bool {
        self.q.is_empty()
    }
}
