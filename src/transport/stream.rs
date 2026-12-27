use std::collections::{HashMap, VecDeque};

#[derive(Clone)]
pub struct Stream {
    pub id: u32,
    send_seq: u32,
    recv_seq: u32,
    pub send_buffer: VecDeque<Vec<u8>>,
    pub recv_buffer: HashMap<u32, Vec<u8>>,
}

impl Stream {
    pub fn new(id: u32) -> Self {
        Self {
            id,
            send_seq: crate::config::SEQ_CONNECT,
            recv_seq: crate::config::SEQ_DATA_START,
            send_buffer: VecDeque::new(),
            recv_buffer: HashMap::new(),
        }
    }

    pub fn next_seq(&mut self) -> u32 {
        let seq = self.send_seq;
        self.send_seq += 1;
        seq
    }

    /// Advance the send sequence if it is still behind `next` (after splitting a frame).
    pub fn bump_send_seq(&mut self, next: u32) {
        if self.send_seq < next {
            self.send_seq = next;
        }
    }

    pub fn reset_seq(&mut self) {
        self.send_seq = 1;
        self.recv_seq = 1;
        self.send_buffer.clear();
        self.recv_buffer.clear();
    }

    pub fn push_send(&mut self, data: Vec<u8>) {
        self.send_buffer.push_back(data);
    }

    pub fn pop_send(&mut self) -> Option<Vec<u8>> {
        self.send_buffer.pop_front()
    }

    pub fn insert_recv(&mut self, seq: u32, data: Vec<u8>) {
        if seq >= self.recv_seq {
            self.recv_buffer.insert(seq, data);
        }
    }

    pub fn pop_ready_recv(&mut self) -> Option<Vec<u8>> {
        if let Some(data) = self.recv_buffer.remove(&self.recv_seq) {
            self.recv_seq += 1;
            Some(data)
        } else {
            None
        }
    }

    pub fn advance_recv_seq_if(&mut self, seq: u32) {
        if seq == self.recv_seq {
            self.recv_seq += 1;
        }
    }
}
