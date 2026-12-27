use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Result returned by `insert()` after processing an incoming frame.
pub struct DeliveryResult {
    /// Ordered data chunks ready to be pushed to the SOCKS client.
    pub data: Vec<Vec<u8>>,
    /// `true` when the FIN has been delivered (all data up to FIN sequence consumed).
    pub stream_finished: bool,
}

#[derive(Debug, Clone)]
pub struct ReceiverBuffer {
    /// Next expected in‑order sequence number.
    next_seq: u32,
    /// Buffered out‑of‑order packets (seq -> payload).
    buffer: BTreeMap<u32, Vec<u8>>,
    /// Sequence number of the received FIN frame (if any).
    fin_seq: Option<u32>,
    /// Whether the stream has been fully delivered (FIN processed).
    finished: bool,
    /// When the current sequence gap was first observed.
    gap_since: Option<Instant>,
}

impl ReceiverBuffer {
    pub fn new() -> Self {
        Self {
            next_seq: 1,
            buffer: BTreeMap::new(),
            fin_seq: None,
            finished: false,
            gap_since: None,
        }
    }

    /// Initialize the receiver with a specific expected sequence number.
    ///
    /// Must be called when a CONNECTED frame is received (seq=1) to set the
    /// next expected data sequence to `next_seq` (usually 2).
    pub fn init(&mut self, next_seq: u32) -> DeliveryResult {
        self.next_seq = next_seq;
        self.gap_since = None;
        self.deliver_ready()
    }

    /// Insert a DATA frame (non‑empty payload) into the receiver.
    ///
    /// Returns ordered data chunks and a flag indicating whether the stream
    /// is now finished (all data + FIN delivered).
    pub fn insert(&mut self, seq: u32, data: Vec<u8>) -> DeliveryResult {
        if self.finished {
            return DeliveryResult {
                data: vec![],
                stream_finished: true,
            };
        }

        if seq < self.next_seq {
            return DeliveryResult {
                data: vec![],
                stream_finished: self.finished,
            };
        }

        if seq > self.next_seq {
            if self.buffer.len() >= crate::config::MAX_REORDER_BUFFER {
                return DeliveryResult {
                    data: vec![],
                    stream_finished: self.finished,
                };
            }
            if self.gap_since.is_none() {
                self.gap_since = Some(Instant::now());
            }
        }

        self.buffer.insert(seq, data);
        let result = self.deliver_ready();

        if self.gap_since.is_some() && self.buffer.is_empty() {
            self.gap_since = None;
        }

        result
    }

    fn deliver_ready(&mut self) -> DeliveryResult {
        if self.finished {
            return DeliveryResult {
                data: vec![],
                stream_finished: true,
            };
        }

        let mut delivered = Vec::new();
        while let Some(payload) = self.buffer.remove(&self.next_seq) {
            delivered.push(payload);
            self.next_seq += 1;

            if self.fin_seq == Some(self.next_seq - 1) {
                self.finished = true;
                break;
            }
        }

        if self.buffer.is_empty() && !self.finished {
            self.gap_since = None;
        }

        if !self.finished {
            if let Some(fin) = self.fin_seq {
                if self.next_seq > fin {
                    self.finished = true;
                } else if self.next_seq == fin {
                    self.finished = true;
                    self.next_seq = fin + 1;
                }
            }
        }

        DeliveryResult {
            data: delivered,
            stream_finished: self.finished,
        }
    }

    /// Register that a FIN frame with the given sequence number has been received.
    pub fn insert_fin(&mut self, seq: u32) -> DeliveryResult {
        if self.finished {
            return DeliveryResult {
                data: vec![],
                stream_finished: true,
            };
        }

        if self.fin_seq.is_some() {
            return self.deliver_ready();
        }

        self.fin_seq = Some(seq);

        if seq <= self.next_seq {
            self.finished = true;
            self.next_seq = seq + 1;
            self.gap_since = None;
            return DeliveryResult {
                data: vec![],
                stream_finished: true,
            };
        }

        if self.gap_since.is_none() {
            self.gap_since = Some(Instant::now());
        }

        let mut result = self.deliver_ready();
        if !result.stream_finished {
            if let Some(fin) = self.fin_seq {
                if self.next_seq == fin {
                    self.finished = true;
                    self.next_seq = fin + 1;
                    result.stream_finished = true;
                    self.gap_since = None;
                }
            }
        }
        result
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    pub fn buffer_size(&self) -> usize {
        self.buffer.len()
    }

    pub fn next_expected_seq(&self) -> u32 {
        self.next_seq
    }

    /// Highest sequence number received in order (None if nothing past CONNECTED yet).
    pub fn highest_contiguous_seq(&self) -> Option<u32> {
        if self.next_seq > crate::config::SEQ_DATA_START {
            Some(self.next_seq - 1)
        } else {
            None
        }
    }

    /// True when reorder buffer is over capacity and the gap has persisted long enough.
    pub fn should_abort(&self, max_buffer: usize, gap_timeout: Duration) -> bool {
        let Some(since) = self.gap_since else {
            return false;
        };
        if self.buffer.len() >= crate::config::MAX_REORDER_BUFFER {
            return since.elapsed() >= gap_timeout;
        }
        if self.buffer.len() <= max_buffer {
            return false;
        }
        since.elapsed() >= gap_timeout
    }
}
