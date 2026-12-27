use std::collections::HashSet;

use dashmap::DashMap;

use crate::transport::congestion::CongestionControl;

/// Count streams with data in flight or queued for send (hot streams only).
pub fn count_hot_streams(
    congestion: &DashMap<u32, CongestionControl>,
    pending_per_stream: &DashMap<u32, usize>,
    queue_stream_ids: &HashSet<u32>,
    handshake_pending: &DashMap<u32, ()>,
) -> usize {
    let mut hot = HashSet::new();
    for entry in congestion.iter() {
        let stream_id = *entry.key();
        if handshake_pending.contains_key(&stream_id) {
            continue;
        }
        if entry.value().in_flight > 0 {
            hot.insert(stream_id);
        }
    }
    for entry in pending_per_stream.iter() {
        if *entry.value() > 0 {
            hot.insert(*entry.key());
        }
    }
    for stream_id in queue_stream_ids {
        hot.insert(*stream_id);
    }
    hot.len().max(1)
}

pub fn is_bulk_stream(
    stream_id: u32,
    congestion: &DashMap<u32, CongestionControl>,
    pending_per_stream: &DashMap<u32, usize>,
) -> bool {
    let threshold = crate::config::BULK_STREAM_CWND_EXEMPT_THRESHOLD;
    if pending_per_stream
        .get(&stream_id)
        .map(|e| *e >= threshold)
        .unwrap_or(false)
    {
        return true;
    }
    congestion
        .get(&stream_id)
        .map(|c| c.in_flight >= threshold)
        .unwrap_or(false)
}
