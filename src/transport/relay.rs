use bytes::BytesMut;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::icmp::protocol::{
    build_echo_request, wrap_tunnel_payload, MARKER_REPLY, MARKER_REQUEST,
};
use crate::icmp::socket::IcmpSocket;
use crate::transport::frame::{
    decode_frame, encode_frame, encode_path_frame, FrameHeader, PathPayloadV1, FRAME_FLAG_ACK,
    FRAME_FLAG_CLOSE, FRAME_FLAG_CONNECT, FRAME_FLAG_CONNECTED, FRAME_FLAG_DATA, FRAME_FLAG_FIN,
    FRAME_FLAG_NACK,
};
use crate::transport::path_config::{PathConfig, SharedPathConfig};
use crate::transport::reciever::ReceiverBuffer;
use crate::transport::retransmit::RetransmissionQueue;
use crate::transport::sender::{OutboundPacket, SenderEngine};

use super::stream::Stream;
use dashmap::DashMap;
use tokio::sync::{mpsc::UnboundedSender, Notify, OwnedSemaphorePermit};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct TargetFailState {
    pub failures: u32,
    pub last_fail: Instant,
}

#[derive(Debug, Clone)]
struct PendingDataAck {
    highest_seq: u32,
    count: u32,
    first_at: Instant,
    client_addr: std::net::SocketAddr,
}

pub struct Relay {
    pub streams: Arc<DashMap<u32, Stream>>,
    pub clients: Arc<DashMap<u32, UnboundedSender<Vec<u8>>>>,
    pub socket: Arc<IcmpSocket>,
    pub sender: Arc<SenderEngine>,
    pub congestion: Arc<DashMap<u32, super::congestion::CongestionControl>>,
    pub retransmit: Arc<DashMap<u32, RetransmissionQueue>>,
    pub receivers: Arc<DashMap<u32, ReceiverBuffer>>,
    pub finished_streams: Arc<DashMap<u32, bool>>,
    pub fin_received_streams: Arc<DashMap<u32, bool>>,
    /// Notified when the remote side sends CONNECTED for a stream.
    pub tunnel_ready: Arc<DashMap<u32, Arc<Notify>>>,
    /// Set when CONNECTED has been processed — distinct from receivers (which
    /// may exist before init when DATA arrives out of order).
    tunnel_established: Arc<DashMap<u32, ()>>,
    icmp_seq: Arc<DashMap<u32, u32>>,
    /// Global ICMP echo sequence counter (one id for all streams — see ICMP_TUNNEL_ID).
    global_icmp_seq: Arc<AtomicU32>,
    pub failed_targets: Arc<DashMap<String, TargetFailState>>,
    /// Tracks the last NACK sent per stream: (missing_seq, sent_at).
    /// Used to suppress duplicate NACKs within a short window.
    last_nack: Arc<DashMap<u32, (u32, Instant)>>,
    /// SOCKS stream cancellation (client side) for circuit-breaker aborts.
    stream_cancel: Arc<DashMap<u32, CancellationToken>>,
    /// Optional encryption layer (ChaCha20-Poly1305 + dynamic padding).
    /// When Some, every outgoing frame payload is encrypted and every
    /// incoming payload is decrypted before parsing.
    pub crypto: Option<Arc<crate::crypto::EncryptionLayer>>,
    throughput_mode: bool,
    path_config: SharedPathConfig,
    pending_data_acks: Arc<DashMap<u32, PendingDataAck>>,
    /// Holds ICMP handshake pacing permits until CONNECTED or cleanup (client only).
    handshake_slots: Arc<DashMap<u32, OwnedSemaphorePermit>>,
}

impl Relay {
    pub fn new(
        socket: Arc<IcmpSocket>,
        sender: Arc<SenderEngine>,
        crypto: Option<Arc<crate::crypto::EncryptionLayer>>,
        throughput_mode: bool,
        path_config: SharedPathConfig,
    ) -> Arc<Self> {
        if crypto.is_some() {
            tracing::info!("relay: encryption enabled (ChaCha20-Poly1305 + dynamic padding)");
        } else {
            tracing::info!("relay: encryption disabled (plaintext mode)");
        }
        if throughput_mode {
            tracing::info!("relay: throughput mode enabled (deferred bulk ACKs, larger cwnd)");
        }
        let pending_data_acks = Arc::new(DashMap::new());
        let relay = Arc::new(Self {
            streams: Arc::new(DashMap::new()),
            clients: Arc::new(DashMap::new()),
            socket,
            sender,
            congestion: Arc::new(DashMap::new()),
            retransmit: Arc::new(DashMap::new()),
            receivers: Arc::new(DashMap::new()),
            finished_streams: Arc::new(DashMap::new()),
            fin_received_streams: Arc::new(DashMap::new()),
            tunnel_ready: Arc::new(DashMap::new()),
            tunnel_established: Arc::new(DashMap::new()),
            icmp_seq: Arc::new(DashMap::new()),
            global_icmp_seq: Arc::new(AtomicU32::new(1)),
            failed_targets: Arc::new(DashMap::new()),
            last_nack: Arc::new(DashMap::new()),
            stream_cancel: Arc::new(DashMap::new()),
            crypto,
            throughput_mode,
            path_config,
            pending_data_acks: pending_data_acks.clone(),
            handshake_slots: Arc::new(DashMap::new()),
        });
        if relay.effective_ack_deferral() {
            let relay_task = relay.clone();
            let pending_task = pending_data_acks;
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(5));
                loop {
                    interval.tick().await;
                    relay_task.flush_expired_data_acks(&pending_task);
                }
            });
        }
        relay
    }

    pub fn throughput_mode(&self) -> bool {
        self.throughput_mode
    }

    pub fn path_config(&self) -> SharedPathConfig {
        self.path_config.clone()
    }

    pub fn chunk_plaintext(&self) -> usize {
        self.path_config
            .read()
            .map(|c| c.chunk_plaintext)
            .unwrap_or(crate::config::PATH_PROBE_MIN_CHUNK)
    }

    pub fn max_encrypted_wire(&self) -> usize {
        self.path_config
            .read()
            .map(|c| c.max_encrypted_wire)
            .unwrap_or_else(|_| {
                PathConfig::worst_case_wire_size(
                    crate::config::PATH_PROBE_MIN_CHUNK,
                    self.crypto.is_some(),
                )
            })
    }

    pub fn path_probe_ok(&self) -> bool {
        self.path_config.read().map(|c| c.probe_ok).unwrap_or(false)
    }

    fn effective_throughput_mode(&self) -> bool {
        self.throughput_mode
            || self
                .path_config
                .read()
                .map(|c| c.throughput_ack_coalesce)
                .unwrap_or(false)
    }

    pub fn piggyback_acks_enabled(&self) -> bool {
        self.throughput_mode
            || self
                .path_config
                .read()
                .map(|c| c.piggyback_acks)
                .unwrap_or(false)
    }

    fn effective_ack_deferral(&self) -> bool {
        self.piggyback_acks_enabled() || self.effective_throughput_mode()
    }

    fn take_piggyback_ack(&self, stream_id: u32) -> u32 {
        if !self.piggyback_acks_enabled() {
            return 0;
        }
        self.pending_data_acks
            .remove(&stream_id)
            .map(|(_, state)| state.highest_seq)
            .unwrap_or(0)
    }

    pub fn pending_ack_count(&self) -> usize {
        self.pending_data_acks.len()
    }

    fn flush_expired_data_acks(&self, pending: &DashMap<u32, PendingDataAck>) {
        let max_delay = Duration::from_millis(crate::config::ACK_COALESCE_MAX_DELAY_MS);
        let now = Instant::now();
        let to_flush: Vec<u32> = pending
            .iter()
            .filter(|entry| {
                entry.count >= crate::config::ACK_COALESCE_MAX_PACKETS
                    || now.duration_since(entry.first_at) >= max_delay
            })
            .map(|entry| *entry.key())
            .collect();
        for stream_id in to_flush {
            if let Some((_, state)) = pending.remove(&stream_id) {
                self.send_immediate_ack(stream_id, state.highest_seq, state.client_addr);
            }
        }
    }

    pub fn send_immediate_ack(
        &self,
        stream_id: u32,
        ack_seq: u32,
        client_addr: std::net::SocketAddr,
    ) {
        let ack_frame = encode_frame(
            FrameHeader {
                stream_id,
                seq: 0,
                ack: ack_seq,
                flags: FRAME_FLAG_ACK,
                length: 0,
            },
            &[],
        );
        let relay = self.clone();
        tokio::spawn(async move {
            relay.send_raw_ack(client_addr, &ack_frame).await;
        });
    }

    fn queue_data_ack(
        &self,
        stream_id: u32,
        seq: u32,
        client_addr: std::net::SocketAddr,
        payload_len: usize,
    ) {
        if self.piggyback_acks_enabled() {
            if payload_len <= crate::config::PRIORITY_DATA_MAX_BYTES {
                self.send_immediate_ack(stream_id, seq, client_addr);
                return;
            }
            let now = Instant::now();
            let max_packets = crate::config::ACK_COALESCE_MAX_PACKETS;
            let should_flush = {
                let mut entry = self
                    .pending_data_acks
                    .entry(stream_id)
                    .or_insert(PendingDataAck {
                        highest_seq: seq,
                        count: 0,
                        first_at: now,
                        client_addr,
                    });
                if seq > entry.highest_seq {
                    entry.highest_seq = seq;
                }
                entry.client_addr = client_addr;
                entry.count += 1;
                entry.count >= max_packets
            };
            if should_flush {
                if let Some((_, state)) = self.pending_data_acks.remove(&stream_id) {
                    self.send_immediate_ack(stream_id, state.highest_seq, state.client_addr);
                }
            }
            return;
        }

        if !self.effective_throughput_mode()
            || payload_len <= crate::config::PRIORITY_DATA_MAX_BYTES
        {
            self.send_immediate_ack(stream_id, seq, client_addr);
            return;
        }

        let max_packets = crate::config::ACK_COALESCE_MAX_PACKETS;
        let max_delay = Duration::from_millis(crate::config::ACK_COALESCE_MAX_DELAY_MS);
        let now = Instant::now();

        let should_flush = {
            let mut entry = self
                .pending_data_acks
                .entry(stream_id)
                .or_insert(PendingDataAck {
                    highest_seq: seq,
                    count: 0,
                    first_at: now,
                    client_addr,
                });
            if seq > entry.highest_seq {
                entry.highest_seq = seq;
            }
            entry.count += 1;
            entry.client_addr = client_addr;
            entry.count >= max_packets || now.duration_since(entry.first_at) >= max_delay
        };

        if should_flush {
            if let Some((_, state)) = self.pending_data_acks.remove(&stream_id) {
                self.send_immediate_ack(stream_id, state.highest_seq, state.client_addr);
            }
        }
    }

    pub fn register_stream_cancel(&self, stream_id: u32, token: CancellationToken) {
        self.stream_cancel.insert(stream_id, token);
    }

    fn abort_stream(&self, stream_id: u32, reason: &str) {
        tracing::warn!(stream_id, reason, "relay circuit breaker: aborting stream");
        if let Some((_, token)) = self.stream_cancel.remove(&stream_id) {
            token.cancel();
        }
        self.cleanup_stream_maps(stream_id);
    }

    pub fn register_tunnel_waiter(&self, stream_id: u32) -> Arc<Notify> {
        let notify = Arc::new(Notify::new());
        self.tunnel_ready.insert(stream_id, notify.clone());
        notify
    }

    fn notify_tunnel_ready(&self, stream_id: u32) {
        if let Some((_, notify)) = self.tunnel_ready.remove(&stream_id) {
            notify.notify_waiters();
        }
    }

    fn mark_tunnel_established(&self, stream_id: u32) {
        self.tunnel_established.insert(stream_id, ());
        self.notify_tunnel_ready(stream_id);
    }

    pub fn is_tunnel_established(&self, stream_id: u32) -> bool {
        self.tunnel_established.contains_key(&stream_id)
    }

    pub fn clear_tunnel_established(&self, stream_id: u32) {
        self.tunnel_established.remove(&stream_id);
    }

    fn deliver_to_socks_client(&self, stream_id: u32, chunks: Vec<Vec<u8>>) {
        if chunks.is_empty() {
            return;
        }
        let Some(tx) = self.clients.get(&stream_id) else {
            return;
        };
        for chunk in chunks {
            if tx.send(chunk).is_err() {
                tracing::debug!(stream_id, "socks client channel closed");
                break;
            }
        }
    }

    /// Drop receiver state for streams whose SOCKS/TCP side is already gone.
    pub fn purge_orphan_receivers(&self) -> usize {
        let orphans: Vec<u32> = self
            .receivers
            .iter()
            .filter(|entry| {
                let id = *entry.key();
                !self.clients.contains_key(&id) && !self.streams.contains_key(&id)
            })
            .map(|entry| *entry.key())
            .collect();
        for stream_id in &orphans {
            self.receivers.remove(stream_id);
            self.last_nack.remove(stream_id);
            self.icmp_seq.remove(stream_id);
        }
        orphans.len()
    }

    pub fn store_handshake_slot(&self, stream_id: u32, permit: OwnedSemaphorePermit) {
        self.handshake_slots.insert(stream_id, permit);
    }

    pub fn release_handshake_slot(&self, stream_id: u32) {
        self.handshake_slots.remove(&stream_id);
    }

    pub fn handshake_inflight_count(&self) -> usize {
        self.handshake_slots.len()
    }

    fn cleanup_stream_maps(&self, stream_id: u32) {
        self.release_handshake_slot(stream_id);
        self.clients.remove(&stream_id);
        self.receivers.remove(&stream_id);
        self.streams.remove(&stream_id);
        self.finished_streams.insert(stream_id, true);
        self.fin_received_streams.remove(&stream_id);
        // Notify any waiter that is still blocking on tunnel_ready (e.g. socks5
        // handle_client waiting for CONNECTED when server sends FIN instead).
        // This prevents a 15-second hang when the server fast-fails a stream.
        self.notify_tunnel_ready(stream_id);
        self.tunnel_established.remove(&stream_id);
        self.icmp_seq.remove(&stream_id);
        self.last_nack.remove(&stream_id);
        self.stream_cancel.remove(&stream_id);
        let sender = self.sender.clone();
        tokio::spawn(async move {
            sender.cleanup_stream(stream_id).await;
        });
    }

    /// Fast-fail only after repeated connect failures (one timeout must not kill YouTube page load).
    pub fn is_target_failed(&self, target: &str) -> bool {
        if let Some(entry) = self.failed_targets.get(target) {
            let state = entry.value();
            state.failures >= crate::config::FAILED_TARGET_MIN_FAILURES
                && state.last_fail.elapsed()
                    < Duration::from_secs(crate::config::FAILED_TARGET_BLOCK_SECS)
        } else {
            false
        }
    }

    /// Record a connect failure for this target.
    pub fn mark_target_failed(&self, target: &str) {
        let mut entry = self
            .failed_targets
            .entry(target.to_string())
            .or_insert(TargetFailState {
                failures: 0,
                last_fail: Instant::now() - Duration::from_secs(3600),
            });
        entry.failures = entry.failures.saturating_add(1);
        entry.last_fail = Instant::now();
    }

    pub fn has_received_fin(&self, stream_id: u32) -> bool {
        self.fin_received_streams.contains_key(&stream_id)
    }

    /// Send a frame through the reliable sender engine (used for DATA, CONNECT, CONNECTED, FIN).
    /// Now synchronous and non-blocking because the sender uses an unbounded channel.
    pub fn send_frame(
        &self,
        addr: std::net::SocketAddr,
        frame: BytesMut,
        icmp_type: u8,
        stream_id: u32,
    ) -> anyhow::Result<()> {
        self.send_frame_with_icmp(addr, frame, icmp_type, stream_id, 0, 0)
    }

    /// Like send_frame but also sets the ICMP (id, seq) to include in the packet header.
    /// Used on the client side where we pick our own id/seq to send to the server.
    pub fn send_frame_with_icmp(
        &self,
        addr: std::net::SocketAddr,
        frame: BytesMut,
        icmp_type: u8,
        stream_id: u32,
        icmp_id: u16,
        icmp_seq: u16,
    ) -> anyhow::Result<()> {
        let frame_seq = if frame.len() >= 15 {
            u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]])
        } else {
            0
        };

        // send_frame_with_icmp is only called on the client side (send_frame_client,
        // send_frame).  Client→server packets always use MARKER_REQUEST.
        let marker = MARKER_REQUEST;
        let _ = icmp_type; // kept in signature for compatibility, direction is via MARKER now

        // Wrap INFR magic + marker inside the encrypted payload so there are no
        // plaintext fingerprints visible to DPI — only opaque random-looking bytes.
        let plaintext = wrap_tunnel_payload(marker, &frame);
        let data = match &self.crypto {
            Some(crypto) => crypto.encrypt(&plaintext),
            None => plaintext,
        };

        if data.len() > self.max_encrypted_wire() {
            tracing::warn!(
                size = data.len(),
                max = self.max_encrypted_wire(),
                stream_id,
                frame_seq,
                "encrypted ICMP exceeds wire cap"
            );
        }

        let pkt = OutboundPacket {
            stream_id,
            seq: frame_seq,
            icmp_id,
            icmp_seq,
            data,
            created_at: std::time::Instant::now(),
            dst: addr,
            icmp_type,
            high_priority: crate::transport::frame::frame_is_high_priority(&frame),
        };

        self.sender.send(pkt)?;
        Ok(())
    }

    /// Client→server send: one shared ICMP id and a global incrementing seq so
    /// NAT/k8s does not remap per-stream ids into conflicting state entries.
    pub fn send_frame_client(
        &self,
        addr: std::net::SocketAddr,
        frame: BytesMut,
        icmp_type: u8,
        stream_id: u32,
    ) -> anyhow::Result<()> {
        // Defensive split: old images or large SOCKS reads must not emit >MTU ICMP blobs.
        if let Some((hdr, payload)) = decode_frame(&frame) {
            let max_chunk = self.chunk_plaintext();
            if hdr.flags & FRAME_FLAG_DATA != 0 && payload.len() > max_chunk {
                tracing::warn!(
                    stream_id,
                    payload_len = payload.len(),
                    max = max_chunk,
                    "splitting oversized DATA frame"
                );
                let mut seq = hdr.seq;
                for chunk in payload.chunks(max_chunk) {
                    let (chunk_frame, _) =
                        self.build_data_frame_with_seq(stream_id, chunk.to_vec(), seq);
                    let icmp_id = crate::config::ICMP_TUNNEL_ID;
                    let icmp_seq = self.global_icmp_seq.fetch_add(1, Ordering::Relaxed) as u16;
                    self.send_frame_with_icmp(
                        addr,
                        chunk_frame,
                        icmp_type,
                        stream_id,
                        icmp_id,
                        icmp_seq,
                    )?;
                    seq += 1;
                }
                if let Some(mut s) = self.streams.get_mut(&stream_id) {
                    s.bump_send_seq(seq);
                }
                return Ok(());
            }
        }

        let icmp_id = crate::config::ICMP_TUNNEL_ID;
        let icmp_seq = self.global_icmp_seq.fetch_add(1, Ordering::Relaxed) as u16;
        self.send_frame_with_icmp(addr, frame, icmp_type, stream_id, icmp_id, icmp_seq)
    }

    /// Send CONNECT immediately, bypassing the fair-scheduler queue.
    pub async fn send_connect_frame(
        &self,
        addr: std::net::SocketAddr,
        frame: BytesMut,
        icmp_type: u8,
        stream_id: u32,
    ) -> anyhow::Result<()> {
        let frame_seq = if frame.len() >= 15 {
            u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]])
        } else {
            0
        };

        let icmp_id = crate::config::ICMP_TUNNEL_ID;
        let icmp_seq = self.global_icmp_seq.fetch_add(1, Ordering::Relaxed) as u16;
        let plaintext = wrap_tunnel_payload(MARKER_REQUEST, &frame);
        let data = match &self.crypto {
            Some(crypto) => crypto.encrypt(&plaintext),
            None => plaintext,
        };

        let pkt = OutboundPacket {
            stream_id,
            seq: frame_seq,
            icmp_id,
            icmp_seq,
            data,
            created_at: Instant::now(),
            dst: addr,
            icmp_type,
            high_priority: true,
        };
        self.sender.send_handshake_immediate(pkt).await
    }

    /// Send CONNECTED immediately, bypassing the fair-scheduler queue.
    pub async fn send_connected_frame(
        &self,
        addr: std::net::SocketAddr,
        stream_id: u32,
        icmp_id: u16,
        icmp_seq: u16,
    ) -> anyhow::Result<()> {
        self.send_connected_frame_with_wire_id(addr, stream_id, stream_id, icmp_id, icmp_seq)
            .await
    }

    /// Server variant that uses a private internal stream ID for local state while
    /// preserving the client's stream ID in the protocol frame.
    pub async fn send_connected_frame_with_wire_id(
        &self,
        addr: std::net::SocketAddr,
        stream_id: u32,
        wire_stream_id: u32,
        icmp_id: u16,
        icmp_seq: u16,
    ) -> anyhow::Result<()> {
        let (frame, seq) = self.build_connected_frame(stream_id);
        let mut frame = frame;
        frame[..4].copy_from_slice(&wire_stream_id.to_be_bytes());
        let plaintext = wrap_tunnel_payload(MARKER_REPLY, &frame);
        let data = match &self.crypto {
            Some(crypto) => crypto.encrypt(&plaintext),
            None => plaintext,
        };

        let pkt = OutboundPacket {
            stream_id,
            seq,
            icmp_id,
            icmp_seq,
            data,
            created_at: Instant::now(),
            dst: addr,
            icmp_type: crate::config::ICMP_TUNNEL_REPLY,
            high_priority: true,
        };
        self.sender.send_handshake_immediate(pkt).await
    }

    pub fn has_receiver(&self, stream_id: u32) -> bool {
        self.receivers.contains_key(&stream_id)
    }

    /// Send a raw ICMP packet directly, bypassing the sender engine (used for ACKs only).
    async fn send_raw_ack(&self, addr: std::net::SocketAddr, payload: &[u8]) {
        let icmp_seq = self.global_icmp_seq.fetch_add(1, Ordering::Relaxed) as u16;
        // ACKs always flow client→server, so always MARKER_REQUEST and echo-request (type 8).
        let plaintext = wrap_tunnel_payload(MARKER_REQUEST, payload);
        let encrypted;
        let wire_payload: &[u8] = match &self.crypto {
            Some(crypto) => {
                encrypted = crypto.encrypt(&plaintext);
                &encrypted
            }
            None => &plaintext,
        };
        let packet = build_echo_request(crate::config::ICMP_TUNNEL_ID, icmp_seq, wire_payload);
        if let Err(e) = self.socket.send_to(&packet, addr).await {
            tracing::warn!(?e, "failed to send raw ACK");
        }
    }

    /// Process an already-decrypted, INFR+marker-stripped frame.
    /// Called by the client receive loop after it has done the decryption and
    /// tunnel-header validation itself.
    pub async fn handle_incoming(&self, frame_data: &[u8], client_addr: std::net::SocketAddr) {
        let data = frame_data;

        if let Some((hdr, payload)) = decode_frame(data) {
            let stream_id = hdr.stream_id;
            tracing::trace!(
                flags = hdr.flags,
                seq = hdr.seq,
                size = payload.len(),
                stream_id,
                "relay handling frame"
            );

            // NACK – trigger retransmission on the sender side.
            if hdr.flags & FRAME_FLAG_NACK != 0 {
                if payload.len() >= 4 {
                    let seq = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    let sender = self.sender.clone();
                    tokio::spawn(async move {
                        sender.on_nack(stream_id, seq).await;
                    });
                }
                return;
            }

            // ACK – acknowledge sent packets.
            if hdr.flags & FRAME_FLAG_ACK != 0 {
                tracing::trace!(stream_id, ack = hdr.ack, "received ACK");
                self.sender.on_ack(stream_id, hdr.ack).await;
                return;
            }

            // Path probe replies (stream_id = 0) — handled during probe only.
            if stream_id == crate::config::PATH_CONTROL_STREAM_ID
                && hdr.flags & crate::transport::frame::FRAME_FLAG_PATH != 0
            {
                tracing::trace!(seq = hdr.seq, "ignoring PATH frame on client relay");
                return;
            }

            // CONNECTED – initialise the receiver buffer, flush any buffered data, and ACK.
            if hdr.flags & FRAME_FLAG_CONNECTED != 0 {
                tracing::info!(stream_id, "tunnel CONNECTED");

                self.sender.complete_handshake(stream_id).await;
                self.release_handshake_slot(stream_id);

                // Use a block scope so the entry guard (write lock on the receivers shard)
                // is dropped before cleanup_stream_maps tries to remove the same entry.
                // Holding the guard across cleanup_stream_maps would deadlock.
                let (result, buffered_data_ack) = {
                    let mut receiver = self
                        .receivers
                        .entry(stream_id)
                        .or_insert(ReceiverBuffer::new());
                    let result = receiver.init(crate::config::SEQ_DATA_START);
                    let buffered_data_ack = receiver.highest_contiguous_seq();
                    (result, buffered_data_ack)
                };

                self.mark_tunnel_established(stream_id);
                self.deliver_to_socks_client(stream_id, result.data);

                if result.stream_finished {
                    self.cleanup_stream_maps(stream_id);
                    tracing::info!(stream_id, "stream finished via CONNECTED");
                }

                // ACK CONNECTED (no reliability needed).
                self.send_immediate_ack(stream_id, hdr.seq, client_addr);
                // DATA may have arrived before CONNECTED; ack contiguous buffered seqs now.
                if let Some(seq) = buffered_data_ack {
                    self.send_immediate_ack(stream_id, seq, client_addr);
                }

                return;
            }

            // DATA frame – deliver to receiver.
            if hdr.flags & FRAME_FLAG_DATA != 0 {
                if hdr.ack != 0 {
                    self.sender.on_ack(stream_id, hdr.ack).await;
                }

                tracing::trace!(
                    stream_id,
                    seq = hdr.seq,
                    size = payload.len(),
                    "client DATA"
                );

                // Check if stream is already finished
                if self.finished_streams.contains_key(&stream_id) {
                    tracing::debug!(stream_id, "ignoring DATA for finished stream");
                    return;
                }

                // Use a block so the receivers entry guard (write lock on that shard)
                // is dropped before we call cleanup_stream_maps or tokio::spawn.
                // Holding the guard across either call causes a DashMap self-deadlock.
                let (
                    result,
                    nack_info,
                    should_abort,
                    buffer_depth_at_abort,
                    gap_timeout,
                    ack_before,
                ) = {
                    let mut receiver = self
                        .receivers
                        .entry(stream_id)
                        .or_insert(ReceiverBuffer::new());

                    let expected_seq = receiver.next_expected_seq();
                    let ack_before = expected_seq.saturating_sub(1);

                    // Decide whether to send a NACK (throttled per missing sequence).
                    let buffer_depth = receiver.buffer_size();
                    let nack_info: Option<u32> = if hdr.seq > expected_seq {
                        let missing_seq = expected_seq;
                        if buffer_depth >= crate::config::NACK_UNTHROTTLED_BUFFER {
                            Some(missing_seq)
                        } else {
                            let throttle_ms =
                                if buffer_depth >= crate::config::CIRCUIT_BREAKER_BUFFER / 4 {
                                    crate::config::NACK_THROTTLE_BURST_MS
                                } else {
                                    crate::config::NACK_THROTTLE_MS
                                };
                            let mut nack_entry = self
                                .last_nack
                                .entry(stream_id)
                                .or_insert((0, Instant::now() - Duration::from_secs(1)));
                            let (last_seq, last_time) = *nack_entry;
                            if last_seq != missing_seq
                                || last_time.elapsed() >= Duration::from_millis(throttle_ms)
                            {
                                *nack_entry = (missing_seq, Instant::now());
                                Some(missing_seq)
                            } else {
                                None
                            }
                        }
                    } else {
                        None
                    };

                    let result = receiver.insert(hdr.seq, payload.to_vec());
                    let gap_floor =
                        Duration::from_secs(crate::config::gap_abort_timeout_secs(buffer_depth));
                    let gap_timeout = self
                        .sender
                        .stream_rto(stream_id)
                        .saturating_mul(16)
                        .max(gap_floor);
                    let depth = receiver.buffer_size();
                    let should_abort =
                        receiver.should_abort(crate::config::CIRCUIT_BREAKER_BUFFER, gap_timeout);
                    (
                        result,
                        nack_info,
                        should_abort,
                        depth,
                        gap_timeout,
                        ack_before,
                    )
                }; // receivers write lock released here

                if should_abort {
                    tracing::warn!(
                        stream_id,
                        buffer_depth = buffer_depth_at_abort,
                        ?gap_timeout,
                        "reorder buffer gap timeout — aborting stream"
                    );
                    self.abort_stream(stream_id, "reorder buffer gap timeout");
                    return;
                }

                if let Some(missing_seq) = nack_info {
                    tracing::debug!(
                        stream_id,
                        missing_seq,
                        got = hdr.seq,
                        "relay gap, sending NACK"
                    );
                    let nack_frame = encode_frame(
                        FrameHeader {
                            stream_id,
                            seq: 0,
                            ack: 0,
                            flags: FRAME_FLAG_NACK,
                            length: 4,
                        },
                        &missing_seq.to_be_bytes(),
                    );
                    let relay = self.clone();
                    tokio::spawn(async move {
                        relay.send_raw_ack(client_addr, &nack_frame).await;
                    });
                }

                self.deliver_to_socks_client(stream_id, result.data);

                if result.stream_finished {
                    self.cleanup_stream_maps(stream_id);
                    tracing::info!(stream_id, "stream finished via DATA");
                }

                // ACK only when the in-order frontier advances. Out-of-order DATA must not
                // ACK or cumulative clearing on the sender drops the missing gap seq.
                let ack_after = self
                    .receivers
                    .get(&stream_id)
                    .map(|r| r.next_expected_seq().saturating_sub(1))
                    .unwrap_or(ack_before);
                if ack_after > ack_before {
                    self.queue_data_ack(stream_id, ack_after, client_addr, payload.len());
                }
                return;
            }

            // FIN / CLOSE – signal end of stream and ACK.
            if hdr.flags & (FRAME_FLAG_FIN | FRAME_FLAG_CLOSE) != 0 {
                tracing::debug!(stream_id, seq = hdr.seq, "relay FIN/CLOSE");

                self.fin_received_streams.insert(stream_id, true);

                // Block scope: release the receivers write lock before calling
                // cleanup_stream_maps (which calls receivers.remove) to avoid deadlock.
                let result = {
                    let mut receiver = self
                        .receivers
                        .entry(stream_id)
                        .or_insert(ReceiverBuffer::new());
                    receiver.insert_fin(hdr.seq)
                }; // write lock released here

                self.deliver_to_socks_client(stream_id, result.data);

                if result.stream_finished {
                    self.cleanup_stream_maps(stream_id);
                    tracing::info!(stream_id, "stream finished via FIN");
                }

                self.send_immediate_ack(stream_id, hdr.seq, client_addr);

                return;
            }
        }
    }

    // ---- Helpers for building frames ----
    pub fn build_data_frame(&self, stream_id: u32, payload: Vec<u8>) -> (BytesMut, u32) {
        let mut stream = self
            .streams
            .entry(stream_id)
            .or_insert(Stream::new(stream_id));
        let seq = stream.next_seq();
        let ack = self.take_piggyback_ack(stream_id);

        let frame = encode_frame(
            FrameHeader {
                stream_id,
                seq,
                ack,
                flags: FRAME_FLAG_DATA,
                length: payload.len() as u16,
            },
            &payload,
        );
        (frame, seq)
    }

    pub fn build_data_frame_with_seq(
        &self,
        stream_id: u32,
        payload: Vec<u8>,
        seq: u32,
    ) -> (BytesMut, u32) {
        let ack = self.take_piggyback_ack(stream_id);
        let frame = encode_frame(
            FrameHeader {
                stream_id,
                seq,
                ack,
                flags: FRAME_FLAG_DATA,
                length: payload.len() as u16,
            },
            &payload,
        );
        (frame, seq)
    }

    pub fn record_piggyback_ack(
        &self,
        stream_id: u32,
        seq: u32,
        client_addr: std::net::SocketAddr,
    ) {
        if !self.piggyback_acks_enabled() {
            self.send_immediate_ack(stream_id, seq, client_addr);
            return;
        }
        let now = Instant::now();
        let max_packets = crate::config::ACK_COALESCE_MAX_PACKETS;
        let should_flush = {
            let mut entry = self
                .pending_data_acks
                .entry(stream_id)
                .or_insert(PendingDataAck {
                    highest_seq: seq,
                    count: 0,
                    first_at: now,
                    client_addr,
                });
            if seq > entry.highest_seq {
                entry.highest_seq = seq;
            }
            entry.client_addr = client_addr;
            entry.count += 1;
            entry.count >= max_packets
        };
        if should_flush {
            if let Some((_, state)) = self.pending_data_acks.remove(&stream_id) {
                self.send_immediate_ack(stream_id, state.highest_seq, state.client_addr);
            }
        }
    }

    pub fn build_close_frame(&self, stream_id: u32) -> (BytesMut, u32) {
        let mut stream = self
            .streams
            .entry(stream_id)
            .or_insert(Stream::new(stream_id));
        let seq = stream.next_seq();
        let frame = encode_frame(
            FrameHeader {
                stream_id,
                seq,
                ack: 0,
                flags: FRAME_FLAG_CLOSE | FRAME_FLAG_FIN,
                length: 0,
            },
            &[],
        );
        (frame, seq)
    }

    pub fn build_connect_frame(&self, stream_id: u32, target: &str) -> (BytesMut, u32) {
        let mut stream = self
            .streams
            .entry(stream_id)
            .or_insert(Stream::new(stream_id));
        let seq = stream.next_seq();
        let payload = target.as_bytes();
        let frame = encode_frame(
            FrameHeader {
                stream_id,
                seq,
                ack: 0,
                flags: FRAME_FLAG_CONNECT,
                length: payload.len() as u16,
            },
            payload,
        );
        (frame, seq)
    }

    pub fn build_connected_frame(&self, stream_id: u32) -> (BytesMut, u32) {
        let seq = crate::config::SEQ_CONNECTED;
        let frame = encode_frame(
            FrameHeader {
                stream_id,
                seq,
                ack: 0,
                flags: FRAME_FLAG_CONNECTED,
                length: 0,
            },
            &[],
        );
        (frame, seq)
    }

    /// Client→server path probe/config (stream_id = 0), direct ICMP send.
    pub async fn send_path_frame_direct(
        &self,
        addr: std::net::SocketAddr,
        payload: &PathPayloadV1,
    ) -> anyhow::Result<()> {
        let target = if payload.max_wire > 0 {
            Some(payload.max_wire as usize)
        } else {
            None
        };
        self.send_path_probe_inner(addr, payload, target, true)
            .await
    }

    /// Client→server path probe at an exact ICMP payload size (MTU ramp).
    pub async fn send_path_probe(
        &self,
        addr: std::net::SocketAddr,
        payload: &PathPayloadV1,
        target_wire_len: usize,
    ) -> anyhow::Result<()> {
        self.send_path_probe_inner(addr, payload, Some(target_wire_len), true)
            .await
    }

    async fn send_path_probe_inner(
        &self,
        addr: std::net::SocketAddr,
        payload: &PathPayloadV1,
        target_wire_len: Option<usize>,
        request: bool,
    ) -> anyhow::Result<()> {
        use crate::icmp::protocol::{build_echo_reply, build_echo_request};

        let wire = self.build_path_wire(payload, target_wire_len)?;
        let packet = if request {
            let icmp_id = crate::config::ICMP_TUNNEL_ID;
            let icmp_seq = self.global_icmp_seq.fetch_add(1, Ordering::Relaxed) as u16;
            build_echo_request(icmp_id, icmp_seq, &wire)
        } else {
            let (icmp_id, icmp_seq) = self.sender.icmp_headers_for_stream(addr, 0);
            build_echo_reply(icmp_id, icmp_seq, &wire)
        };
        self.socket.send_to(&packet, addr).await?;
        Ok(())
    }

    /// Server→client path probe/config reply (ICMP echo reply).
    pub async fn send_path_frame_reply(
        &self,
        addr: std::net::SocketAddr,
        payload: &PathPayloadV1,
    ) -> anyhow::Result<()> {
        let target = if payload.max_wire > 0 {
            Some(payload.max_wire as usize)
        } else {
            None
        };
        self.send_path_probe_inner(addr, payload, target, false)
            .await
    }

    /// Server→client path probe reply at an exact ICMP payload size.
    pub async fn send_path_probe_reply(
        &self,
        addr: std::net::SocketAddr,
        payload: &PathPayloadV1,
        target_wire_len: usize,
    ) -> anyhow::Result<()> {
        self.send_path_probe_inner(addr, payload, Some(target_wire_len), false)
            .await
    }

    fn build_path_wire(
        &self,
        payload: &PathPayloadV1,
        target_wire_len: Option<usize>,
    ) -> anyhow::Result<Vec<u8>> {
        use crate::icmp::protocol::{wrap_tunnel_payload, MARKER_REPLY, MARKER_REQUEST};

        let frame = encode_path_frame(payload);
        let marker = if payload.msg_type == crate::transport::frame::PATH_MSG_PROBE
            || payload.msg_type == crate::transport::frame::PATH_MSG_CONFIG
        {
            MARKER_REQUEST
        } else {
            MARKER_REPLY
        };
        let inner = wrap_tunnel_payload(marker, &frame);
        match (&self.crypto, target_wire_len) {
            (Some(crypto), Some(len)) => crypto.encrypt_fixed_wire(&inner, len),
            (None, Some(len)) => crate::crypto::pad_plaintext_wire(inner, len),
            (Some(crypto), None) => Ok(crypto.encrypt(&inner)),
            (None, None) => Ok(inner),
        }
    }
}

impl Clone for Relay {
    fn clone(&self) -> Self {
        Self {
            streams: self.streams.clone(),
            clients: self.clients.clone(),
            socket: self.socket.clone(),
            sender: self.sender.clone(),
            congestion: self.congestion.clone(),
            retransmit: self.retransmit.clone(),
            receivers: self.receivers.clone(),
            finished_streams: self.finished_streams.clone(),
            fin_received_streams: self.fin_received_streams.clone(),
            tunnel_ready: self.tunnel_ready.clone(),
            tunnel_established: self.tunnel_established.clone(),
            icmp_seq: self.icmp_seq.clone(),
            global_icmp_seq: self.global_icmp_seq.clone(),
            failed_targets: self.failed_targets.clone(),
            last_nack: self.last_nack.clone(),
            stream_cancel: self.stream_cancel.clone(),
            crypto: self.crypto.clone(),
            throughput_mode: self.throughput_mode,
            path_config: self.path_config.clone(),
            pending_data_acks: self.pending_data_acks.clone(),
            handshake_slots: self.handshake_slots.clone(),
        }
    }
}
