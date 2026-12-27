mod cli;
mod config;
mod crypto;
mod error;
mod icmp;
mod socks5;
mod transport;

use anyhow::Result;
use clap::Parser;

use cli::{Cli, Command};
use icmp::protocol::{build_echo_reply, parse_icmp_packet, MARKER_REPLY, MARKER_REQUEST};
use icmp::socket::IcmpSocket;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use tokio::sync::{mpsc, Semaphore};
use tokio::time::timeout;

use crate::config::{ICMP_TUNNEL_REPLY, PATH_CONTROL_STREAM_ID, SEQ_DATA_START};
use crate::transport::frame::{
    decode_frame, FRAME_FLAG_ACK, FRAME_FLAG_CLOSE, FRAME_FLAG_CONNECT, FRAME_FLAG_CONNECTED,
    FRAME_FLAG_DATA, FRAME_FLAG_FIN, FRAME_FLAG_NACK, FRAME_FLAG_PATH,
};
use crate::transport::path_config::PathConfig;
use crate::transport::path_detect;
use crate::transport::path_probe::{self, ProbeReplyRouter};
use crate::transport::path_rtt::{PathRttEstimator, ProfileOverride};
use crate::transport::relay::Relay;
use crate::transport::sender::{OutboundPacket, SenderConfig, SenderEngine};

fn profile_override_from_cli(profile: cli::LatencyProfile) -> ProfileOverride {
    match profile {
        cli::LatencyProfile::Auto => ProfileOverride::Auto,
        cli::LatencyProfile::Low => ProfileOverride::Low,
        cli::LatencyProfile::High => ProfileOverride::High,
        cli::LatencyProfile::Throughput | cli::LatencyProfile::Pingtunnel => ProfileOverride::Low,
    }
}

fn throughput_mode_from_cli(profile: cli::LatencyProfile) -> bool {
    matches!(
        profile,
        cli::LatencyProfile::Throughput | cli::LatencyProfile::Pingtunnel
    )
}

fn pingtunnel_mode_from_cli(profile: cli::LatencyProfile) -> bool {
    matches!(profile, cli::LatencyProfile::Pingtunnel)
}

fn sender_config_for_profile(
    path_rtt: Arc<PathRttEstimator>,
    profile: cli::LatencyProfile,
) -> SenderConfig {
    if pingtunnel_mode_from_cli(profile) {
        SenderConfig::pingtunnel(path_rtt)
    } else if throughput_mode_from_cli(profile) {
        SenderConfig::throughput(path_rtt)
    } else {
        SenderConfig::restricted(path_rtt)
    }
}

struct PendingStream {
    data_buffer: BTreeMap<u32, Vec<u8>>,
    next_seq: u32,
    tx: Option<mpsc::Sender<Vec<u8>>>,
}

struct StreamState {
    closed: bool,
    fin_received: bool,
}

struct ParsedServerPacket {
    priority: u8,
    client_addr: SocketAddr,
    client_icmp_id: u16,
    client_icmp_seq: u16,
    hdr: crate::transport::frame::FrameHeader,
    frame_data: Vec<u8>,
}

/// Maps each unauthenticated client's wire-level stream IDs to a globally unique
/// ID for the legacy server's shared Relay/SenderEngine state.
struct ScopedStreamIds {
    next: AtomicU32,
    by_client: DashMap<(SocketAddr, u32), u32>,
}

impl ScopedStreamIds {
    fn new() -> Self {
        Self {
            next: AtomicU32::new(1),
            by_client: DashMap::new(),
        }
    }

    fn resolve(&self, client: SocketAddr, wire_id: u32, create: bool) -> Option<u32> {
        if wire_id == PATH_CONTROL_STREAM_ID {
            return Some(PATH_CONTROL_STREAM_ID);
        }
        let key = (client, wire_id);
        if let Some(id) = self.by_client.get(&key) {
            return Some(*id);
        }
        if !create {
            return None;
        }
        Some(*self.by_client.entry(key).or_insert_with(|| loop {
            let id = self.next.fetch_add(1, Ordering::Relaxed);
            if id != PATH_CONTROL_STREAM_ID && id != 0 {
                break id;
            }
        }))
    }

    fn remove(&self, client: SocketAddr, wire_id: u32, internal_id: u32) {
        if let dashmap::mapref::entry::Entry::Occupied(entry) =
            self.by_client.entry((client, wire_id))
        {
            if *entry.get() == internal_id {
                entry.remove();
            }
        }
    }

    fn remove_after(self: &Arc<Self>, client: SocketAddr, wire_id: u32, internal_id: u32) {
        let ids = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            ids.remove(client, wire_id, internal_id);
        });
    }
}

fn set_wire_stream_id(frame: &mut [u8], wire_id: u32) {
    if frame.len() >= 4 {
        frame[..4].copy_from_slice(&wire_id.to_be_bytes());
    }
}

fn server_packet_priority(stream_id: u32, flags: u8) -> u8 {
    if stream_id == PATH_CONTROL_STREAM_ID && flags & FRAME_FLAG_PATH != 0 {
        0
    } else if flags & FRAME_FLAG_CONNECT != 0 {
        1
    } else if flags & FRAME_FLAG_ACK != 0 || flags & FRAME_FLAG_NACK != 0 {
        2
    } else if flags & FRAME_FLAG_FIN != 0 || flags & FRAME_FLAG_CLOSE != 0 {
        3
    } else if flags & FRAME_FLAG_DATA != 0 {
        4
    } else {
        5
    }
}

fn parse_server_icmp_packet(
    size: usize,
    client_addr: SocketAddr,
    buf: &[u8],
    crypto: Option<&crypto::EncryptionLayer>,
) -> Option<ParsedServerPacket> {
    let payload_buf = icmp::payload::extract_icmp_payload(buf, size)?;

    let (_icmp_type, _placeholder_marker, client_icmp_id, client_icmp_seq, icmp_payload) =
        parse_icmp_packet(payload_buf)?;

    let decrypted_owned;
    let decrypted: &[u8] = if let Some(crypto) = crypto {
        match crypto.decrypt(icmp_payload) {
            Ok(d) => {
                decrypted_owned = d;
                &decrypted_owned
            }
            Err(_) => {
                server_log_decrypt_failure(client_addr, icmp_payload.len());
                return None;
            }
        }
    } else {
        icmp_payload
    };

    let (marker, frame_bytes) = crate::icmp::protocol::validate_tunnel_payload(decrypted)?;
    if marker != MARKER_REQUEST {
        return None;
    }

    let (hdr, frame_data) = crate::transport::frame::decode_frame(frame_bytes)?;
    Some(ParsedServerPacket {
        priority: server_packet_priority(hdr.stream_id, hdr.flags),
        client_addr,
        client_icmp_id,
        client_icmp_seq,
        hdr,
        frame_data: frame_data.to_vec(),
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Command::Server {
            listen,
            key,
            profile,
        } => run_server(listen, key, profile).await?,
        Command::Client {
            server,
            socks5_listen,
            key,
            profile,
            no_path_probe,
        } => run_client(server, socks5_listen, key, profile, no_path_probe).await?,
    }

    Ok(())
}

/// Send a raw (non-reliable) reply to the client.
///
/// `icmp_id` and `icmp_seq` mirror the client's most recent ICMP header so
/// stateful firewalls recognise this as the matching echo reply.
///
/// The INFR magic + MARKER_REPLY are prepended to `payload` **before**
/// encryption, so DPI systems see only opaque bytes after the 8-byte header.
async fn send_raw_reply(
    socket: Arc<IcmpSocket>,
    addr: SocketAddr,
    payload: Vec<u8>,
    crypto: Option<Arc<crate::crypto::EncryptionLayer>>,
    icmp_id: u16,
    icmp_seq: u16,
) {
    use crate::icmp::protocol::{wrap_tunnel_payload, MARKER_REPLY};
    let plaintext = wrap_tunnel_payload(MARKER_REPLY, &payload);
    let encrypted;
    let wire: &[u8] = if let Some(ref c) = crypto {
        encrypted = c.encrypt(&plaintext);
        &encrypted
    } else {
        &plaintext
    };
    // pingtunnel: client sends type 8, server replies with type 0 (echo reply).
    let pkt = build_echo_reply(icmp_id, icmp_seq, wire);
    if let Err(e) = socket.send_to(&pkt, addr).await {
        tracing::warn!(%addr, err = %e, "send_raw_reply: ICMP send failed");
    }
}

fn build_connected_frame_bytes(
    relay: &crate::transport::relay::Relay,
    stream_id: u32,
    wire_stream_id: u32,
) -> Vec<u8> {
    let (frame, _) = relay.build_connected_frame(stream_id);
    let mut frame = frame.to_vec();
    set_wire_stream_id(&mut frame, wire_stream_id);
    frame
}

/// Extra CONNECTED echo replies help when the first reply is dropped by NAT/conntrack.
async fn burst_connected_replies(
    socket: Arc<IcmpSocket>,
    relay: Arc<crate::transport::relay::Relay>,
    sender: Arc<crate::transport::sender::SenderEngine>,
    client_addr: SocketAddr,
    stream_id: u32,
    wire_stream_id: u32,
) {
    let frame = build_connected_frame_bytes(&relay, stream_id, wire_stream_id);
    for delay_ms in [60u64, 180] {
        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        let (icmp_id, icmp_seq) = sender.alloc_connected_icmp(client_addr, stream_id);
        send_raw_reply(
            socket.clone(),
            client_addr,
            frame.clone(),
            relay.crypto.clone(),
            icmp_id,
            icmp_seq,
        )
        .await;
    }
}

static SERVER_DECRYPT_FAIL_LOG_SECS: AtomicU64 = AtomicU64::new(0);

fn server_log_decrypt_failure(client_addr: SocketAddr, payload_len: usize) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let prev = SERVER_DECRYPT_FAIL_LOG_SECS.load(Ordering::Relaxed);
    if now.saturating_sub(prev) >= 5 {
        SERVER_DECRYPT_FAIL_LOG_SECS.store(now, Ordering::Relaxed);
        tracing::warn!(
            %client_addr,
            payload_len,
            "server decrypt failed (wrong key, stale client, or corrupt ICMP)"
        );
    }
}

async fn run_server(
    listen: String,
    key: Option<String>,
    profile: cli::LatencyProfile,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let listen_ip: IpAddr = listen
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid server listen IP '{listen}': {e}"))?;
    let socket = Arc::new(IcmpSocket::new_on(listen_ip)?);
    eprintln!(
        "inferatunnel server: max_chunk={} max_wire={}",
        crate::config::MAX_ICMP_CHUNK_PLAINTEXT,
        crate::config::MAX_ENCRYPTED_ICMP_WIRE
    );
    let path_rtt = Arc::new(PathRttEstimator::new(profile_override_from_cli(profile)));
    let throughput_mode = throughput_mode_from_cli(profile);
    let pingtunnel_mode = pingtunnel_mode_from_cli(profile);
    let path_config = if pingtunnel_mode {
        Arc::new(std::sync::RwLock::new(PathConfig::pingtunnel_bootstrap(
            key.is_some(),
        )))
    } else {
        PathConfig::shared_default()
    };
    let sender = Arc::new(SenderEngine::new(
        socket.clone(),
        sender_config_for_profile(path_rtt.clone(), profile),
        path_config.clone(),
    ));
    let crypto = key.map(|k| Arc::new(crypto::EncryptionLayer::new(&k)));
    let relay = Relay::new(
        socket.clone(),
        sender.clone(),
        crypto,
        throughput_mode,
        path_config.clone(),
    );

    let client_path_configs: Arc<DashMap<IpAddr, transport::path_config::SharedPathConfig>> =
        Arc::new(DashMap::new());

    let pending_streams: Arc<DashMap<u32, PendingStream>> = Arc::new(DashMap::new());
    let sessions: Arc<DashMap<u32, mpsc::Sender<Vec<u8>>>> = Arc::new(DashMap::new());
    /// One in-flight server TCP connect per (client, stream).
    let connect_dedup: Arc<DashMap<(SocketAddr, u32), ()>> = Arc::new(DashMap::new());
    let stream_states: Arc<DashMap<u32, StreamState>> = Arc::new(DashMap::new());
    // Abort handles for server-side TCP reader tasks; used to cancel a reader
    // immediately when the client sends a FIN (e.g. browser navigated away).
    let reader_abort_handles: Arc<DashMap<u32, tokio::task::AbortHandle>> =
        Arc::new(DashMap::new());
    let scoped_stream_ids = Arc::new(ScopedStreamIds::new());
    let connect_semaphore = Arc::new(Semaphore::new(
        crate::config::SERVER_MAX_CONCURRENT_CONNECTS,
    ));

    tracing::info!("server listening for ICMP tunnel");

    std::thread::spawn(|| loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        println!("SERVER HEARTBEAT");
    });

    let relay_clone = relay.clone();
    let sender_clone = sender.clone();
    let socket_clone = socket.clone();
    let sessions_clone = sessions.clone();
    let pending_streams_clone = pending_streams.clone();
    let connect_dedup_clone = connect_dedup.clone();
    let stream_states_clone = stream_states.clone();
    let reader_abort_handles_outer = reader_abort_handles.clone();
    let connect_semaphore_outer = connect_semaphore.clone();
    let client_path_configs_outer = client_path_configs.clone();
    let scoped_stream_ids_dispatch = scoped_stream_ids.clone();

    let (packet_tx, mut packet_rx) = mpsc::unbounded_channel::<ParsedServerPacket>();

    // Recv-only task: parse ICMP and enqueue — never await ACK/connect/data handling.
    {
        let relay_recv = relay.clone();
        let crypto_recv = relay.crypto.clone();
        tokio::spawn(async move {
            let mut batches_total = 0u64;
            loop {
                let batch = match relay_recv
                    .socket
                    .recv_batch(crate::config::ICMP_RECV_BATCH)
                    .await
                {
                    Ok(b) if b.is_empty() => continue,
                    Ok(b) => b,
                    Err(e) => {
                        tracing::warn!(?e, "server icmp recv error");
                        continue;
                    }
                };

                let mut batches = vec![batch];
                while let Ok(extra) = relay_recv
                    .socket
                    .drain_available(crate::config::ICMP_RECV_BATCH)
                {
                    if extra.is_empty() {
                        break;
                    }
                    batches.push(extra);
                }

                for batch in batches {
                    batches_total += 1;
                    if batches_total % 100 == 1 {
                        tracing::debug!(batches_total, "server icmp recv batches");
                    }
                    let mut packets = Vec::with_capacity(batch.len());
                    for (size, client_addr, buf) in batch {
                        if let Some(packet) = parse_server_icmp_packet(
                            size,
                            client_addr,
                            &buf,
                            crypto_recv.as_deref(),
                        ) {
                            packets.push(packet);
                        }
                    }
                    packets.sort_by_key(|p| p.priority);
                    for packet in packets {
                        if packet_tx.send(packet).is_err() {
                            tracing::warn!("server packet dispatch channel closed");
                            return;
                        }
                    }
                }
            }
        });
    }

    tokio::spawn(async move {
        let mut packet_idx = 0u64;
        loop {
            let packet = match packet_rx.recv().await {
                Some(p) => p,
                None => break,
            };
            packet_idx += 1;
            if packet_idx % 64 == 0 {
                tokio::task::yield_now().await;
            }

            let client_addr = packet.client_addr;
            let client_icmp_id = packet.client_icmp_id;
            let client_icmp_seq = packet.client_icmp_seq;
            let hdr = packet.hdr;
            let frame_data = packet.frame_data.as_slice();

            let wire_stream_id = hdr.stream_id;
            if wire_stream_id == PATH_CONTROL_STREAM_ID
                && (hdr.flags & FRAME_FLAG_PATH == 0 || hdr.flags & FRAME_FLAG_CONNECT != 0)
            {
                tracing::debug!(%client_addr, "dropping malformed frame on reserved path stream");
                continue;
            }
            let Some(stream_id) = scoped_stream_ids_dispatch.resolve(
                client_addr,
                wire_stream_id,
                hdr.flags & FRAME_FLAG_CONNECT != 0,
            ) else {
                tracing::debug!(%client_addr, wire_stream_id, "dropping frame for unknown scoped stream");
                continue;
            };
            tracing::debug!(
                stream_id,
                flags = hdr.flags,
                seq = hdr.seq,
                size = frame_data.len(),
                "server frame"
            );

            // Store per-stream ICMP (id, seq) so every server→client packet for this
            // specific stream mirrors the ICMP echo-request header the client used.
            // Keying by (addr, stream_id) prevents concurrent streams from overwriting
            // each other's values (pingtunnel stores this per connection too).
            sender_clone.update_client_icmp(
                client_addr,
                stream_id,
                client_icmp_id,
                client_icmp_seq,
            );

            if stream_id == PATH_CONTROL_STREAM_ID && hdr.flags & FRAME_FLAG_PATH != 0 {
                let relay_path = relay_clone.clone();
                let body = frame_data.to_vec();
                let configs = client_path_configs_outer.clone();
                tokio::spawn(async move {
                    path_probe::handle_server_path_message(
                        &relay_path,
                        client_addr,
                        &body,
                        &configs,
                    )
                    .await;
                });
                continue;
            }

            if hdr.flags & crate::transport::frame::FRAME_FLAG_NACK != 0 {
                if frame_data.len() >= 4 {
                    if let Some(seq_bytes) = frame_data.get(0..4) {
                        let seq = u32::from_be_bytes([
                            seq_bytes[0],
                            seq_bytes[1],
                            seq_bytes[2],
                            seq_bytes[3],
                        ]);
                        let sender_nack = sender_clone.clone();
                        tokio::spawn(async move {
                            sender_nack.on_nack(stream_id, seq).await;
                        });
                    }
                }
                continue;
            }

            if hdr.flags & crate::transport::frame::FRAME_FLAG_ACK != 0 {
                let ack = hdr.ack;
                let sender_ack = sender_clone.clone();
                tokio::spawn(async move {
                    sender_ack.on_ack(stream_id, ack).await;
                });
                continue;
            }

            if hdr.flags & FRAME_FLAG_CONNECT != 0 {
                let target = String::from_utf8_lossy(frame_data).to_string();
                tracing::info!(%client_addr, stream_id, %target, "CONNECT");

                sender_clone.record_connect_icmp(
                    client_addr,
                    stream_id,
                    client_icmp_id,
                    client_icmp_seq,
                );

                // Do not send a separate CONNECT ACK — it would use the same ICMP (id, seq)
                // as CONNECTED and NAT/clients drop the second packet.  CONNECTED is enough.

                let connect_key = (client_addr, stream_id);

                let session_ready = sessions_clone.contains_key(&stream_id)
                    || pending_streams_clone
                        .get(&stream_id)
                        .map(|p| p.tx.is_some())
                        .unwrap_or(false);

                // Deduplicate CONNECT retransmits while a TCP connect is in progress.
                if connect_dedup_clone.contains_key(&connect_key) {
                    if session_ready {
                        let relay = relay_clone.clone();
                        let sender = sender_clone.clone();
                        let wire_stream_id = wire_stream_id;
                        tracing::info!(
                            stream_id,
                            "duplicate CONNECT while session ready, resending CONNECTED"
                        );
                        tokio::spawn(async move {
                            let (icmp_id, icmp_seq) =
                                sender.alloc_connected_icmp(client_addr, stream_id);
                            if let Err(e) = relay
                                .send_connected_frame_with_wire_id(
                                    client_addr,
                                    stream_id,
                                    wire_stream_id,
                                    icmp_id,
                                    icmp_seq,
                                )
                                .await
                            {
                                tracing::warn!(stream_id, ?e, "failed to resend CONNECTED frame");
                            }
                        });
                    } else {
                        tracing::trace!(stream_id, "duplicate CONNECT while TCP dial in progress");
                    }
                    continue;
                }

                // CONNECTED was sent and connect_dedup cleared, but the client never
                // received it (common on first stream / cold NAT). Resend CONNECTED
                // instead of opening a second TCP connection to the same target.
                if session_ready {
                    let relay = relay_clone.clone();
                    let sender = sender_clone.clone();
                    let wire_stream_id = wire_stream_id;
                    tracing::info!(
                        stream_id,
                        %target,
                        "CONNECT retransmit with live session, resending CONNECTED"
                    );
                    tokio::spawn(async move {
                        let (icmp_id, icmp_seq) =
                            sender.alloc_connected_icmp(client_addr, stream_id);
                        if let Err(e) = relay
                            .send_connected_frame_with_wire_id(
                                client_addr,
                                stream_id,
                                wire_stream_id,
                                icmp_id,
                                icmp_seq,
                            )
                            .await
                        {
                            tracing::warn!(stream_id, ?e, "failed to resend CONNECTED frame");
                        }
                    });
                    continue;
                }

                // A previous TCP-connect attempt for this stream may have failed or
                // timed out, leaving the stream marked as "closed" in the sender so
                // that stale retransmissions are suppressed.  Re-open it now so the
                // CONNECTED / DATA frames for this fresh attempt can be sent.
                sender_clone.reopen_stream(stream_id);

                // Fast-fail if target recently failed
                if relay_clone.is_target_failed(&target) {
                    tracing::debug!(stream_id, %target, "target recently failed, fast-failing");
                    let fin_frame = crate::transport::frame::encode_frame(
                        crate::transport::frame::FrameHeader {
                            stream_id,
                            seq: 1,
                            ack: 0,
                            flags: crate::transport::frame::FRAME_FLAG_FIN
                                | crate::transport::frame::FRAME_FLAG_CLOSE,
                            length: 0,
                        },
                        &[],
                    );
                    let mut fin_frame = fin_frame;
                    set_wire_stream_id(&mut fin_frame, wire_stream_id);
                    let pending_streams = pending_streams_clone.clone();
                    let sessions = sessions_clone.clone();
                    let relay = relay_clone.clone();
                    let connect_dedup = connect_dedup_clone.clone();
                    let stream_states = stream_states_clone.clone();
                    let sender = sender_clone.clone();
                    let socket = socket_clone.clone();
                    let scoped_stream_ids = scoped_stream_ids_dispatch.clone();

                    tokio::spawn(async move {
                        let (fid, fseq) = sender.alloc_server_icmp(client_addr, stream_id);
                        let _ = send_raw_reply(
                            socket,
                            client_addr,
                            fin_frame.to_vec(),
                            relay.crypto.clone(),
                            fid,
                            fseq,
                        )
                        .await;

                        pending_streams.remove(&stream_id);
                        sessions.remove(&stream_id);
                        relay.streams.remove(&stream_id);
                        relay.receivers.remove(&stream_id);
                        relay.clients.remove(&stream_id);
                        connect_dedup.remove(&connect_key);
                        stream_states.remove(&stream_id);
                        sender.cleanup_stream(stream_id).await;
                        scoped_stream_ids.remove(client_addr, wire_stream_id, stream_id);
                    });
                    continue;
                }

                connect_dedup_clone.insert(connect_key, ());

                let relay = relay_clone.clone();
                let sessions = sessions_clone.clone();
                let sender = sender_clone.clone();
                let pending_streams = pending_streams_clone.clone();
                let connect_dedup = connect_dedup_clone.clone();
                let stream_states_for_spawn = stream_states_clone.clone();
                let socket = socket_clone.clone();
                let reader_abort_handles_spawn = reader_abort_handles_outer.clone();
                let connect_semaphore_spawn = connect_semaphore_outer.clone();
                let client_path_configs_spawn = client_path_configs_outer.clone();
                let wire_stream_id = wire_stream_id;
                let scoped_stream_ids = scoped_stream_ids_dispatch.clone();

                tokio::spawn(async move {
                    let stream = {
                        let _permit = match tokio::time::timeout(
                            Duration::from_secs(
                                crate::config::SERVER_CONNECT_SEMAPHORE_TIMEOUT_SECS,
                            ),
                            connect_semaphore_spawn.acquire(),
                        )
                        .await
                        {
                            Ok(Ok(p)) => p,
                            Ok(Err(_)) => {
                                tracing::warn!(stream_id, %target, "connect semaphore closed");
                                connect_dedup.remove(&connect_key);
                                scoped_stream_ids.remove(client_addr, wire_stream_id, stream_id);
                                return;
                            }
                            Err(_) => {
                                tracing::warn!(
                                    stream_id,
                                    %target,
                                    "server connect semaphore timeout"
                                );
                                let fin_frame = crate::transport::frame::encode_frame(
                                    crate::transport::frame::FrameHeader {
                                        stream_id,
                                        seq: 1,
                                        ack: 0,
                                        flags: crate::transport::frame::FRAME_FLAG_FIN
                                            | crate::transport::frame::FRAME_FLAG_CLOSE,
                                        length: 0,
                                    },
                                    &[],
                                );
                                let mut fin_frame = fin_frame;
                                set_wire_stream_id(&mut fin_frame, wire_stream_id);
                                let (fid, fseq) = sender.alloc_server_icmp(client_addr, stream_id);
                                tokio::spawn(send_raw_reply(
                                    socket.clone(),
                                    client_addr,
                                    fin_frame.to_vec(),
                                    relay.crypto.clone(),
                                    fid,
                                    fseq,
                                ));
                                pending_streams.remove(&stream_id);
                                relay.streams.remove(&stream_id);
                                connect_dedup.remove(&connect_key);
                                sender.cleanup_stream(stream_id).await;
                                scoped_stream_ids.remove(client_addr, wire_stream_id, stream_id);
                                return;
                            }
                        };

                        match timeout(
                            Duration::from_secs(crate::config::SERVER_TCP_CONNECT_TIMEOUT_SECS),
                            TcpStream::connect(&target),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => stream,
                            Ok(Err(e)) => {
                                tracing::warn!(stream_id, %target, ?e, "TCP connect failed");
                                relay.mark_target_failed(&target);
                                let fin_frame = crate::transport::frame::encode_frame(
                                    crate::transport::frame::FrameHeader {
                                        stream_id,
                                        seq: 1,
                                        ack: 0,
                                        flags: crate::transport::frame::FRAME_FLAG_FIN
                                            | crate::transport::frame::FRAME_FLAG_CLOSE,
                                        length: 0,
                                    },
                                    &[],
                                );
                                let mut fin_frame = fin_frame;
                                set_wire_stream_id(&mut fin_frame, wire_stream_id);
                                let (fid, fseq) = sender.alloc_server_icmp(client_addr, stream_id);
                                tokio::spawn(send_raw_reply(
                                    socket.clone(),
                                    client_addr,
                                    fin_frame.to_vec(),
                                    relay.crypto.clone(),
                                    fid,
                                    fseq,
                                ));

                                pending_streams.remove(&stream_id);
                                relay.streams.remove(&stream_id);
                                relay.receivers.remove(&stream_id);
                                relay.clients.remove(&stream_id);
                                connect_dedup.remove(&connect_key);
                                stream_states_for_spawn.remove(&stream_id);
                                sender.cleanup_stream(stream_id).await;
                                scoped_stream_ids.remove(client_addr, wire_stream_id, stream_id);
                                return;
                            }
                            Err(_) => {
                                tracing::warn!(stream_id, %target, "TCP connect timeout");
                                relay.mark_target_failed(&target);
                                let fin_frame = crate::transport::frame::encode_frame(
                                    crate::transport::frame::FrameHeader {
                                        stream_id,
                                        seq: 1,
                                        ack: 0,
                                        flags: crate::transport::frame::FRAME_FLAG_FIN
                                            | crate::transport::frame::FRAME_FLAG_CLOSE,
                                        length: 0,
                                    },
                                    &[],
                                );
                                let mut fin_frame = fin_frame;
                                set_wire_stream_id(&mut fin_frame, wire_stream_id);
                                let (fid, fseq) = sender.alloc_server_icmp(client_addr, stream_id);
                                tokio::spawn(send_raw_reply(
                                    socket.clone(),
                                    client_addr,
                                    fin_frame.to_vec(),
                                    relay.crypto.clone(),
                                    fid,
                                    fseq,
                                ));

                                pending_streams.remove(&stream_id);
                                relay.streams.remove(&stream_id);
                                relay.receivers.remove(&stream_id);
                                relay.clients.remove(&stream_id);
                                connect_dedup.remove(&connect_key);
                                stream_states_for_spawn.remove(&stream_id);
                                sender.cleanup_stream(stream_id).await;
                                scoped_stream_ids.remove(client_addr, wire_stream_id, stream_id);
                                return;
                            }
                        }
                    };

                    // Dial slot released — only the TCP handshake held the semaphore.
                    if !connect_dedup.contains_key(&connect_key) {
                        tracing::info!(stream_id, "stream cancelled during TCP connect");
                        return;
                    }

                    tracing::info!(stream_id, %target, "TCP connected");
                    stream.set_nodelay(true).unwrap_or_default();

                    let (mut reader, mut writer) = stream.into_split();
                    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(65536);

                    let tx_clone = tx.clone();
                    sessions.insert(stream_id, tx);

                    let (icmp_id, icmp_seq) = sender.alloc_connected_icmp(client_addr, stream_id);
                    if let Err(e) = relay
                        .send_connected_frame_with_wire_id(
                            client_addr,
                            stream_id,
                            wire_stream_id,
                            icmp_id,
                            icmp_seq,
                        )
                        .await
                    {
                        tracing::warn!(stream_id, ?e, "failed to send CONNECTED frame");
                        sessions.remove(&stream_id);
                        pending_streams.remove(&stream_id);
                        relay.streams.remove(&stream_id);
                        relay.receivers.remove(&stream_id);
                        relay.clients.remove(&stream_id);
                        connect_dedup.remove(&connect_key);
                        sender.cleanup_stream(stream_id).await;
                        scoped_stream_ids.remove(client_addr, wire_stream_id, stream_id);
                        return;
                    } else {
                        tracing::debug!(stream_id, "CONNECTED frame sent");
                        connect_dedup.remove(&connect_key);
                        let socket_burst = socket.clone();
                        let relay_burst = relay.clone();
                        let sender_burst = sender.clone();
                        tokio::spawn(burst_connected_replies(
                            socket_burst,
                            relay_burst,
                            sender_burst,
                            client_addr,
                            stream_id,
                            wire_stream_id,
                        ));
                    }

                    {
                        let ordered_data = {
                            let mut entry =
                                pending_streams.entry(stream_id).or_insert(PendingStream {
                                    data_buffer: BTreeMap::new(),
                                    next_seq: SEQ_DATA_START,
                                    tx: None,
                                });
                            let pending_stream = entry.value_mut();
                            pending_stream.tx = Some(tx_clone);
                            let mut ordered = Vec::new();
                            let mut current_seq = pending_stream.next_seq;
                            while let Some(data) = pending_stream.data_buffer.remove(&current_seq) {
                                ordered.push(data);
                                current_seq += 1;
                            }
                            pending_stream.next_seq = current_seq;
                            ordered
                        };

                        let mut write_failed = false;
                        for data in ordered_data {
                            tracing::trace!(
                                stream_id,
                                bytes = data.len(),
                                "writing buffered bytes to TCP"
                            );
                            if let Err(e) = writer.write_all(&data).await {
                                tracing::warn!(stream_id, ?e, "write buffered data error");
                                write_failed = true;
                                break;
                            }
                            if let Err(e) = writer.flush().await {
                                tracing::warn!(stream_id, ?e, "flush buffered data error");
                                write_failed = true;
                                break;
                            }
                        }
                        if write_failed {
                            tracing::warn!(stream_id, "aborting stream due to write failure");
                            let fin_frame = crate::transport::frame::encode_frame(
                                crate::transport::frame::FrameHeader {
                                    stream_id,
                                    seq: 1,
                                    ack: 0,
                                    flags: crate::transport::frame::FRAME_FLAG_FIN
                                        | crate::transport::frame::FRAME_FLAG_CLOSE,
                                    length: 0,
                                },
                                &[],
                            );
                            let mut fin_frame = fin_frame;
                            set_wire_stream_id(&mut fin_frame, wire_stream_id);
                            let (icmp_id, icmp_seq) =
                                sender.alloc_server_icmp(client_addr, stream_id);
                            let _ = sender.send(OutboundPacket {
                                stream_id,
                                seq: 1,
                                icmp_id,
                                icmp_seq,
                                data: {
                                    use crate::icmp::protocol::wrap_tunnel_payload;
                                    let plain = wrap_tunnel_payload(MARKER_REPLY, &fin_frame);
                                    if let Some(ref c) = relay.crypto {
                                        c.encrypt(&plain)
                                    } else {
                                        plain
                                    }
                                },
                                created_at: std::time::Instant::now(),
                                dst: client_addr,
                                icmp_type: ICMP_TUNNEL_REPLY,
                                high_priority: crate::transport::frame::frame_is_high_priority(
                                    &fin_frame,
                                ),
                            });
                            pending_streams.remove(&stream_id);
                            sessions.remove(&stream_id);
                            sender.cleanup_stream(stream_id).await;
                            relay.streams.remove(&stream_id);
                            relay.receivers.remove(&stream_id);
                            relay.clients.remove(&stream_id);
                            connect_dedup.remove(&connect_key);
                            scoped_stream_ids.remove(client_addr, wire_stream_id, stream_id);
                            return;
                        } else {
                            tracing::trace!(stream_id, "buffered data sent");
                        }
                    }

                    let sender2 = sender.clone();
                    let relay2 = relay.clone();
                    let stream_states = stream_states_for_spawn.clone();
                    let mut data_seq = SEQ_DATA_START;

                    let reader_handle = tokio::spawn(async move {
                        // This task is registered in reader_abort_handles so the
                        // FIN handler can abort it when the client disconnects.
                        tracing::trace!(stream_id, "TCP reader task started");
                        let mut buf = vec![0u8; 65536];
                        loop {
                            match timeout(Duration::from_millis(10), reader.read(&mut buf)).await {
                                Ok(Ok(0)) => {
                                    tracing::debug!(stream_id, "TCP read EOF");
                                    break;
                                }
                                Ok(Ok(n)) => {
                                    tracing::trace!(stream_id, bytes = n, "TCP read from target");
                                    let chunk_size = path_probe::server_chunk_for_client(
                                        &client_path_configs_spawn,
                                        client_addr.ip(),
                                    );
                                    let mut offset = 0;
                                    while offset < n {
                                        let end = (offset + chunk_size).min(n);
                                        let data = buf[offset..end].to_vec();
                                        let (frame, _) = relay2
                                            .build_data_frame_with_seq(stream_id, data, data_seq);
                                        let mut frame = frame;
                                        set_wire_stream_id(&mut frame, wire_stream_id);
                                        let (icmp_id, icmp_seq) =
                                            sender2.alloc_server_icmp(client_addr, stream_id);
                                        if let Err(e) = sender2.send(OutboundPacket {
                                            stream_id,
                                            seq: data_seq,
                                            icmp_id,
                                            icmp_seq,
                                            data: {
                                                use crate::icmp::protocol::wrap_tunnel_payload;
                                                let plain =
                                                    wrap_tunnel_payload(MARKER_REPLY, &frame);
                                                if let Some(ref c) = relay2.crypto {
                                                    c.encrypt(&plain)
                                                } else {
                                                    plain
                                                }
                                            },
                                            created_at: std::time::Instant::now(),
                                            dst: client_addr,
                                            icmp_type: ICMP_TUNNEL_REPLY,
                                            high_priority:
                                                crate::transport::frame::frame_is_high_priority(
                                                    &frame,
                                                ),
                                        }) {
                                            tracing::warn!(
                                                stream_id,
                                                ?e,
                                                "failed to send data frame"
                                            );
                                            break;
                                        }
                                        data_seq += 1;
                                        offset = end;
                                    }
                                }
                                Ok(Err(e)) => {
                                    tracing::warn!(stream_id, ?e, "TCP read error");
                                    break;
                                }
                                Err(_) => {
                                    // Poll timeout: keep loop responsive to abort.
                                }
                            }
                        }

                        let fin_seq = data_seq;
                        tracing::trace!(stream_id, fin_seq, "sending FIN");
                        let frame = crate::transport::frame::encode_frame(
                            crate::transport::frame::FrameHeader {
                                stream_id,
                                seq: fin_seq,
                                ack: 0,
                                flags: crate::transport::frame::FRAME_FLAG_FIN
                                    | crate::transport::frame::FRAME_FLAG_CLOSE,
                                length: 0,
                            },
                            &[],
                        );
                        let mut frame = frame;
                        set_wire_stream_id(&mut frame, wire_stream_id);
                        let (icmp_id, icmp_seq) = sender2.alloc_server_icmp(client_addr, stream_id);
                        if let Err(e) = sender2.send(OutboundPacket {
                            stream_id,
                            seq: fin_seq,
                            icmp_id,
                            icmp_seq,
                            data: {
                                use crate::icmp::protocol::wrap_tunnel_payload;
                                let plain = wrap_tunnel_payload(MARKER_REPLY, &frame);
                                if let Some(ref c) = relay2.crypto {
                                    c.encrypt(&plain)
                                } else {
                                    plain
                                }
                            },
                            created_at: std::time::Instant::now(),
                            dst: client_addr,
                            icmp_type: ICMP_TUNNEL_REPLY,
                            high_priority: crate::transport::frame::frame_is_high_priority(&frame),
                        }) {
                            tracing::warn!(stream_id, ?e, "failed to send FIN");
                            sender2.cleanup_stream(stream_id).await;
                        }

                        if let Some(mut state) = stream_states.get_mut(&stream_id) {
                            state.closed = true;
                        }

                        tracing::trace!(stream_id, "TCP reader loop ended");
                    });

                    // Store the abort handle so the FIN handler can kill this task.
                    let abort_handle = reader_handle.abort_handle();
                    reader_abort_handles_spawn.insert(stream_id, abort_handle);

                    let writer_handle = tokio::spawn(async move {
                        while let Some(data) = rx.recv().await {
                            if let Err(e) = writer.write_all(&data).await {
                                tracing::warn!(stream_id, ?e, "TCP write error");
                                break;
                            }
                            if let Err(e) = writer.flush().await {
                                tracing::warn!(stream_id, ?e, "TCP flush error");
                                break;
                            }
                        }
                        tracing::trace!(stream_id, "server TCP writer loop ended");
                    });

                    let reader_abort_handles_cleanup = reader_abort_handles_spawn.clone();
                    let pending_streams_cleanup = pending_streams.clone();
                    let sessions_cleanup = sessions.clone();
                    let stream_states_cleanup = stream_states_for_spawn.clone();
                    let relay_cleanup = relay.clone();
                    let scoped_stream_ids_cleanup = scoped_stream_ids.clone();
                    tokio::spawn(async move {
                        let reader_result = reader_handle.await;
                        reader_abort_handles_cleanup.remove(&stream_id);
                        if let Err(e) = &reader_result {
                            if e.is_cancelled() {
                                tracing::info!(stream_id, "TCP reader aborted by FIN");
                            } else {
                                tracing::warn!(stream_id, ?e, "TCP reader task join error");
                            }
                        }

                        sessions_cleanup.remove(&stream_id);
                        pending_streams_cleanup.remove(&stream_id);
                        relay_cleanup.streams.remove(&stream_id);
                        relay_cleanup.receivers.remove(&stream_id);
                        relay_cleanup.clients.remove(&stream_id);
                        stream_states_cleanup.insert(
                            stream_id,
                            StreamState {
                                closed: true,
                                fin_received: true,
                            },
                        );
                        let state_gc = stream_states_cleanup.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            state_gc.remove(&stream_id);
                        });
                        scoped_stream_ids_cleanup.remove_after(
                            client_addr,
                            wire_stream_id,
                            stream_id,
                        );

                        let writer_result = writer_handle.await;
                        if let Err(e) = writer_result {
                            tracing::warn!(stream_id, ?e, "server TCP writer task join error");
                        }

                        connect_dedup.remove(&connect_key);
                    });
                });
            } else if hdr.flags & crate::transport::frame::FRAME_FLAG_DATA != 0 {
                if hdr.ack != 0 {
                    let ack = hdr.ack;
                    let sender_ack = sender_clone.clone();
                    tokio::spawn(async move {
                        sender_ack.on_ack(stream_id, ack).await;
                    });
                }

                let data_payload = packet.frame_data;
                let data_seq = hdr.seq;
                let data_len = data_payload.len();
                let pending_streams_data = pending_streams_clone.clone();
                let stream_states_data = stream_states_clone.clone();
                let relay_data = relay_clone.clone();
                let sender_data = sender_clone.clone();
                let socket_data = socket_clone.clone();

                tokio::spawn(async move {
                    tracing::trace!(stream_id, seq = data_seq, size = data_len, "server DATA");

                    let is_closed = stream_states_data
                        .get(&stream_id)
                        .map(|s| s.closed || s.fin_received)
                        .unwrap_or(false);

                    let mut ack_seq = data_seq;
                    if is_closed {
                        tracing::trace!(stream_id, "ignoring DATA for closed stream");
                    } else {
                        ack_seq = {
                            let mut entry =
                                pending_streams_data
                                    .entry(stream_id)
                                    .or_insert(PendingStream {
                                        data_buffer: BTreeMap::new(),
                                        next_seq: SEQ_DATA_START,
                                        tx: None,
                                    });
                            let ps = entry.value_mut();

                            if data_seq >= ps.next_seq {
                                ps.data_buffer.insert(data_seq, data_payload);
                            } else {
                                tracing::debug!(
                                    stream_id,
                                    seq = data_seq,
                                    expected = ps.next_seq,
                                    "ignoring stale DATA"
                                );
                            }

                            if let Some(tcp_tx) = ps.tx.clone() {
                                loop {
                                    let next = ps.next_seq;
                                    let Some(data) = ps.data_buffer.remove(&next) else {
                                        break;
                                    };
                                    match tcp_tx.try_send(data) {
                                        Ok(()) => {
                                            ps.next_seq = next + 1;
                                        }
                                        Err(tokio::sync::mpsc::error::TrySendError::Full(data)) => {
                                            let tx = tcp_tx.clone();
                                            ps.next_seq = next + 1;
                                            tokio::spawn(async move {
                                                let _ = tx.send(data).await;
                                            });
                                        }
                                        Err(tokio::sync::mpsc::error::TrySendError::Closed(
                                            data,
                                        )) => {
                                            ps.data_buffer.insert(next, data);
                                            tracing::debug!(stream_id, "tcp channel closed");
                                            break;
                                        }
                                    }
                                }
                            }
                            ps.next_seq.saturating_sub(1)
                        };
                    }

                    if ack_seq >= SEQ_DATA_START {
                        {
                            let ack_frame = crate::transport::frame::encode_frame(
                                crate::transport::frame::FrameHeader {
                                    stream_id,
                                    seq: 0,
                                    ack: ack_seq,
                                    flags: crate::transport::frame::FRAME_FLAG_ACK,
                                    length: 0,
                                },
                                &[],
                            );
                            let mut ack_frame = ack_frame;
                            set_wire_stream_id(&mut ack_frame, wire_stream_id);
                            let (ack_id, ack_seq_icmp) =
                                sender_data.alloc_server_icmp(client_addr, stream_id);
                            tokio::spawn(send_raw_reply(
                                socket_data,
                                client_addr,
                                ack_frame.to_vec(),
                                relay_data.crypto.clone(),
                                ack_id,
                                ack_seq_icmp,
                            ));
                        }
                    }
                });
            } else if hdr.flags & crate::transport::frame::FRAME_FLAG_FIN != 0 {
                tracing::debug!(stream_id, "server received FIN");

                // Abort the server-side TCP reader task immediately.  This stops the
                // reader from blocking on reader_handle.await forever when the client
                // has already gone away (e.g. browser navigated to another page).
                if let Some((_, handle)) = reader_abort_handles_outer.remove(&stream_id) {
                    handle.abort();
                }

                // Remove connect_dedup FIRST so that any in-flight TCP connect
                // spawn will see it's gone and abort before re-inserting sessions.
                connect_dedup_clone.remove(&(client_addr, stream_id));

                if let Some(mut state) = stream_states_clone.get_mut(&stream_id) {
                    state.fin_received = true;
                    state.closed = true;
                } else {
                    stream_states_clone.insert(
                        stream_id,
                        StreamState {
                            closed: true,
                            fin_received: true,
                        },
                    );
                }
                sessions_clone.remove(&stream_id);
                pending_streams_clone.remove(&stream_id);
                let stream_states_gc = stream_states_clone.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    stream_states_gc.remove(&stream_id);
                });
                relay_clone.streams.remove(&stream_id);
                relay_clone.receivers.remove(&stream_id);
                relay_clone.clients.remove(&stream_id);
                let sender_fin = sender_clone.clone();
                tokio::spawn(async move {
                    sender_fin.cleanup_stream(stream_id).await;
                });

                // Send ACK with a fresh ICMP seq.
                let ack_frame = crate::transport::frame::encode_frame(
                    crate::transport::frame::FrameHeader {
                        stream_id,
                        seq: 0,
                        ack: hdr.seq,
                        flags: crate::transport::frame::FRAME_FLAG_ACK,
                        length: 0,
                    },
                    &[],
                );
                let mut ack_frame = ack_frame;
                set_wire_stream_id(&mut ack_frame, wire_stream_id);
                let (ack_id, ack_seq) = sender_clone.alloc_server_icmp(client_addr, stream_id);
                tokio::spawn(send_raw_reply(
                    relay_clone.socket.clone(),
                    client_addr,
                    ack_frame.to_vec(),
                    relay_clone.crypto.clone(),
                    ack_id,
                    ack_seq,
                ));
                scoped_stream_ids_dispatch.remove_after(client_addr, wire_stream_id, stream_id);
            }
        }
    });

    {
        let relay_stats = relay.clone();
        let pending_stats = pending_streams.clone();
        let sessions_stats = sessions.clone();
        let connect_dedup_stats = connect_dedup.clone();
        let sender_stats = sender.clone();
        let client_path_configs_stats = client_path_configs.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            loop {
                ticker.tick().await;
                let _purged = relay_stats.purge_orphan_receivers();
                let pending_keys = pending_stats
                    .iter()
                    .map(|entry| *entry.key())
                    .collect::<Vec<u32>>();
                let session_keys = sessions_stats
                    .iter()
                    .map(|entry| *entry.key())
                    .collect::<Vec<u32>>();
                let connecting_keys = connect_dedup_stats
                    .iter()
                    .map(|entry| entry.key().1)
                    .collect::<Vec<u32>>();
                if sender_stats.inflight_len() > 256 {
                    use std::collections::HashSet;
                    let live: HashSet<u32> = pending_keys
                        .iter()
                        .chain(session_keys.iter())
                        .chain(connecting_keys.iter())
                        .copied()
                        .collect();
                    for stream_id in sender_stats.retransmit_keys() {
                        if !live.contains(&stream_id) {
                            sender_stats.cleanup_stream(stream_id).await;
                        }
                    }
                }
                let receiver_info = relay_stats
                    .receivers
                    .iter()
                    .map(|entry| (*entry.key(), entry.value().buffer_size()))
                    .collect::<Vec<(u32, usize)>>();
                let timing = sender_stats.stream_timing_stats();
                let tp = sender_stats.throughput_stats();
                let spurious = crate::transport::retransmit::spurious_retransmit_count();
                let path_chunk = relay_stats.chunk_plaintext();
                let path_wire = relay_stats.max_encrypted_wire();
                let path_probed_clients = client_path_configs_stats.len();
                println!(
                    "SERVER STATS pending={} sessions={} connecting={} path_rtt_ms={} path_profile={} path_config_chunk={} path_config_wire={} path_probed_clients={} relay_streams={} relay_clients={} relay_receivers={} relay_finished={} relay_fin_received={} global_inflight={} hot_streams={} max_stream_cwnd={} max_stream_inflight={} pending_acks={} sender_queue={} sender_inflight={} sender_retransmit_streams={} sender_congestion_streams={} failed_targets={} spurious_retransmits={} stream_timing={:?} receiver_info={:?}",
                    pending_keys.len(),
                    session_keys.len(),
                    connecting_keys.len(),
                    sender_stats.path_rtt_ms(),
                    sender_stats.path_profile().as_str(),
                    path_chunk,
                    path_wire,
                    path_probed_clients,
                    relay_stats.streams.len(),
                    relay_stats.clients.len(),
                    relay_stats.receivers.len(),
                    relay_stats.finished_streams.len(),
                    relay_stats.fin_received_streams.len(),
                    tp.global_inflight,
                    tp.hot_streams,
                    tp.max_stream_cwnd,
                    tp.max_stream_inflight,
                    relay_stats.pending_ack_count(),
                    sender_stats.pending_queue_len(),
                    sender_stats.inflight_len(),
                    sender_stats.retransmit_streams(),
                    sender_stats.congestion_streams(),
                    relay_stats.failed_targets.len(),
                    spurious,
                    timing,
                    receiver_info,
                );
            }
        });
    }

    tokio::signal::ctrl_c().await?;
    Ok(())
}

fn client_frame_is_handshake(frame_data: &[u8]) -> bool {
    decode_frame(frame_data)
        .map(|(hdr, _)| {
            hdr.flags
                & (FRAME_FLAG_CONNECT | FRAME_FLAG_CONNECTED | FRAME_FLAG_FIN | FRAME_FLAG_CLOSE)
                != 0
        })
        .unwrap_or(false)
}

async fn run_client(
    server: String,
    socks5_listen: String,
    key: Option<String>,
    profile: cli::LatencyProfile,
    no_path_probe: bool,
) -> Result<()> {
    use tokio::net::TcpListener;

    let socket = Arc::new(IcmpSocket::new()?);
    let path_rtt = Arc::new(PathRttEstimator::new(profile_override_from_cli(profile)));
    let throughput_mode = throughput_mode_from_cli(profile);
    let pingtunnel_mode = pingtunnel_mode_from_cli(profile);
    let crypto = key.map(|k| Arc::new(crypto::EncryptionLayer::new(&k)));
    let path_config = if pingtunnel_mode {
        Arc::new(std::sync::RwLock::new(PathConfig::pingtunnel_bootstrap(
            crypto.is_some(),
        )))
    } else {
        PathConfig::shared_conservative(crypto.is_some())
    };
    let client_sender = Arc::new(SenderEngine::new(
        socket.clone(),
        sender_config_for_profile(path_rtt.clone(), profile),
        path_config.clone(),
    ));
    let relay = Relay::new(
        socket.clone(),
        client_sender.clone(),
        crypto.clone(),
        throughput_mode,
        path_config.clone(),
    );
    let addr = SocketAddr::new(server.parse::<IpAddr>()?, 0);
    let server_ip = addr.ip();

    let colocated = path_detect::is_colocated_server(server_ip);
    let skip_probe = no_path_probe || colocated || pingtunnel_mode;

    tracing::warn!(
        chunk = path_config.read().map(|c| c.chunk_plaintext).unwrap_or(0),
        wire = path_config
            .read()
            .map(|c| c.max_encrypted_wire)
            .unwrap_or(0),
        colocated,
        skip_probe,
        "inferatunnel client: starting"
    );
    println!(
        "inferatunnel client v{} starting (chunk={} wire={} probe={})",
        env!("CARGO_PKG_VERSION"),
        path_config.read().map(|c| c.chunk_plaintext).unwrap_or(0),
        path_config
            .read()
            .map(|c| c.max_encrypted_wire)
            .unwrap_or(0),
        !skip_probe,
    );

    if colocated && !no_path_probe {
        tracing::warn!("inferatunnel client: colocated server detected, skipping path probe");
        println!("inferatunnel client: colocated server detected, skipping path probe");
    }
    if pingtunnel_mode && !no_path_probe && !colocated {
        tracing::warn!(
            "inferatunnel client: pingtunnel profile — skipping MTU probe (fixed 888-byte frames)"
        );
        println!(
            "inferatunnel client: pingtunnel profile — skipping MTU probe (fixed 888-byte frames)"
        );
    }

    let probe_router: Option<ProbeReplyRouter> = if skip_probe {
        if no_path_probe {
            tracing::warn!("inferatunnel client: path probe disabled");
            println!("inferatunnel client: path probe disabled");
        }
        if pingtunnel_mode || colocated {
            let cfg = PathConfig::pingtunnel_bootstrap(crypto.is_some());
            if let Ok(mut w) = path_config.write() {
                *w = cfg.clone();
            }
            client_sender.apply_path_config(&cfg).await;
        }
        None
    } else {
        let (router, probe_rx) = ProbeReplyRouter::pair();
        println!("inferatunnel client: path probe running (parallel with SOCKS)");
        let socket_probe = socket.clone();
        let relay_probe = relay.clone();
        let crypto_probe = crypto.clone();
        let path_config_probe = path_config.clone();
        let client_sender_probe = client_sender.clone();
        let throughput_mode_probe = throughput_mode;
        let pingtunnel_mode_probe = pingtunnel_mode;
        let router_probe = router.clone();
        tokio::spawn(async move {
            let encrypted_probe = crypto_probe.is_some();
            let probe = tokio::time::timeout(
                Duration::from_millis(crate::config::PATH_PROBE_TIMEOUT_MS + 2000),
                path_probe::run(
                    socket_probe,
                    relay_probe,
                    addr,
                    crypto_probe,
                    throughput_mode_probe,
                    pingtunnel_mode_probe,
                    path_config_probe.clone(),
                    probe_rx,
                    router_probe,
                ),
            )
            .await;
            if probe.is_err() {
                println!(
                    "inferatunnel client: path probe hard timeout, using conservative fallback"
                );
                let fallback = if pingtunnel_mode_probe {
                    PathConfig::pingtunnel_bootstrap(encrypted_probe)
                } else {
                    PathConfig::conservative_fallback(encrypted_probe)
                };
                if let Ok(mut w) = path_config_probe.write() {
                    *w = fallback;
                }
            }
            let cfg_snapshot = path_config_probe.read().ok().map(|g| g.clone());
            if let Some(cfg) = cfg_snapshot {
                client_sender_probe.apply_path_config(&cfg).await;
                println!(
                    "inferatunnel client: path probe done (mtu={} chunk={} wire={} rtt_ms={} probe_ok={} piggyback={})",
                    PathConfig::icmp_wire_to_mtu(cfg.max_encrypted_wire),
                    cfg.chunk_plaintext,
                    cfg.max_encrypted_wire,
                    cfg.path_rtt_seed_ms,
                    cfg.probe_ok,
                    cfg.piggyback_acks,
                );
            }
        });
        Some(router)
    };

    let socks_listener = TcpListener::bind(&socks5_listen).await.map_err(|e| {
        tracing::error!(listen = %socks5_listen, err = %e, "inferatunnel client: socks5 bind failed");
        e
    })?;
    tracing::warn!(listen = %socks5_listen, "inferatunnel client: socks5 bound");
    println!("inferatunnel client: socks5 bound on {socks5_listen}");

    let connect_semaphore = Arc::new(Semaphore::new(crate::config::MAX_PENDING_CONNECTS));
    tracing::warn!(
        max_pending_connects = crate::config::MAX_PENDING_CONNECTS,
        available = connect_semaphore.available_permits(),
        "inferatunnel client: connect admission"
    );

    {
        let relay_clone = relay.clone();
        let addr_clone = addr;
        let socks5_listen_spawn = socks5_listen.clone();
        let connect_semaphore_clone = connect_semaphore.clone();
        tokio::spawn(async move {
            if let Err(e) = socks5::server::run_socks5_on_listener(
                socks_listener,
                &socks5_listen_spawn,
                relay_clone,
                addr_clone,
                connect_semaphore_clone,
            )
            .await
            {
                tracing::error!(?e, "socks5 server exited");
            }
        });
    }

    {
        let relay_clone = relay.clone();
        let socket_clone = socket.clone();
        let probe_router_recv = probe_router.clone();
        tokio::spawn(async move {
            tracing::warn!("inferatunnel client: icmp recv loop started");
            println!("inferatunnel client: icmp recv loop started");
            loop {
                let batch = match socket_clone
                    .recv_batch(crate::config::ICMP_RECV_BATCH)
                    .await
                {
                    Ok(b) if b.is_empty() => continue,
                    Ok(b) => b,
                    Err(e) => {
                        tracing::warn!(?e, "icmp recv error");
                        continue;
                    }
                };

                let mut batches = vec![batch];
                while let Ok(extra) = socket_clone.drain_available(crate::config::ICMP_RECV_BATCH) {
                    if extra.is_empty() {
                        break;
                    }
                    batches.push(extra);
                }

                for batch in batches {
                    let mut handshake_frames: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
                    let mut data_frames: Vec<(Vec<u8>, SocketAddr)> = Vec::new();

                    for (size, from_addr, buf) in batch {
                        let payload = match icmp::payload::extract_icmp_payload(&buf, size) {
                            Some(p) => p,
                            None => continue,
                        };

                        let Some((icmp_type_raw, _placeholder, icmp_id, icmp_seq, icmp_payload)) =
                            parse_icmp_packet(payload)
                        else {
                            tracing::debug!(
                                %from_addr,
                                payload_len = payload.len(),
                                "client: short ICMP packet"
                            );
                            continue;
                        };
                        tracing::trace!(
                            icmp_type = icmp_type_raw,
                            icmp_id,
                            icmp_seq,
                            payload_len = icmp_payload.len(),
                            %from_addr,
                            "client icmp recv"
                        );
                        const MIN_ENCRYPTED: usize = 30;
                        if icmp_payload.len() < MIN_ENCRYPTED {
                            tracing::trace!(
                                %from_addr,
                                payload_len = icmp_payload.len(),
                                "client: ignoring short ICMP payload (kernel noise)"
                            );
                            continue;
                        }

                        let decrypted_buf;
                        let decrypted: &[u8] = if let Some(ref c) = relay_clone.crypto {
                            match c.decrypt(icmp_payload) {
                                Ok(d) => {
                                    decrypted_buf = d;
                                    &decrypted_buf
                                }
                                Err(e) => {
                                    tracing::debug!(
                                        icmp_type = icmp_type_raw,
                                        icmp_id,
                                        icmp_seq,
                                        payload_len = icmp_payload.len(),
                                        ?e,
                                        "client decrypt failed"
                                    );
                                    continue;
                                }
                            }
                        } else {
                            icmp_payload
                        };

                        let Some((marker, frame_data)) =
                            crate::icmp::protocol::validate_tunnel_payload(decrypted)
                        else {
                            tracing::debug!(%from_addr, "client: missing tunnel magic after decrypt");
                            continue;
                        };

                        if marker != MARKER_REPLY {
                            tracing::debug!(marker, %from_addr, "client dropping non-REPLY");
                            continue;
                        }

                        let frame_vec = frame_data.to_vec();
                        if client_frame_is_handshake(&frame_vec) {
                            handshake_frames.push((frame_vec, from_addr));
                        } else {
                            data_frames.push((frame_vec, from_addr));
                        }
                    }

                    for (frame_data, from_addr) in
                        handshake_frames.into_iter().chain(data_frames.into_iter())
                    {
                        if probe_router_recv
                            .as_ref()
                            .is_some_and(|router| router.try_forward_path_frame(&frame_data))
                        {
                            continue;
                        }
                        let relay_in = relay_clone.clone();
                        tokio::spawn(async move {
                            relay_in.handle_incoming(&frame_data, from_addr).await;
                        });
                    }
                } // batches
            }
        });
    }

    tracing::warn!(
        %socks5_listen,
        %server,
        "inferatunnel client: ready"
    );
    println!("inferatunnel client: ready (server={server} socks5={socks5_listen})");

    {
        let relay_stats = relay.clone();
        let sender_stats = client_sender.clone();
        let connect_semaphore_stats = connect_semaphore.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            loop {
                ticker.tick().await;
                if sender_stats.path_profile() == crate::transport::path_rtt::PathProfile::Unstable
                {
                    sender_stats.tighten_for_unstable_path().await;
                }
                let _purged = relay_stats.purge_orphan_receivers();
                let receiver_info = relay_stats
                    .receivers
                    .iter()
                    .map(|entry| (*entry.key(), entry.value().buffer_size()))
                    .collect::<Vec<(u32, usize)>>();
                let timing = sender_stats.stream_timing_stats();
                let tp = sender_stats.throughput_stats();
                let spurious = crate::transport::retransmit::spurious_retransmit_count();
                let path_chunk = relay_stats.chunk_plaintext();
                let path_wire = relay_stats.max_encrypted_wire();
                let probe_ok = relay_stats.path_probe_ok();
                println!(
                    "CLIENT STATS path_rtt_ms={} path_profile={} path_config_chunk={} path_config_wire={} probe_ok={} relay_streams={} relay_clients={} relay_receivers={} relay_finished={} relay_fin_received={} tunnel_waiters={} handshake_pending={} connect_semaphore_available={} global_inflight={} hot_streams={} max_stream_cwnd={} max_stream_inflight={} pending_acks={} sender_queue={} sender_inflight={} sender_retransmit_streams={} sender_congestion_streams={} failed_targets={} spurious_retransmits={} stream_timing={:?} receiver_info={:?}",
                    sender_stats.path_rtt_ms(),
                    sender_stats.path_profile().as_str(),
                    path_chunk,
                    path_wire,
                    probe_ok,
                    relay_stats.streams.len(),
                    relay_stats.clients.len(),
                    relay_stats.receivers.len(),
                    relay_stats.finished_streams.len(),
                    relay_stats.fin_received_streams.len(),
                    relay_stats.tunnel_ready.len(),
                    sender_stats.handshake_pending_count(),
                    connect_semaphore_stats.available_permits(),
                    tp.global_inflight,
                    tp.hot_streams,
                    tp.max_stream_cwnd,
                    tp.max_stream_inflight,
                    relay_stats.pending_ack_count(),
                    sender_stats.pending_queue_len(),
                    sender_stats.inflight_len(),
                    sender_stats.retransmit_streams(),
                    sender_stats.congestion_streams(),
                    relay_stats.failed_targets.len(),
                    spurious,
                    timing,
                    receiver_info,
                );
            }
        });
    }

    tokio::signal::ctrl_c().await?;
    println!("Shutting down gracefully");
    Ok(())
}

#[cfg(test)]
mod server_stream_scope_tests {
    use super::ScopedStreamIds;
    use std::net::SocketAddr;

    #[test]
    fn equal_wire_ids_from_two_clients_get_independent_internal_streams() {
        let ids = ScopedStreamIds::new();
        let client_a: SocketAddr = "192.0.2.10:0".parse().unwrap();
        let client_b: SocketAddr = "192.0.2.11:0".parse().unwrap();

        let a = ids.resolve(client_a, 7, true).unwrap();
        let b = ids.resolve(client_b, 7, true).unwrap();
        assert_ne!(a, b);
        assert_eq!(ids.resolve(client_a, 7, false), Some(a));
        assert_eq!(ids.resolve(client_b, 7, false), Some(b));

        ids.remove(client_a, 7, a);
        assert_eq!(ids.resolve(client_a, 7, false), None);
        assert_eq!(ids.resolve(client_b, 7, false), Some(b));
    }
}
