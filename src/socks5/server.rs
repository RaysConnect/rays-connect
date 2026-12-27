use anyhow::Result;

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{
    atomic::{AtomicU32, AtomicU64, Ordering},
    Arc, OnceLock,
};
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::Duration;
use tokio_util::sync::CancellationToken;

use crate::config::{
    CONNECT_ADMISSION_TIMEOUT_SECS, CONNECT_TIMEOUT_SECS, ICMP_TUNNEL_REQUEST,
    MAX_PENDING_CONNECTS, STREAM_IDLE_TIMEOUT_SECS,
};
use crate::transport::relay::Relay;

fn monotonic_nanos() -> u64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN
        .get_or_init(Instant::now)
        .elapsed()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

fn format_target_host_port(host: &str, port: u16, is_ipv6: bool) -> String {
    if is_ipv6 {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub async fn run_socks5(
    listen: &str,
    relay: Arc<Relay>,
    server_addr: SocketAddr,
    connect_semaphore: Arc<Semaphore>,
) -> Result<()> {
    let listener = TcpListener::bind(listen).await.map_err(|e| {
        tracing::error!(%listen, err = %e, "inferatunnel client: socks5 bind failed");
        e
    })?;
    run_socks5_on_listener(listener, listen, relay, server_addr, connect_semaphore).await
}

pub async fn run_socks5_on_listener(
    listener: TcpListener,
    listen: &str,
    relay: Arc<Relay>,
    server_addr: SocketAddr,
    connect_semaphore: Arc<Semaphore>,
) -> Result<()> {
    tracing::warn!(%listen, "inferatunnel client: socks5 listening");

    let stream_id_counter = Arc::new(AtomicU32::new(1));

    loop {
        let (stream, addr) = listener.accept().await?;
        tracing::debug!(%addr, "socks5 client connected");

        let relay = relay.clone();
        let stream_id_counter = stream_id_counter.clone();
        let server_addr = server_addr;
        let connect_semaphore = connect_semaphore.clone();

        tokio::spawn(async move {
            if let Err(e) = handle_client(
                stream,
                relay,
                server_addr,
                stream_id_counter,
                connect_semaphore,
            )
            .await
            {
                tracing::debug!(?e, "socks5 client handler finished with error");
            }
        });
    }
}

async fn socks5_reply(stream: &mut TcpStream, reply: u8) -> Result<()> {
    stream
        .write_all(&[0x05, reply, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_client(
    mut stream: TcpStream,
    relay: Arc<Relay>,
    server_addr: SocketAddr,
    stream_id_counter: Arc<AtomicU32>,
    connect_semaphore: Arc<Semaphore>,
) -> Result<()> {
    // --- SOCKS5 handshake ---
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        anyhow::bail!("unsupported socks version {}", greeting[0]);
    }
    let nmethods = greeting[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    let no_auth = methods.iter().any(|&m| m == 0x00);
    if !no_auth {
        stream.write_all(&[0x05, 0xff]).await?;
        anyhow::bail!("no acceptable socks5 auth method");
    }
    stream.write_all(&[0x05, 0x00]).await?;
    stream.flush().await?;

    // --- SOCKS5 request ---
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        socks5_reply(&mut stream, 0x07).await.ok();
        anyhow::bail!("unsupported socks version {}", header[0]);
    }
    if header[1] != 0x01 {
        // Xray sends UDP DNS (0x03) here; inferatunnel is TCP-only — fail fast so Xray retries elsewhere.
        let cmd = header[1];
        socks5_reply(&mut stream, 0x07).await.ok();
        tracing::debug!(cmd, "socks5 unsupported command (TCP CONNECT only)");
        anyhow::bail!("unsupported socks5 command {cmd}");
    }

    let atyp = header[3];
    let (target, is_ipv6) = match atyp {
        1 => {
            let mut ipv4 = [0u8; 4];
            stream.read_exact(&mut ipv4).await?;
            (
                format!("{}.{}.{}.{}", ipv4[0], ipv4[1], ipv4[2], ipv4[3]),
                false,
            )
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            (String::from_utf8(domain)?, false)
        }
        4 => {
            let mut ipv6 = [0u8; 16];
            stream.read_exact(&mut ipv6).await?;
            (Ipv6Addr::from(ipv6).to_string(), true)
        }
        _ => {
            socks5_reply(&mut stream, 0x08).await.ok();
            anyhow::bail!("unsupported atyp {}", atyp);
        }
    };

    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);
    let target_addr = format_target_host_port(&target, port, is_ipv6);

    let stream_id = loop {
        let id = stream_id_counter.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            break id;
        }
        stream_id_counter.store(1, Ordering::Relaxed);
    };

    tracing::info!(stream_id, %target_addr, "socks5 connect request");
    tracing::warn!(stream_id, %target_addr, "inferatunnel client: socks5 connect");

    let admission_timeout = Duration::from_secs(CONNECT_ADMISSION_TIMEOUT_SECS);
    let connect_permit =
        match tokio::time::timeout(admission_timeout, connect_semaphore.acquire()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                tracing::warn!(stream_id, %target_addr, "connect admission semaphore closed");
                socks5_reply(&mut stream, 0x04).await?;
                return Err(anyhow::anyhow!("connect admission semaphore closed"));
            }
            Err(_) => {
                tracing::warn!(
                    stream_id,
                    %target_addr,
                    "connect admission saturated"
                );
                socks5_reply(&mut stream, 0x04).await?;
                return Err(anyhow::anyhow!("connect admission saturated"));
            }
        };

    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    relay.clients.insert(stream_id, tx);

    let tunnel_ready = relay.register_tunnel_waiter(stream_id);
    let notified = tunnel_ready.notified();
    let tunnel_ready_reader = tunnel_ready.clone();

    async fn cleanup_stream(relay: &Arc<Relay>, stream_id: u32) {
        relay.clients.remove(&stream_id);
        relay.streams.remove(&stream_id);
        relay.receivers.remove(&stream_id);
        relay.tunnel_ready.remove(&stream_id);
        relay.clear_tunnel_established(stream_id);
        relay.sender.cleanup_stream(stream_id).await;
    }

    let (frame, _seq) = relay.build_connect_frame(stream_id, &target_addr);
    if let Err(e) = relay
        .send_connect_frame(server_addr, frame, ICMP_TUNNEL_REQUEST, stream_id)
        .await
    {
        tracing::warn!(stream_id, %target_addr, ?e, "failed to send CONNECT");
        cleanup_stream(&relay, stream_id).await;
        drop(connect_permit);
        socks5_reply(&mut stream, 0x04).await?;
        return Err(e.into());
    }

    let queued = MAX_PENDING_CONNECTS.saturating_sub(connect_semaphore.available_permits());
    let connect_timeout_secs = CONNECT_TIMEOUT_SECS + (queued / 64).min(120) as u64;
    let connect_timeout = Duration::from_secs(connect_timeout_secs);
    if connect_timeout_secs > CONNECT_TIMEOUT_SECS {
        tracing::warn!(
            stream_id,
            %target_addr,
            connect_timeout_secs,
            queued,
            "inferatunnel client: extended CONNECT timeout due to queue pressure"
        );
    }

    // A SOCKS CONNECT success means the destination TCP connection exists. Wait for
    // the server's CONNECTED frame before acknowledging success to the application.
    if !relay.is_tunnel_established(stream_id) {
        let deadline = tokio::time::Instant::now() + connect_timeout;
        let notified = notified;
        tokio::pin!(notified);
        let mut connected = false;
        loop {
            if relay.has_received_fin(stream_id) || relay.finished_streams.contains_key(&stream_id)
            {
                break;
            }
            tokio::select! {
                _ = &mut notified => {
                    connected = relay.is_tunnel_established(stream_id);
                    break;
                }
                _ = tokio::time::sleep_until(deadline) => break,
                _ = tokio::time::sleep(Duration::from_millis(50)) => {},
            }
        }
        if !connected {
            cleanup_stream(&relay, stream_id).await;
            socks5_reply(&mut stream, 0x04).await?;
            return Err(anyhow::anyhow!("destination CONNECT failed or timed out"));
        }
    }
    if !relay.is_tunnel_established(stream_id) {
        cleanup_stream(&relay, stream_id).await;
        socks5_reply(&mut stream, 0x04).await?;
        return Err(anyhow::anyhow!("destination CONNECT failed"));
    }
    socks5_reply(&mut stream, 0x00).await?;
    drop(connect_permit);

    if relay.has_received_fin(stream_id) || relay.finished_streams.contains_key(&stream_id) {
        cleanup_stream(&relay, stream_id).await;
        return Err(anyhow::anyhow!("tunnel closed during connect"));
    }

    let (mut reader, mut writer) = stream.into_split();
    let cancel_token = CancellationToken::new();
    relay.register_stream_cancel(stream_id, cancel_token.clone());
    let last_activity = Arc::new(AtomicU64::new(monotonic_nanos()));

    let writer_task = tokio::spawn({
        let stream_id = stream_id;
        let last_activity = last_activity.clone();
        let cancel_token = cancel_token.clone();
        async move {
            loop {
                tokio::select! {
                    _ = cancel_token.cancelled() => break,
                    maybe_data = rx.recv() => {
                        match maybe_data {
                            Some(data) => {
                                if writer.write_all(&data).await.is_err() {
                                    break;
                                }
                                if writer.flush().await.is_err() {
                                    break;
                                }
                                last_activity.store(monotonic_nanos(), Ordering::Relaxed);
                            }
                            None => break,
                        }
                    }
                }
            }
            let _ = writer.shutdown().await;
            tracing::debug!(stream_id, "socks5 writer ended");
        }
    });

    let reader_task = tokio::spawn({
        let relay = relay.clone();
        let server_addr = server_addr;
        let stream_id = stream_id;
        let cancel_token = cancel_token.clone();
        let last_activity = last_activity.clone();

        async move {
            if !relay.is_tunnel_established(stream_id) {
                match tokio::time::timeout(connect_timeout, tunnel_ready_reader.notified()).await {
                    Ok(()) => {}
                    Err(_) => return,
                }
            }
            if cancel_token.is_cancelled() {
                return;
            }

            let mut buf = [0u8; 65536];
            // Keep chunk size aligned with negotiated path config
            let chunk_size = relay.chunk_plaintext();

            loop {
                tokio::select! {
                    _ = cancel_token.cancelled() => break,
                    result = tokio::time::timeout(Duration::from_millis(10), reader.read(&mut buf)) => {
                        match result {
                            Ok(Ok(0)) => break,
                            Ok(Ok(n)) => {
                                last_activity.store(monotonic_nanos(), Ordering::Relaxed);
                                let mut offset = 0;
                                // Batch multiple frames if we have enough data
                                let mut frames_to_send = Vec::new();
                                while offset < n {
                                    let end = (offset + chunk_size).min(n);
                                    let chunk = &buf[offset..end];
                                    let (frame, _) = relay.build_data_frame(stream_id, chunk.to_vec());
                                    frames_to_send.push(frame);
                                    offset = end;
                                }
                                // Send all frames for this read; retry briefly on backpressure.
                                for frame in frames_to_send {
                                    let mut ok = false;
                                    for attempt in 0..6 {
                                        if relay
                                            .send_frame_client(
                                                server_addr,
                                                frame.clone(),
                                                ICMP_TUNNEL_REQUEST,
                                                stream_id,
                                            )
                                            .is_ok()
                                        {
                                            ok = true;
                                            break;
                                        }
                                        if attempt < 5 {
                                            tokio::task::yield_now().await;
                                            tokio::time::sleep(Duration::from_millis(2)).await;
                                        }
                                    }
                                    if !ok {
                                        tracing::warn!(
                                            stream_id,
                                            "socks5 upload stalled, closing stream"
                                        );
                                        cancel_token.cancel();
                                        break;
                                    }
                                }
                            }
                            Ok(Err(_)) => break,
                            Err(_) => {
                                // Timeout - just continue loop to check FIN
                            }
                        }
                    }
                }

                if relay.has_received_fin(stream_id) {
                    break;
                }
            }

            if !relay.has_received_fin(stream_id) {
                let (fin_frame, _) = relay.build_close_frame(stream_id);
                let _ =
                    relay.send_frame_client(server_addr, fin_frame, ICMP_TUNNEL_REQUEST, stream_id);
            }
            // Always cancel the writer so tokio::join! can complete even when
            // the server stopped sending data (no more relay.clients[stream_id]
            // entries) but the writer is still blocked on rx.recv().
            // Without this, a stream with a gap in its receive buffer keeps the
            // writer alive forever and the SOCKS connection to Firefox never closes.
            cancel_token.cancel();
            tracing::debug!(stream_id, "socks5 reader ended");
        }
    });

    let monitor_task = tokio::spawn({
        let cancel_token = cancel_token.clone();
        let last_activity = last_activity.clone();
        let stream_id = stream_id;

        async move {
            let idle_timeout = Duration::from_secs(STREAM_IDLE_TIMEOUT_SECS);
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if cancel_token.is_cancelled() {
                    break;
                }
                let last_nanos = last_activity.load(Ordering::Relaxed);
                let now_nanos = monotonic_nanos();
                let elapsed = Duration::from_nanos(now_nanos.saturating_sub(last_nanos));
                if elapsed >= idle_timeout {
                    tracing::debug!(stream_id, "idle timeout");
                    cancel_token.cancel();
                    break;
                }
            }
        }
    });

    let (reader_result, writer_result) = tokio::join!(reader_task, writer_task);
    monitor_task.abort();

    if let Err(e) = reader_result {
        tracing::debug!(stream_id, ?e, "reader task join error");
    }
    if let Err(e) = writer_result {
        tracing::debug!(stream_id, ?e, "writer task join error");
    }

    if !relay.has_received_fin(stream_id) && !relay.finished_streams.contains_key(&stream_id) {
        let (close_frame, _) = relay.build_close_frame(stream_id);
        let _ = relay.send_frame_client(server_addr, close_frame, ICMP_TUNNEL_REQUEST, stream_id);
        // Yield to give the sender task a chance to dispatch the close frame
        // before we mark the stream closed and remove sender-side state.
        tokio::task::yield_now().await;
    }

    cleanup_stream(&relay, stream_id).await;
    tracing::debug!(stream_id, "socks5 stream closed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{format_target_host_port, monotonic_nanos};

    #[test]
    fn brackets_ipv6_socks_target() {
        assert_eq!(
            format_target_host_port("2001:db8::1", 443, true),
            "[2001:db8::1]:443"
        );
        assert_eq!(
            format_target_host_port("example.org", 443, false),
            "example.org:443"
        );
    }

    #[test]
    fn monotonic_activity_clock_advances() {
        let first = monotonic_nanos();
        std::thread::sleep(std::time::Duration::from_millis(1));
        assert!(monotonic_nanos() > first);
    }
}
