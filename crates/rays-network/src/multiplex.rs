//! HTTP/2 stream and connection flow control, carried *inside* authenticated
//! Noise records. The public ingress remains the existing WS/TLS/QUIC/poll path.
//! HTTP/2 is framing here: logical requests never carry credentials or URLs.
use crate::{
    carrier::{Link, MAX_RECORD},
    crypto::Cipher,
    wire::CHUNK,
};
use anyhow::{anyhow, bail, ensure, Result};
use axum::{
    body::Bytes,
    http::{Request, Response, StatusCode},
};
use futures_util::future::poll_fn;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;

pub(crate) const STREAM_LIMIT: u32 = 2048;
// These windows bound bytes still held by HTTP/2. Each logical reader also
// holds at most one partial record and the bounded Link receive queue.
// A 32 KiB stream window limited a single download to ~110 KiB/s over a
// 300 ms carrier. Credit is still returned only after local consumption, and
// the connection window bounds aggregate receive data regardless of flow count.
// One MiB can be exhausted by four paused app streams. Keep bounded
// connection headroom for bursts from another app without increasing the
// per-stream window or preallocating buffers for idle connections.
const CONNECTION_WINDOW: u32 = 8 * 1024 * 1024;
const STREAM_WINDOW: u32 = 256 * 1024;

#[derive(Clone)]
pub(crate) struct Client {
    sender: Arc<Mutex<h2::client::SendRequest<Bytes>>>,
    cancel: CancellationToken,
    draining: Arc<std::sync::atomic::AtomicBool>,
    streams: Arc<std::sync::atomic::AtomicUsize>,
    received: Arc<std::sync::atomic::AtomicU64>,
}
impl Client {
    pub(crate) async fn start(
        link: Link,
        cipher: Cipher,
        parent: &CancellationToken,
    ) -> Result<Self> {
        let cancel = parent.child_token();
        let diagnostic_id = link.diagnostic_id;
        crate::diagnostics::record(diagnostic_id, "multiplex_started");
        let received = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let io = encrypted_io(link, cipher, cancel.clone(), Some(received.clone()));
        let (sender, connection) = h2::client::Builder::new()
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_concurrent_streams(STREAM_LIMIT)
            .max_send_buffer_size(CHUNK * 2)
            .max_header_list_size(1024)
            .handshake(io)
            .await?;
        let sender = Arc::new(Mutex::new(sender));
        let streams = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        tokio::spawn(drive_client(
            connection,
            streams.clone(),
            cancel.clone(),
            diagnostic_id,
        ));
        Ok(Self {
            sender,
            cancel,
            streams,
            received,
            draining: Arc::default(),
        })
    }
    pub(crate) fn received_bytes(&self) -> u64 {
        self.received.load(std::sync::atomic::Ordering::Relaxed)
    }
    // Stop opening streams on this generation only. Existing streams keep
    // their handles until they finish or the connection heartbeat expires.
    pub(crate) fn drain(&self) {
        self.draining
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
    pub(crate) fn is_closed(&self) -> bool {
        self.cancel.is_cancelled() || self.draining.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub(crate) async fn open(&self) -> Result<Link> {
        Ok(self.open_with_headers().await?.0)
    }
    pub(crate) async fn open_with_headers(
        &self,
    ) -> Result<(Link, tokio::sync::oneshot::Receiver<()>)> {
        ensure!(!self.is_closed(), "multiplex carrier closed");
        let (response, output) = {
            let mut sender = self.sender.lock().await;
            poll_fn(|cx| sender.poll_ready(cx)).await?;
            sender.send_request(
                Request::builder()
                    .method("POST")
                    .uri("https://rays.internal/stream")
                    .body(())?,
                false,
            )?
        };
        // Send the first authenticated logical record alongside the stream
        // headers instead of waiting an extra carrier round trip for HTTP 200.
        let (accepted, headers) = tokio::sync::oneshot::channel();
        let link = stream_link(
            async move {
                let response = response.await?;
                ensure!(
                    response.status() == StatusCode::OK,
                    "logical stream rejected"
                );
                // The peer accepts the logical stream before dialing a target.
                // Report that separately from the target's eventual response.
                let _ = accepted.send(());
                Ok(response.into_body())
            },
            output,
            &self.cancel,
            Some(StreamCount::new(self.streams.clone())),
        );
        Ok((link, headers))
    }
}

// Reserve room for fresh interactive DATA even when many app consumers pause.
// The advertised credit grows on demand, not by preallocating buffers. Cap it
// independently of the peer's stream limit so a large idle set stays bounded.
const MAX_CONNECTION_WINDOW: u32 = 32 * 1024 * 1024;
fn receive_window(streams: usize) -> u32 {
    CONNECTION_WINDOW
        .saturating_add(
            u32::try_from(streams)
                .unwrap_or(u32::MAX)
                .saturating_mul(STREAM_WINDOW),
        )
        .min(MAX_CONNECTION_WINDOW)
}

struct StreamCount(Arc<std::sync::atomic::AtomicUsize>);
impl StreamCount {
    fn new(streams: Arc<std::sync::atomic::AtomicUsize>) -> Self {
        streams.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self(streams)
    }
}
impl Drop for StreamCount {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

async fn drive_client(
    mut connection: h2::client::Connection<DuplexStream, Bytes>,
    streams: Arc<std::sync::atomic::AtomicUsize>,
    stop: CancellationToken,
    diagnostic_id: u64,
) -> Result<()> {
    let mut ping = connection
        .ping_pong()
        .ok_or_else(|| anyhow!("missing keepalive"))?;
    let heartbeat = async {
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            // Progressing DATA may delay PONG; encrypted_io independently bounds silence.
            ping.ping(h2::Ping::opaque()).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::pin!(heartbeat);
    let mut target = CONNECTION_WINDOW;
    let driver = poll_fn(|cx| {
        let next = receive_window(streams.load(std::sync::atomic::Ordering::Relaxed));
        if next != target {
            connection.set_target_window_size(next);
            target = next;
        }
        std::future::Future::poll(std::pin::Pin::new(&mut connection), cx)
    });
    let result = tokio::select! {
        _ = stop.cancelled() => Ok(()),
        result = driver => {
            crate::diagnostics::record(diagnostic_id, if result.is_ok() {"h2_peer_closed"} else {"h2_driver_failed"});
            result.map_err(anyhow::Error::from)
        },
        result = &mut heartbeat => {
            crate::diagnostics::record(diagnostic_id, "h2_heartbeat_failed");
            result
        },
    };
    stop.cancel();
    result
}

pub(crate) async fn server(
    link: Link,
    cipher: Cipher,
    cancel: CancellationToken,
) -> Result<h2::server::Connection<DuplexStream, Bytes>> {
    Ok(h2::server::Builder::new()
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_concurrent_streams(STREAM_LIMIT)
        .max_send_buffer_size(CHUNK * 2)
        .max_header_list_size(1024)
        .handshake(encrypted_io(link, cipher, cancel, None))
        .await?)
}
pub(crate) fn accept(
    request: Request<h2::RecvStream>,
    mut response: h2::server::SendResponse<Bytes>,
    cancel: &CancellationToken,
) -> Result<Link> {
    ensure!(
        request.method() == "POST" && request.uri().path() == "/stream",
        "invalid logical stream"
    );
    let output =
        response.send_response(Response::builder().status(StatusCode::OK).body(())?, false)?;
    Ok(stream_link(
        async move { Ok(request.into_body()) },
        output,
        cancel,
        None,
    ))
}

fn stream_link<F>(
    input: F,
    mut output: h2::SendStream<Bytes>,
    parent: &CancellationToken,
    stream_count: Option<StreamCount>,
) -> Link
where
    F: std::future::Future<Output = Result<h2::RecvStream>> + Send + 'static,
{
    let (link, mut send, receive, cancel) = Link::channels();
    let parent = parent.clone();
    tokio::spawn(async move {
        let _stream_count = stream_count;
        let read = async {
            let mut input = input.await?;
            let mut pending = Bytes::new();
            loop {
                let mut prefix = [0; 4];
                read_exact(&mut input, &mut pending, &mut prefix).await?;
                let length = u32::from_be_bytes(prefix) as usize;
                ensure!(
                    (1..=MAX_RECORD).contains(&length),
                    "invalid multiplex record size"
                );
                let mut record = vec![0; length];
                read_exact(&mut input, &mut pending, &mut record).await?;
                receive
                    .send(Ok(record))
                    .await
                    .map_err(|_| anyhow!("logical receiver closed"))?;
                // A full bounded queue stops reading this stream. Framing
                // returns credit incrementally, including partial records.
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        };
        let write = async {
            while let Some(record) = send.recv().await {
                ensure!(
                    (1..=MAX_RECORD).contains(&record.len()),
                    "invalid multiplex record size"
                );
                let mut framed = Vec::with_capacity(record.len() + 4);
                framed.extend_from_slice(&(record.len() as u32).to_be_bytes());
                framed.extend_from_slice(&record);
                let mut framed = Bytes::from(framed);
                while !framed.is_empty() {
                    output.reserve_capacity(framed.len());
                    let capacity = poll_fn(|cx| output.poll_capacity(cx))
                        .await
                        .ok_or_else(|| anyhow!("logical sender closed"))??;
                    let n = capacity.min(framed.len());
                    if n != 0 {
                        output.send_data(framed.split_to(n), false)?;
                    }
                }
            }
            Ok::<(), anyhow::Error>(())
        };
        tokio::select! { _=cancel.cancelled()=>{}, _=parent.cancelled()=>{}, _=read=>{}, _=write=>{} }
        cancel.cancel();
    });
    link
}
async fn read_exact(
    input: &mut h2::RecvStream,
    pending: &mut Bytes,
    dest: &mut [u8],
) -> Result<()> {
    let mut cursor = 0;
    while cursor < dest.len() {
        if pending.is_empty() {
            // Empty Bytes slices can still retain an entire HTTP/2 frame.
            // Release that allocation before parking an idle logical stream.
            *pending = Bytes::new();
            *pending = input
                .data()
                .await
                .ok_or_else(|| anyhow!("multiplex stream closed"))??;
            ensure!(!pending.is_empty(), "empty multiplex data record");
        }
        let n = pending.len().min(dest.len() - cursor);
        dest[cursor..cursor + n].copy_from_slice(&pending.split_to(n));
        // Returning credit only after the entire record is delivered can
        // deadlock the carrier: many partial records can consume its whole
        // connection window before any reader receives its final bytes.
        input.flow_control().release_capacity(n)?;
        cursor += n;
    }
    Ok(())
}

fn encrypted_io(
    mut link: Link,
    mut cipher: Cipher,
    cancel: CancellationToken,
    received: Option<Arc<std::sync::atomic::AtomicU64>>,
) -> DuplexStream {
    let diagnostic_id = link.diagnostic_id;
    let (io, socket) = tokio::io::duplex(CHUNK * 2);
    tokio::spawn(async move {
        let result = async {
            let (mut read, mut write) = tokio::io::split(socket);
            let mut buffer = vec![0; link.write_chunk.clamp(1, CHUNK)];
            // Hold the read buffer until a bounded send slot is available.
            // Avoid copying every plaintext chunk to a second allocation.
            let mut outgoing = 0;
            let mut incoming = Vec::new();
            let mut written = 0;
            let tx = link.tx.clone();
            let mut deadline = tokio::time::Instant::now() + Duration::from_secs(40);
            loop {
                tokio::select! {
                    _=cancel.cancelled()=>break,
                    _=tokio::time::sleep_until(deadline)=>bail!("multiplex peer timed out"),
                    n=read.read(&mut buffer), if outgoing == 0=>{
                        outgoing = n?;
                        if outgoing == 0 { break; }
                    },
                    permit=tx.reserve(), if outgoing != 0=>{
                        let permit=permit.map_err(|_|anyhow!("carrier closed"))?;
                        permit.send(cipher.encrypt(&buffer[..outgoing])?);
                        outgoing = 0;
                    },
                    record=link.recv(), if incoming.is_empty()=>{
                        incoming=cipher.decrypt(&record?)?;
                        if let Some(received) = &received {
                            received.fetch_add(incoming.len() as u64, std::sync::atomic::Ordering::Relaxed);
                        }
                        ensure!(!incoming.is_empty() && incoming.len()<=CHUNK,"invalid multiplex payload");
                        written=0;
                        deadline=tokio::time::Instant::now()+Duration::from_secs(40);
                    },
                    n=write.write(&incoming[written..]), if !incoming.is_empty()=>{
                        let n=n?;ensure!(n>0,"multiplex input closed");written+=n;
                        if written==incoming.len(){incoming.clear(); written=0;}
                    },
                }
            }
            Ok::<(),anyhow::Error>(())
        }.await;
        if let Err(error) = result {
            if !cancel.is_cancelled() {
                let kind = match error.to_string().as_str() {
                    "multiplex peer timed out" => "multiplex_data_timeout",
                    "carrier closed" => "underlying_carrier_closed",
                    "replayed or out-of-order carrier record" => "carrier_nonce_mismatch",
                    "invalid multiplex payload" => "invalid_multiplex_payload",
                    _ => "encrypted_carrier_failed",
                };
                crate::diagnostics::record(diagnostic_id, kind);
            }
        }
        cancel.cancel();
    });
    io
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    #[tokio::test(start_paused = true)]
    async fn delayed_heartbeat_reply_does_not_close_a_progressing_carrier() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let parent = CancellationToken::new();
        let (link, mut outgoing, incoming, _) = Link::channels();
        let (relay, server_io) = tokio::io::duplex(CHUNK * 8);
        let (mut read, mut write) = tokio::io::split(relay);
        let upload = tokio::spawn(async move {
            while let Some(bytes) = outgoing.recv().await {
                write.write_all(&bytes).await?;
            }
            Ok::<_, anyhow::Error>(())
        });
        let dropped = Arc::new(AtomicUsize::new(0));
        let count = dropped.clone();
        let download = tokio::spawn(async move {
            loop {
                let mut header = [0u8; 9];
                read.read_exact(&mut header).await?;
                let n = (usize::from(header[0]) << 16)
                    | (usize::from(header[1]) << 8)
                    | usize::from(header[2]);
                ensure!(n <= CHUNK, "unexpected test HTTP/2 frame size");
                let mut body = vec![0; n];
                read.read_exact(&mut body).await?;
                // Model a delayed peer PONG while stream DATA keeps arriving.
                if header[3] == 6 && header[4] & 1 != 0 {
                    count.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                let mut frame = header.to_vec();
                frame.extend(body);
                incoming
                    .send(Ok(frame))
                    .await
                    .map_err(|_| anyhow!("test client closed"))?;
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        });
        let stopped = parent.clone();
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await?;
            while let Some(request) = connection.accept().await {
                let (request, response) = request?;
                let mut stream = accept(request, response, &stopped)?;
                tokio::spawn(async move {
                    while let Ok(bytes) = stream.recv().await {
                        if stream.send(bytes).await.is_err() {
                            break;
                        }
                    }
                });
            }
            Ok::<(), anyhow::Error>(())
        });
        let peer = Client::start(link, Cipher::multiplexed(), &parent).await?;
        let mut stream = peer.open().await?;
        for i in 0u8..34 {
            stream.send(vec![i; 32]).await?;
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), stream.recv()).await??,
                vec![i; 32]
            );
            assert!(
                !peer.is_closed(),
                "late PONG closed a carrier carrying healthy DATA"
            );
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            1,
            "keep at most one ping outstanding"
        );
        // The same missing PONG must not preserve an actually silent peer.
        tokio::time::sleep(Duration::from_secs(41)).await;
        assert!(
            peer.is_closed(),
            "silent carriers still need the independent inactivity bound"
        );
        parent.cancel();
        upload.abort();
        download.abort();
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn first_record_is_sent_before_waiting_for_stream_response() -> Result<()> {
        let (client_io, server_io) = tokio::io::duplex(CHUNK * 2);
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await?;
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    request = connection.accept() => {
                        let Some(Ok((request, mut response))) = request else {break;};
                        tokio::spawn(async move {
                            let mut body = request.into_body();
                            let mut bytes = Vec::new();
                            while bytes.len() < 7 {
                                let data = body.data().await.ok_or_else(|| anyhow!("missing first record"))??;
                                bytes.extend_from_slice(&data);
                                body.flow_control().release_capacity(data.len())?;
                            }
                            ensure!(bytes == [0,0,0,3,1,2,3], "incorrect pipelined record");
                            // Deliberately wait for request DATA before replying.
                            let mut output = response.send_response(Response::new(()), false)?;
                            output.send_data(Bytes::from(bytes), true)?;
                            Ok::<(), anyhow::Error>(())
                        });
                    }
                }
            }
            Ok::<(), anyhow::Error>(())
        });
        let (sender, connection) = h2::client::handshake(client_io).await?;
        let driver = tokio::spawn(connection);
        let peer = Client {
            sender: Arc::new(Mutex::new(sender)),
            cancel: cancel.clone(),
            streams: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            received: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            draining: Arc::default(),
        };
        let (mut link, headers) =
            tokio::time::timeout(Duration::from_secs(1), peer.open_with_headers()).await??;
        link.send(vec![1, 2, 3]).await?;
        tokio::time::timeout(Duration::from_secs(1), headers).await??;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), link.recv()).await??,
            vec![1, 2, 3]
        );
        cancel.cancel();
        driver.abort();
        server.await??;
        Ok(())
    }

    struct Peer {
        streams: Arc<std::sync::atomic::AtomicUsize>,
        sender: Arc<Mutex<h2::client::SendRequest<Bytes>>>,
        _connection: tokio::task::JoinHandle<Result<()>>,
    }

    async fn pair(
        mut on_link: impl FnMut(Link, usize) + Send + 'static,
    ) -> Result<(Peer, tokio::task::JoinHandle<Result<()>>)> {
        let (client_io, server_io) = tokio::io::duplex(CHUNK * 8);
        let cancel = CancellationToken::new();
        let server_cancel = cancel.clone();
        let server_task = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .initial_window_size(STREAM_WINDOW)
                .initial_connection_window_size(CONNECTION_WINDOW)
                .max_concurrent_streams(STREAM_LIMIT)
                .max_send_buffer_size(CHUNK * 2)
                .max_header_list_size(1024)
                .handshake(server_io)
                .await?;
            let mut accepted = 0;
            loop {
                tokio::select! {
                    _ = server_cancel.cancelled() => break,
                    incoming = connection.accept() => {
                        let Some(Ok((request, response))) = incoming else { break; };
                        let Ok(link) = accept(request, response, &server_cancel) else { continue; };
                        accepted += 1;
                        on_link(link, accepted);
                    }
                }
            }
            Ok::<(), anyhow::Error>(())
        });
        let (sender, connection) = h2::client::Builder::new()
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_concurrent_streams(STREAM_LIMIT)
            .max_send_buffer_size(CHUNK * 2)
            .max_header_list_size(1024)
            .handshake(client_io)
            .await?;
        let sender = Arc::new(Mutex::new(sender));
        let streams = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let connection_task = tokio::spawn(drive_client(connection, streams.clone(), cancel, 0));
        Ok((
            Peer {
                streams,
                sender,
                _connection: connection_task,
            },
            server_task,
        ))
    }

    async fn open(
        peer: &Peer,
        method: &str,
        path: &str,
    ) -> Result<(h2::RecvStream, h2::SendStream<Bytes>)> {
        let (response, output) = {
            let mut sender = peer.sender.lock().await;
            poll_fn(|cx| sender.poll_ready(cx)).await?;
            sender.send_request(
                Request::builder()
                    .method(method)
                    .uri(format!("https://rays.internal{path}"))
                    .body(())?,
                false,
            )?
        };
        peer.streams
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let response = response.await?;
        ensure!(
            response.status() == StatusCode::OK,
            "logical stream rejected"
        );
        Ok((response.into_body(), output))
    }

    async fn send_record(output: &mut h2::SendStream<Bytes>, record: &[u8]) -> Result<()> {
        let mut framed = Vec::with_capacity(record.len() + 4);
        framed.extend_from_slice(&(record.len() as u32).to_be_bytes());
        framed.extend_from_slice(record);
        let mut framed = Bytes::from(framed);
        while !framed.is_empty() {
            output.reserve_capacity(framed.len());
            let capacity = poll_fn(|cx| output.poll_capacity(cx))
                .await
                .ok_or_else(|| anyhow!("test stream closed"))??;
            let n = capacity.min(framed.len());
            if n != 0 {
                output.send_data(framed.split_to(n), false)?;
            }
        }
        Ok(())
    }

    async fn receive_record(input: &mut h2::RecvStream) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        loop {
            let data = input
                .data()
                .await
                .ok_or_else(|| anyhow!("test stream closed"))??;
            bytes.extend_from_slice(&data);
            if bytes.len() >= 4 {
                let length = u32::from_be_bytes(bytes[..4].try_into()?) as usize;
                if bytes.len() >= length + 4 {
                    return Ok(bytes[4..length + 4].to_vec());
                }
            }
        }
    }

    #[test]
    fn receive_credit_is_bounded_and_released_streams_are_not_counted() {
        assert_eq!(receive_window(0), CONNECTION_WINDOW);
        assert_eq!(receive_window(48), 20 * 1024 * 1024);
        assert_eq!(receive_window(usize::MAX), MAX_CONNECTION_WINDOW);
        let streams = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first = StreamCount::new(streams.clone());
        let second = StreamCount::new(streams.clone());
        assert_eq!(streams.load(std::sync::atomic::Ordering::Relaxed), 2);
        drop(first);
        assert_eq!(streams.load(std::sync::atomic::Ordering::Relaxed), 1);
        drop(second);
        assert_eq!(streams.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn many_paused_downloads_leave_room_for_interactive_data() -> Result<()> {
        let (peer, server_task) = pair(|mut link, index| {
            tokio::spawn(async move {
                if index <= 48 {
                    for _ in 0..64 {
                        if link.send(vec![0x5a; CHUNK]).await.is_err() {
                            break;
                        }
                    }
                } else {
                    let _ = link.send(b"interactive".to_vec()).await;
                }
                let _ = link.recv().await;
            });
        })
        .await?;
        let mut held = Vec::new();
        for _ in 0..48 {
            let (body, output) = open(&peer, "POST", "/stream").await?;
            held.push((body, output));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            let (mut body, _output) = open(&peer, "POST", "/stream").await?;
            assert_eq!(receive_record(&mut body).await?, b"interactive");
            Ok::<(), anyhow::Error>(())
        })
        .await;
        drop(held);
        server_task.abort();
        peer._connection.abort();
        result??;
        Ok(())
    }

    #[tokio::test]
    async fn paused_app_streams_leave_room_for_another_app() -> Result<()> {
        let held = Arc::new(StdMutex::new(Vec::new()));
        let held_for_server = held.clone();
        let (peer, server_task) = pair(move |mut link, index| {
            if index <= 16 {
                held_for_server.lock().unwrap().push(link);
            } else {
                tokio::spawn(async move {
                    while let Ok(record) = link.recv().await {
                        if link.send(record).await.is_err() {
                            break;
                        }
                    }
                });
            }
        })
        .await?;
        let mut bodies = Vec::new();
        let mut writers = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let (body, mut output) = open(&peer, "POST", "/stream").await?;
            bodies.push(body);
            writers.spawn(async move {
                for _ in 0..128 {
                    send_record(&mut output, &[0x5a; CHUNK]).await?;
                }
                Ok::<_, anyhow::Error>(())
            });
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            writers.try_join_next().is_none(),
            "paused streams must remain bounded"
        );
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            let (mut body, mut output) = open(&peer, "POST", "/stream").await?;
            send_record(&mut output, b"new-app").await?;
            assert_eq!(receive_record(&mut body).await?, b"new-app");
            Ok::<_, anyhow::Error>(())
        })
        .await;
        writers.abort_all();
        drop(bodies);
        drop(held);
        server_task.abort();
        peer._connection.abort();
        result??;
        Ok(())
    }

    #[tokio::test]
    async fn partial_records_cannot_exhaust_shared_receive_credit() -> Result<()> {
        let (peer, server_task) = pair(|mut link, _| {
            tokio::spawn(async move {
                while let Ok(record) = link.recv().await {
                    if link.send(record).await.is_err() {
                        break;
                    }
                }
            });
        })
        .await?;
        let mut streams = Vec::new();
        // Exactly fill the connection window with incomplete records. Every
        // reader needs the final four bytes before it can deliver a record.
        for _ in 0..CONNECTION_WINDOW as usize / CHUNK {
            let (body, mut output) = open(&peer, "POST", "/stream").await?;
            let mut prefix = vec![0x5a; CHUNK];
            prefix[..4].copy_from_slice(&(CHUNK as u32).to_be_bytes());
            output.send_data(Bytes::from(prefix), false)?;
            streams.push((body, output));
        }
        let result = tokio::time::timeout(Duration::from_secs(3), async {
            for (mut body, mut output) in streams {
                output.send_data(Bytes::from_static(&[0x5a; 4]), false)?;
                assert_eq!(receive_record(&mut body).await?, vec![0x5a; CHUNK]);
            }
            Ok::<_, anyhow::Error>(())
        })
        .await;
        server_task.abort();
        peer._connection.abort();
        result??;
        Ok(())
    }

    #[tokio::test]
    async fn malformed_logical_request_does_not_poison_peer_streams() -> Result<()> {
        let (peer, server_task) = pair(|_, _| {}).await?;
        let malformed = open(&peer, "GET", "/not-a-stream").await;
        assert!(malformed.is_err(), "malformed logical request was accepted");
        let (body, _) =
            tokio::time::timeout(Duration::from_secs(2), open(&peer, "POST", "/stream")).await??;
        drop(body);
        server_task.abort();
        peer._connection.abort();
        Ok(())
    }

    #[tokio::test]
    async fn stalled_stream_is_bounded_and_dropping_it_leaves_peer_usable() -> Result<()> {
        let stalled = Arc::new(StdMutex::new(None::<Link>));
        let stalled_for_server = stalled.clone();
        let (peer, server_task) = pair(move |mut link, index| {
            if index == 1 {
                *stalled_for_server
                    .lock()
                    .expect("stalled link mutex poisoned") = Some(link);
            } else {
                tokio::spawn(async move {
                    while let Ok(record) = link.recv().await {
                        if link.send(record).await.is_err() {
                            break;
                        }
                    }
                });
            }
        })
        .await?;

        let (slow_body, mut slow_output) = open(&peer, "POST", "/stream").await?;
        let stop_slow = CancellationToken::new();
        let stop_writer = stop_slow.clone();
        let slow_sender = tokio::spawn(async move {
            for _ in 0..128 {
                tokio::select! {
                    _ = stop_writer.cancelled() => break,
                    result = send_record(&mut slow_output, &[0x5a; 16 * 1024]) => result?,
                }
            }
            Ok::<(), anyhow::Error>(())
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(300), async {
                while !slow_sender.is_finished() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .is_err(),
            "stalled stream unexpectedly accepted its full payload"
        );

        let (mut peer_body, mut peer_output) =
            tokio::time::timeout(Duration::from_secs(2), open(&peer, "POST", "/stream")).await??;
        let payload = b"peer-remains-live";
        send_record(&mut peer_output, payload).await?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), receive_record(&mut peer_body)).await??,
            payload
        );

        // Closing the stalled body sends a stream reset, returning its unused
        // flow-control credit without terminating the shared H2 connection.
        drop(slow_body);
        stop_slow.cancel();
        assert!(tokio::time::timeout(Duration::from_secs(2), slow_sender)
            .await?
            .is_ok());

        let (mut final_body, mut final_output) =
            tokio::time::timeout(Duration::from_secs(2), open(&peer, "POST", "/stream")).await??;
        send_record(&mut final_output, b"still-live-after-reset").await?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), receive_record(&mut final_body)).await??,
            b"still-live-after-reset"
        );
        server_task.abort();
        peer._connection.abort();
        Ok(())
    }
}
