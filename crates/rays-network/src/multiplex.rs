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
        let io = encrypted_io(link, cipher, cancel.clone());
        let (sender, mut connection) = h2::client::Builder::new()
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_concurrent_streams(STREAM_LIMIT)
            .max_send_buffer_size(CHUNK * 2)
            .max_header_list_size(1024)
            .handshake(io)
            .await?;
        let mut ping = connection
            .ping_pong()
            .ok_or_else(|| anyhow!("missing keepalive"))?;
        let stop = cancel.clone();
        tokio::spawn(async move {
            let heartbeat = async {
                loop {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    tokio::time::timeout(Duration::from_secs(20), ping.ping(h2::Ping::opaque()))
                        .await??;
                }
                #[allow(unreachable_code)]
                Ok::<(), anyhow::Error>(())
            };
            tokio::select! {
                _=stop.cancelled()=>{},
                result=&mut connection=>{crate::diagnostics::record(diagnostic_id, if result.is_ok() {"h2_peer_closed"} else {"h2_driver_failed"});},
                _=heartbeat=>{crate::diagnostics::record(diagnostic_id, "h2_heartbeat_failed");}
            }
            stop.cancel();
        });
        Ok(Self {
            sender: Arc::new(Mutex::new(sender)),
            cancel,
            draining: Arc::default(),
        })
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
        Ok(stream_link(
            async move {
                let response = response.await?;
                ensure!(
                    response.status() == StatusCode::OK,
                    "logical stream rejected"
                );
                Ok(response.into_body())
            },
            output,
            &self.cancel,
        ))
    }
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
        .handshake(encrypted_io(link, cipher, cancel))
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
    ))
}

fn stream_link<F>(input: F, mut output: h2::SendStream<Bytes>, parent: &CancellationToken) -> Link
where
    F: std::future::Future<Output = Result<h2::RecvStream>> + Send + 'static,
{
    let (link, mut send, receive, cancel) = Link::channels();
    let parent = parent.clone();
    tokio::spawn(async move {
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

fn encrypted_io(mut link: Link, mut cipher: Cipher, cancel: CancellationToken) -> DuplexStream {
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
            draining: Arc::default(),
        };
        let mut link = tokio::time::timeout(Duration::from_secs(1), peer.open()).await??;
        link.send(vec![1, 2, 3]).await?;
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
        let connection_task = tokio::spawn(async move {
            connection.await?;
            Ok::<(), anyhow::Error>(())
        });
        Ok((
            Peer {
                sender: Arc::new(Mutex::new(sender)),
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
