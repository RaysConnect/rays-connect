use crate::profile::{Endpoint, Transport};
use anyhow::{anyhow, bail, ensure, Result};
use axum::extract::ws::{Message as ServerMessage, WebSocket};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::sync::CancellationToken;
pub const MAX_RECORD: usize = crate::wire::CHUNK + 2048;
pub const CARRIER_HEADER: &str = "x-rays-carrier";

/// Small control records and payload records often follow one another. Flush
/// each promptly on HTTP and upgraded WebSocket ingress, matching our TCP
/// clients and native TLS listeners. No host-wide TCP settings are changed.
pub fn http_listener(
    listener: tokio::net::TcpListener,
) -> impl axum::serve::Listener<Io = tokio::net::TcpStream, Addr = std::net::SocketAddr> {
    use axum::serve::ListenerExt;
    listener.tap_io(|socket| {
        let _ = socket.set_nodelay(true);
    })
}

#[derive(Deserialize, Serialize)]
pub struct OpenCarrier {
    pub id: String,
    #[serde(default)]
    pub batch: bool,
}
pub const BATCH_HEADER: &str = "x-rays-batch";
pub const MAX_BATCH_RECORDS: usize = 16;
// Small bounded coalescing window amortizes HTTP overhead across concurrent
// streams without imposing a long delay on interactive requests.
pub const BATCH_WINDOW: std::time::Duration = std::time::Duration::from_millis(8);
pub const MAX_BATCH: usize = (MAX_RECORD + 4) * MAX_BATCH_RECORDS;
pub fn encode_batch(records: &[Vec<u8>]) -> Result<Vec<u8>> {
    ensure!(
        !records.is_empty() && records.len() <= MAX_BATCH_RECORDS,
        "invalid batch count"
    );
    let mut out = Vec::new();
    for record in records {
        ensure!(
            !record.is_empty() && record.len() <= MAX_RECORD,
            "invalid batch record"
        );
        out.extend_from_slice(&(record.len() as u32).to_be_bytes());
        out.extend_from_slice(record);
    }
    Ok(out)
}
pub fn decode_batch(mut bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_BATCH,
        "invalid batch size"
    );
    let mut records = Vec::new();
    while !bytes.is_empty() {
        ensure!(
            bytes.len() >= 4 && records.len() < MAX_BATCH_RECORDS,
            "invalid batch framing"
        );
        let length = u32::from_be_bytes(bytes[..4].try_into()?) as usize;
        bytes = &bytes[4..];
        ensure!(
            length > 0 && length <= MAX_RECORD && bytes.len() >= length,
            "invalid batch length"
        );
        records.push(bytes[..length].to_vec());
        bytes = &bytes[length..];
    }
    Ok(records)
}
// Conservative path hints are bounded and expire. Only a path not already
// using fallback learns a hint; later failures must not extend its lifetime.
// They alter framing only;
// signed endpoints, authentication and encrypted flow replay remain unchanged.
#[derive(Clone, Copy, Default)]
struct PollingMode {
    small_upload: bool,
    single_download: bool,
}
type PollingModes = std::collections::HashMap<String, (PollingMode, std::time::Instant)>;
static POLLING_MODES: std::sync::Mutex<Option<PollingModes>> = std::sync::Mutex::new(None);
fn polling_mode_at(modes: &mut PollingModes, base: &str, now: std::time::Instant) -> PollingMode {
    modes.retain(|_, (_, until)| *until > now);
    modes.get(base).map(|(mode, _)| *mode).unwrap_or_default()
}
fn polling_mode(base: &str) -> PollingMode {
    let Ok(mut modes) = POLLING_MODES.lock() else {
        return PollingMode::default();
    };
    polling_mode_at(
        modes.get_or_insert_with(Default::default),
        base,
        std::time::Instant::now(),
    )
}
fn degrade_polling_at(modes: &mut PollingModes, base: &str, upload: bool, now: std::time::Instant) {
    modes.retain(|_, (_, until)| *until > now);
    // Saturation must not evict every established hint and force all endpoints
    // to retry a known-failing framing mode together.
    if modes.len() >= 64 && !modes.contains_key(base) {
        return;
    }
    let entry = modes
        .entry(base.into())
        .or_insert((PollingMode::default(), now));
    if upload {
        entry.0.small_upload = true;
    } else {
        entry.0.single_download = true;
    }
    entry.1 = now + std::time::Duration::from_secs(30 * 60);
}
fn degrade_polling(base: &str, upload: bool) {
    let Ok(mut modes) = POLLING_MODES.lock() else {
        return;
    };
    degrade_polling_at(
        modes.get_or_insert_with(Default::default),
        base,
        upload,
        std::time::Instant::now(),
    );
}

/// Bounded channels isolate network reads from caller cancellation (important for long polling).
pub struct Link {
    pub(crate) diagnostic_id: u64,
    pub(crate) write_chunk: usize,
    pub(crate) tx: crate::channel::Sender<Vec<u8>>,
    pub(crate) rx: crate::channel::Receiver<Result<Vec<u8>>>,
    cancel: CancellationToken,
}
impl Drop for Link {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
type CarrierChannels = (
    Link,
    crate::channel::Receiver<Vec<u8>>,
    crate::channel::Sender<Result<Vec<u8>>>,
    CancellationToken,
);
impl Link {
    pub(crate) fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }
    pub async fn send(&self, b: Vec<u8>) -> Result<()> {
        ensure!(b.len() <= MAX_RECORD, "record too large");
        tokio::select! {
            _ = self.cancel.cancelled() => bail!("carrier closed"),
            r = self.tx.send(b) => r.map_err(|_| anyhow!("carrier closed")),
        }
    }
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        let record = tokio::select! {
            biased;
            r = self.rx.recv() => r.ok_or_else(|| anyhow!("carrier closed"))?,
            _ = self.cancel.cancelled() => bail!("carrier closed"),
        }?;
        Ok(record)
    }
    pub(crate) fn channels() -> CarrierChannels {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let (tx, out) = crate::channel::bounded(4);
        let (incoming, rx) = crate::channel::bounded(4);
        let cancel = CancellationToken::new();
        (
            Self {
                diagnostic_id: NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                write_chunk: crate::wire::CHUNK,
                tx,
                rx,
                cancel: cancel.clone(),
            },
            out,
            incoming,
            cancel,
        )
    }
}

// Race complete upgrades, not just TCP connects: a filtered edge can accept TCP
// and then silently drop TLS or WebSocket traffic. Keep all races bounded.
async fn connect_websocket_addresses(
    request: tokio_tungstenite::tungstenite::http::Request<()>,
    config: tokio_tungstenite::tungstenite::protocol::WebSocketConfig,
    addresses: Vec<std::net::SocketAddr>,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
> {
    let mut attempts = tokio::task::JoinSet::new();
    for address in addresses.into_iter().take(4) {
        let request = request.clone();
        attempts.spawn(async move {
            tokio::time::timeout(std::time::Duration::from_secs(7), async {
                let upgrade = |fragmented| {
                    let request = request.clone();
                    async move {
                        let stream = crate::ingress_dns::connect_tcp(address).await?;
                        stream.set_nodelay(true)?;
                        let tls = if fragmented {
                            crate::ingress_dns::tls_config()
                        } else {
                            crate::ingress_dns::streaming_tls_config()
                        };
                        let (socket, _) = tokio_tungstenite::client_async_tls_with_config(
                            request,
                            stream,
                            Some(config),
                            Some(tokio_tungstenite::Connector::Rustls(std::sync::Arc::new(
                                tls,
                            ))),
                        )
                        .await?;
                        Ok::<_, anyhow::Error>(socket)
                    }
                };
                // Keep the seven-second address-race budget. Retry filtered
                // ClientHellos with the existing verified small-record path.
                // Plain WS has no ClientHello to fragment: preserve its full
                // upgrade budget instead of redialing a working slow server.
                if request.uri().scheme_str() != Some("wss") {
                    return upgrade(false).await;
                }
                match tokio::time::timeout(std::time::Duration::from_secs(3), upgrade(false)).await
                {
                    Ok(Ok(socket)) => Ok(socket),
                    _ => upgrade(true).await,
                }
            })
            .await?
        });
    }
    while let Some(result) = attempts.join_next().await {
        if let Ok(Ok(socket)) = result {
            attempts.abort_all();
            return Ok(socket);
        }
    }
    bail!("no WebSocket ingress address completed its handshake")
}

async fn polling_client(
    base: &str,
    headers: reqwest::header::HeaderMap,
    transport: Transport,
) -> Result<reqwest::Client> {
    let url = url::Url::parse(base)?;
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("missing polling host"))?;
    let build = || {
        // The shared resolver sets HTTP/1.1 for protected polling. Apply h2c
        // afterwards so a direct HTTP/2 probe cannot silently measure HTTP/1.1.
        let builder = crate::ingress_dns::http(reqwest::Client::builder());
        let builder = match transport {
            Transport::Http2 => builder.http2_prior_knowledge(),
            _ => builder,
        };
        builder
            .pool_max_idle_per_host(if url.scheme() == "https" {
                0
            } else {
                usize::MAX
            })
            .no_proxy()
            .default_headers(headers.clone())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(25))
    };
    if url.scheme() != "https" {
        return Ok(build().build()?);
    }
    let addresses = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        crate::ingress_dns::lookup(host, url.port_or_known_default().unwrap_or(443)),
    )
    .await??;
    let health = format!("{}/health", url.origin().ascii_serialization());
    let qualification = format!("{}/send", base.trim_end_matches('/'));
    let known_small = polling_mode(base).small_upload;
    let mut probes = tokio::task::JoinSet::new();
    for address in addresses.into_iter().take(4) {
        let client = build().resolve(host, address).build()?;
        let health = health.clone();
        let qualification = qualification.clone();
        let path = base.to_owned();
        probes.spawn(async move {
            let response = client
                .get(health)
                .timeout(std::time::Duration::from_secs(7))
                .send()
                .await?
                .error_for_status()?;
            let body = bounded_body(response, 1024).await?;
            ensure!(
                body.as_slice() == b"ok"
                    || serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .is_some_and(|v| v["ok"] == true),
                "invalid ingress health"
            );
            // /send consumes the bounded body before rejecting the absent
            // carrier handle. No carrier is created and no nonce is replayed.
            let trial = |size| {
                client
                    .post(&qualification)
                    .body(vec![0; size])
                    .timeout(std::time::Duration::from_secs(3))
                    .send()
            };
            if !known_small
                && trial(crate::wire::CHUNK)
                    .await
                    .is_ok_and(|r| r.status() == reqwest::StatusCode::UNAUTHORIZED)
            {
                return Ok::<_, anyhow::Error>(client);
            }
            let small = trial(512).await?;
            ensure!(
                small.status() == reqwest::StatusCode::UNAUTHORIZED,
                "polling ingress did not accept a bounded upload probe"
            );
            degrade_polling(&path, true);
            degrade_polling(&path, false);
            Ok::<_, anyhow::Error>(client)
        });
    }
    while let Some(result) = probes.join_next().await {
        if let Ok(Ok(client)) = result {
            probes.abort_all();
            return Ok(client);
        }
    }
    bail!("no polling ingress address passed its health probe")
}

pub async fn connect(endpoint: &Endpoint) -> Result<Link> {
    match endpoint.transport {
        Transport::Quic | Transport::DirectQuic | Transport::Http3 => {
            crate::quic::connect(endpoint).await
        }
        Transport::Tls
        | Transport::DirectTls
        | Transport::Tls2
        | Transport::Tls3
        | Transport::Http2Connect => crate::tls::connect(endpoint).await,
        Transport::Tcp | Transport::Smtp => crate::tls::connect_tcp(endpoint).await,
        Transport::Websocket => {
            let mut request = endpoint.url.as_str().into_client_request()?;
            if let Some(token) = &endpoint.ingress_token {
                let mut value = tokio_tungstenite::tungstenite::http::HeaderValue::from_str(
                    &format!("Bearer {token}"),
                )?;
                value.set_sensitive(true);
                request.headers_mut().insert("authorization", value);
            }
            let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
                .read_buffer_size(4096)
                .write_buffer_size(0)
                .max_write_buffer_size(MAX_RECORD * 2)
                .max_message_size(Some(MAX_RECORD))
                .max_frame_size(Some(MAX_RECORD));
            let url = url::Url::parse(&endpoint.url)?;
            let addresses = tokio::time::timeout(
                std::time::Duration::from_secs(4),
                crate::ingress_dns::lookup(
                    url.host_str()
                        .ok_or_else(|| anyhow!("WebSocket endpoint has no host"))?,
                    url.port_or_known_default()
                        .ok_or_else(|| anyhow!("WebSocket endpoint has no port"))?,
                ),
            )
            .await??;
            let socket = connect_websocket_addresses(request, config, addresses).await?;
            let (mut write, mut read) = socket.split();
            let (link, mut out, incoming, cancel) = Link::channels();
            let diagnostic_id = link.diagnostic_id;
            crate::diagnostics::record(diagnostic_id, "websocket_opened");
            let (pongs, mut pong_rx) = mpsc::channel(4);
            // A full inbound queue must not stop the writer: its peer may be
            // waiting for our queued data/ACKs before it can consume more input.
            spawn_cancellable(cancel.clone(), async move {
                loop {
                    let message = tokio::select! {
                        data = out.recv() => match data {
                            Some(data) => tokio_tungstenite::tungstenite::Message::Binary(data.into()),
                            None => break,
                        },
                        pong = pong_rx.recv() => match pong {
                            Some(pong) => tokio_tungstenite::tungstenite::Message::Pong(pong),
                            None => break,
                        },
                    };
                    if write.send(message).await.is_err() {
                        crate::diagnostics::record(diagnostic_id, "websocket_write_failed");
                        break;
                    }
                }
            });
            spawn_cancellable(cancel, async move {
                loop {
                    match read.next().await {
                        Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(b)))
                            if b.len() <= MAX_RECORD =>
                        {
                            if incoming.send(Ok(b.to_vec())).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(tokio_tungstenite::tungstenite::Message::Ping(b))) => {
                            if pongs.send(b).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(tokio_tungstenite::tungstenite::Message::Pong(_))) => {}
                        Some(Err(tokio_tungstenite::tungstenite::Error::Io(_))) => {
                            crate::diagnostics::record(diagnostic_id, "websocket_io_failed");
                            break;
                        }
                        Some(Err(_)) => {
                            crate::diagnostics::record(diagnostic_id, "websocket_protocol_failed");
                            break;
                        }
                        Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_))) => {
                            crate::diagnostics::record(diagnostic_id, "websocket_peer_closed");
                            break;
                        }
                        _ => break,
                    }
                }
            });
            Ok(link)
        }
        Transport::HttpsPolling | Transport::Http | Transport::Http2 => {
            let mut base = endpoint.url.trim_end_matches('/').to_owned();
            if endpoint.transport != Transport::HttpsPolling {
                base.push_str("/transport/v1/poll");
            }
            let mut headers = reqwest::header::HeaderMap::new();
            if let Some(token) = &endpoint.ingress_token {
                let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))?;
                value.set_sensitive(true);
                headers.insert(reqwest::header::AUTHORIZATION, value);
            }
            let client = polling_client(&base, headers, endpoint.transport).await?;
            let response = client
                .post(format!("{base}/open"))
                .send()
                .await?
                .error_for_status()?;
            let opened =
                serde_json::from_slice::<OpenCarrier>(&bounded_body(response, 256).await?)?;
            let mode = polling_mode(&base);
            let send_batch = opened.batch && !mode.small_upload;
            let receive_batch = opened.batch && !mode.single_download;
            let id = opened.id;
            ensure!(id.len() == 64, "invalid carrier handle");
            let (mut link, mut out, incoming, cancel) = Link::channels();
            if mode.small_upload {
                link.write_chunk = 1024;
            }
            if mode.small_upload || mode.single_download {
                crate::diagnostics::record(link.diagnostic_id, "polling_conservative_path");
            }
            let link_id = link.diagnostic_id;
            let send_client = client.clone();
            let send_base = base.clone();
            let send_id = id.clone();
            let send_cancel = cancel.clone();
            spawn_cancellable(send_cancel.clone(), async move {
                loop {
                    let Some(first) = out.recv().await else {
                        break;
                    };
                    let mut records = vec![first];
                    if send_batch {
                        let deadline = tokio::time::Instant::now() + BATCH_WINDOW;
                        while records.len() < MAX_BATCH_RECORDS {
                            match tokio::time::timeout_at(deadline, out.recv()).await {
                                Ok(Some(record)) => records.push(record),
                                _ => break,
                            }
                        }
                    }
                    let payload = if send_batch {
                        match encode_batch(&records) {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    } else {
                        records.remove(0)
                    };
                    let mut request = send_client
                        .post(format!("{send_base}/send"))
                        .header(CARRIER_HEADER, &send_id)
                        .body(payload);
                    if send_batch {
                        request = request.header(BATCH_HEADER, "1");
                    }
                    match request.send().await {
                        Ok(r) if r.status().is_success() => {}
                        Ok(_) => {
                            crate::diagnostics::record(link_id, "polling_send_status_failed");
                            break;
                        }
                        Err(e) => {
                            if !mode.small_upload {
                                degrade_polling(&send_base, true);
                            }
                            crate::diagnostics::record(
                                link_id,
                                if e.is_timeout() {
                                    "polling_send_timeout"
                                } else {
                                    "polling_send_io_failed"
                                },
                            );
                            break;
                        }
                    }
                }
            });
            tokio::spawn(async move {
                tokio::select! {
                    _ = cancel.cancelled() => {},
                    _ = async {
                        loop {
                            let mut request = client.get(format!("{base}/poll")).header(CARRIER_HEADER, &id);
                            if receive_batch { request = request.header(BATCH_HEADER, "1"); }
                            let response = request.send().await;
                            match response {
                                Ok(r) if r.status() == reqwest::StatusCode::NO_CONTENT => {},
                                Ok(r) if r.status().is_success() => match bounded_body(r, if receive_batch { MAX_BATCH } else { MAX_RECORD }).await {
                                    Ok(b) => {
                                        let records = if receive_batch { match decode_batch(&b) { Ok(v) => v, Err(_) => break } } else { vec![b] };
                                        let mut closed = false;
                                        for record in records { if incoming.send(Ok(record)).await.is_err() { closed = true; break; } }
                                        if closed { break; }
                                    },
                                    Err(e) => {if !mode.single_download && e.downcast_ref::<reqwest::Error>().is_some() {degrade_polling(&base, false);}crate::diagnostics::record(link_id, "polling_body_failed");break;},
                                },
                                Ok(_) => {crate::diagnostics::record(link_id, "polling_poll_status_failed");break;},
                                Err(e) => {crate::diagnostics::record(link_id, if e.is_timeout() {"polling_poll_timeout"} else {"polling_poll_io_failed"});break;},
                            }
                        }
                    } => {},
                }
                cancel.cancel();
                // Cleanup runs after cancellation instead of being cancelled with
                // the poll request, releasing the server's carrier permit promptly.
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    client
                        .delete(format!("{base}/close"))
                        .header(CARRIER_HEADER, id)
                        .send(),
                )
                .await;
            });
            Ok(link)
        }
    }
}
pub(crate) fn from_websocket(socket: WebSocket) -> Link {
    let (mut write, mut read) = socket.split();
    let (link, mut out, incoming, cancel) = Link::channels();
    let (pongs, mut pong_rx) = mpsc::channel(4);
    spawn_cancellable(cancel.clone(), async move {
        loop {
            let message = tokio::select! {
                data = out.recv() => match data {
                    Some(data) => ServerMessage::Binary(data.into()),
                    None => break,
                },
                pong = pong_rx.recv() => match pong {
                    Some(pong) => ServerMessage::Pong(pong),
                    None => break,
                },
            };
            if write.send(message).await.is_err() {
                break;
            }
        }
    });
    spawn_cancellable(cancel, async move {
        loop {
            match read.next().await {
                Some(Ok(ServerMessage::Binary(b))) if b.len() <= MAX_RECORD => {
                    if incoming.send(Ok(b.to_vec())).await.is_err() {
                        break;
                    }
                }
                Some(Ok(ServerMessage::Ping(b))) => {
                    if pongs.send(b).await.is_err() {
                        break;
                    }
                }
                Some(Ok(ServerMessage::Pong(_))) => {}
                _ => break,
            }
        }
    });
    link
}
pub fn websocket_url(base: &str) -> Result<String> {
    let mut url = url::Url::parse(base)?;
    let scheme = match url.scheme() {
        "https" => "wss",
        "http" => "ws",
        _ => bail!("HTTPS required"),
    };
    url.set_scheme(scheme)
        .map_err(|_| anyhow!("invalid scheme"))?;
    url.set_path("/transport/v1/ws");
    Ok(url.into())
}

async fn bounded_body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        response.content_length().is_none_or(|n| n <= limit as u64),
        "carrier response too large"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= limit.saturating_sub(bytes.len()),
            "carrier response too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn spawn_cancellable(
    cancel: CancellationToken,
    pump: impl std::future::Future<Output = ()> + Send + 'static,
) {
    tokio::spawn(async move {
        tokio::select! {
            _ = cancel.cancelled() => {},
            _ = pump => {},
        }
        cancel.cancel();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_polling_uses_the_advertised_http_version() -> Result<()> {
        use axum::{http::Version, routing::get, Router};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}/", listener.local_addr()?);
        let router = Router::new().route(
            "/",
            get(|version: Version| async move { format!("{version:?}") }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        for (transport, version) in [
            (Transport::Http, Version::HTTP_11),
            (Transport::Http2, Version::HTTP_2),
        ] {
            let client = polling_client(&base, Default::default(), transport).await?;
            let response = client.get(&base).send().await?.error_for_status()?;
            assert_eq!(response.version(), version);
            assert_eq!(response.text().await?, format!("{version:?}"));
        }
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn polling_coalesces_separate_producer_turns_without_losing_order() -> Result<()> {
        use axum::{
            body::Bytes,
            http::StatusCode,
            routing::{get, post},
            Router,
        };
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let sent = calls.clone();
        let received = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let records = received.clone();
        let router = Router::new()
            .route(
                "/open",
                post(|| async {
                    axum::Json(OpenCarrier {
                        id: "a".repeat(64),
                        batch: true,
                    })
                }),
            )
            .route(
                "/send",
                post(move |body: Bytes| {
                    let sent = sent.clone();
                    let records = records.clone();
                    async move {
                        sent.fetch_add(1, Ordering::SeqCst);
                        records.lock().await.extend(decode_batch(&body).unwrap());
                        StatusCode::NO_CONTENT
                    }
                }),
            )
            .route(
                "/poll",
                get(|| async { std::future::pending::<StatusCode>().await }),
            )
            .route(
                "/close",
                axum::routing::delete(|| async { StatusCode::NO_CONTENT }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let serving = tokio::spawn(async move { axum::serve(listener, router).await });
        let link = connect(&Endpoint {
            id: "batch-test".into(),
            url: format!("http://{address}"),
            transport: Transport::HttpsPolling,
            certificate_der: None,
            ingress_token: None,
        })
        .await?;
        // A 1 ms sleep can take 15 ms on Windows and exceed the batch window.
        // Yield between producer turns without assuming timer resolution.
        for i in 0..32u8 {
            link.send(vec![i; 100]).await?;
            tokio::task::yield_now().await;
        }
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while received.lock().await.len() < 32 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await?;
        assert_eq!(
            *received.lock().await,
            (0..32u8).map(|i| vec![i; 100]).collect::<Vec<_>>()
        );
        assert!(
            calls.load(Ordering::SeqCst) <= 12,
            "staggered records should share bounded HTTP batches"
        );
        eprintln!(
            "32 staggered records: {} upload requests",
            calls.load(Ordering::SeqCst)
        );
        drop(link);
        serving.abort();
        Ok(())
    }

    // A proxy can accept a request and then cut off its response. Exercise the
    // real HTTP carrier: cancel ambiguous delivery, never replay a POST, and
    // change framing only when a replacement carrier is opened.
    #[tokio::test]
    async fn interrupted_poll_body_disables_download_batching_on_replacement() {
        check_polling_fallback_expiry(true).await;
    }

    #[tokio::test]
    async fn legacy_polling_fallback_does_not_renew_after_repeated_failure() {
        check_polling_fallback_expiry(false).await;
    }

    #[test]
    fn polling_hints_expire_at_deadline_without_flushing_other_endpoints() {
        let now = std::time::Instant::now();
        let mut modes = PollingModes::new();
        for index in 0..64 {
            degrade_polling_at(&mut modes, &format!("endpoint-{index}"), true, now);
        }
        let deadline = modes["endpoint-0"].1;
        degrade_polling_at(&mut modes, "overflow", true, now);
        assert_eq!(modes.len(), 64);
        assert!(
            polling_mode_at(
                &mut modes,
                "endpoint-0",
                deadline - std::time::Duration::from_nanos(1)
            )
            .small_upload
        );
        assert!(!polling_mode_at(&mut modes, "overflow", now).small_upload);
        assert!(!polling_mode_at(&mut modes, "endpoint-0", deadline).small_upload);
        assert!(
            modes.is_empty(),
            "all hints created together expire at the exact deadline"
        );
        degrade_polling_at(&mut modes, "overflow", false, deadline);
        assert!(polling_mode_at(&mut modes, "overflow", deadline).single_download);
        assert_eq!(
            modes.len(),
            1,
            "expiry frees a slot without flushing live hints"
        );
    }

    async fn check_polling_fallback_expiry(supports_batch: bool) {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let polls = Arc::new(AtomicUsize::new(0));
        let seen = polls.clone();
        let uploads = Arc::new(AtomicUsize::new(0));
        let failed_uploads = uploads.clone();
        let break_download = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let interrupted = break_download.clone();
        let recovered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let healthy = recovered.clone();
        let opens = Arc::new(AtomicUsize::new(0));
        let opened = opens.clone();
        let closes = Arc::new(AtomicUsize::new(0));
        let closed = closes.clone();
        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let seen = seen.clone();
                let failed_uploads = failed_uploads.clone();
                let interrupted = interrupted.clone();
                let healthy = healthy.clone();
                let opened = opened.clone();
                let closed = closed.clone();
                tokio::spawn(async move {
                    let mut input = Vec::new();
                    let mut b = [0; 1024];
                    loop {
                        let n = socket.read(&mut b).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        input.extend_from_slice(&b[..n]);
                        if input.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let request = String::from_utf8_lossy(&input);
                    if request.starts_with("POST /open ") {
                        opened.fetch_add(1, Ordering::SeqCst);
                        let body =
                            format!(r#"{{"id":"{}","batch":{supports_batch}}}"#, "0".repeat(64));
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        socket.write_all(reply.as_bytes()).await.unwrap();
                    } else if request.starts_with("GET /poll ") {
                        let first = seen.fetch_add(1, Ordering::SeqCst) == 0;
                        if first || interrupted.load(Ordering::SeqCst) {
                            assert_eq!(
                                request.to_lowercase().contains("x-rays-batch: 1"),
                                supports_batch && (first || healthy.load(Ordering::SeqCst))
                            );
                            socket.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 100\r\n\r\nx").await.unwrap();
                        } else {
                            assert_eq!(
                                request.to_lowercase().contains("x-rays-batch: 1"),
                                supports_batch && healthy.load(Ordering::SeqCst)
                            );
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                            let _ = socket
                                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    } else if request.starts_with("POST /send ") {
                        failed_uploads.fetch_add(1, Ordering::SeqCst);
                        // Close before the acknowledgement: POST delivery is ambiguous.
                        if healthy.load(Ordering::SeqCst) {
                            assert_eq!(
                                request.to_lowercase().contains("x-rays-batch: 1"),
                                supports_batch
                            );
                            let _ = socket
                                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    } else {
                        closed.fetch_add(1, Ordering::SeqCst);
                        let _ = socket
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });
        let endpoint = Endpoint {
            id: "test".into(),
            url: base.clone(),
            transport: Transport::HttpsPolling,
            certificate_der: None,
            ingress_token: None,
        };
        let mut first = connect(&endpoint).await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), first.recv())
                .await
                .unwrap()
                .is_err()
        );
        drop(first);
        assert!(polling_mode(&base).single_download);
        assert!(!polling_mode(&base).small_upload);
        let mut second = connect(&endpoint).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert!(polls.load(Ordering::SeqCst) >= 2);
        second.send(vec![42; 64]).await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), second.recv())
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(
            uploads.load(Ordering::SeqCst),
            1,
            "ambiguous POST must not be replayed"
        );
        drop(second);
        assert!(polling_mode(&base).small_upload);
        // Once fallback is active, another ambiguous POST must close the
        // carrier without renewing the hint and indefinitely delaying recovery.
        let hint_deadline = POLLING_MODES.lock().unwrap().as_ref().unwrap()[&base].1;
        let mut third = connect(&endpoint).await.unwrap();
        assert_eq!(third.write_chunk, 1024);
        third.send(vec![43; 64]).await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), third.recv())
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(
            uploads.load(Ordering::SeqCst),
            2,
            "each POST is attempted only once"
        );
        assert_eq!(
            POLLING_MODES.lock().unwrap().as_ref().unwrap()[&base].1,
            hint_deadline,
            "failure in conservative mode must not postpone recovery"
        );
        drop(third);
        break_download.store(true, Ordering::SeqCst);
        let mut fourth = connect(&endpoint).await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), fourth.recv())
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(
            POLLING_MODES.lock().unwrap().as_ref().unwrap()[&base].1,
            hint_deadline,
            "failure of a single-record download must not postpone recovery"
        );
        drop(fourth);
        // Expire only this fixture's hint. Opening the replacement exercises
        // production lookup, framing and HTTP tasks, without a 30-minute sleep.
        POLLING_MODES
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .get_mut(&base)
            .unwrap()
            .1 = std::time::Instant::now();
        break_download.store(false, Ordering::SeqCst);
        recovered.store(true, Ordering::SeqCst);
        let fifth = connect(&endpoint).await.unwrap();
        assert_eq!(fifth.write_chunk, crate::wire::CHUNK);
        fifth.send(vec![44; 64]).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while uploads.load(Ordering::SeqCst) < 3 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(!polling_mode(&base).small_upload);
        assert!(!polling_mode(&base).single_download);
        drop(fifth);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while closes.load(Ordering::SeqCst) < 5 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            opens.load(Ordering::SeqCst),
            5,
            "one open per explicit replacement, with no background retry storm"
        );
        assert_eq!(
            uploads.load(Ordering::SeqCst),
            3,
            "ambiguous uploads are never replayed"
        );
        task.abort();
    }

    #[test]
    fn batch_frames_preserve_order_and_reject_partial_or_oversized_input() {
        let records = vec![vec![1; MAX_RECORD], vec![2; 32], vec![3; 1]];
        let encoded = encode_batch(&records).unwrap();
        assert_eq!(decode_batch(&encoded).unwrap(), records);
        assert!(decode_batch(&encoded[..encoded.len() - 1]).is_err());
        assert!(decode_batch(&[0, 0, 0, 0]).is_err());
        assert!(decode_batch(&[255, 255, 255, 255]).is_err());
        assert!(encode_batch(&vec![vec![1]; MAX_BATCH_RECORDS + 1]).is_err());
        let legacy: OpenCarrier = serde_json::from_str(r#"{"id":"old-server"}"#).unwrap();
        assert!(!legacy.batch);
    }

    #[tokio::test]
    async fn websocket_skips_edge_that_accepts_tcp_but_never_upgrades() {
        let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addresses = vec![stalled.local_addr().unwrap(), healthy.local_addr().unwrap()];
        let stalled_task = tokio::spawn(async move {
            let (_stream, _) = stalled.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let healthy_task = tokio::spawn(async move {
            let (stream, _) = healthy.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            websocket
                .send(tokio_tungstenite::tungstenite::Message::Binary(
                    vec![1, 2, 3].into(),
                ))
                .await
                .unwrap();
        });
        let mut socket = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            connect_websocket_addresses(
                "ws://edge.example/transport/ws"
                    .into_client_request()
                    .unwrap(),
                tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default(),
                addresses,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            socket.next().await.unwrap().unwrap().into_data().as_ref(),
            &[1, 2, 3]
        );
        stalled_task.abort();
        healthy_task.await.unwrap();
    }

    #[tokio::test]
    async fn recv_drains_complete_record_queued_before_cancellation() {
        let (mut link, _out, incoming, cancel) = Link::channels();
        incoming.send(Ok(vec![1, 2, 3])).await.unwrap();
        cancel.cancel();

        assert_eq!(link.recv().await.unwrap(), vec![1, 2, 3]);
        assert!(link.recv().await.is_err());
    }

    #[tokio::test]
    async fn recv_on_cancel_without_buffered_record_returns_closed() {
        let (mut link, _out, _incoming, cancel) = Link::channels();
        cancel.cancel();

        assert!(link.recv().await.is_err());
    }
}
