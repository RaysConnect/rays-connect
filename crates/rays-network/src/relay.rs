//! A bounded, authenticated relay for opaque Noise carrier records.
use crate::{
    carrier::{self, Link, MAX_RECORD},
    profile::{Endpoint, Transport},
};
use anyhow::{ensure, Context, Result};
use axum::{
    extract::{DefaultBodyLimit, State, WebSocketUpgrade},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use futures_util::{SinkExt, StreamExt};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, time::timeout};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

const HOP_HEADER: &str = "x-rays-hop-count";
const MAX_HOPS: u8 = 8;
const MAX_CONNECTIONS: usize = 64;

#[derive(Clone)]
pub struct Config {
    /// A fixed upstream endpoint using one implemented carrier transport.
    pub upstream: Endpoint,
    /// Bearer token expected from the preceding hop.
    pub ingress_token: String,
}

#[derive(Clone)]
pub struct Relay {
    inner: Arc<Inner>,
}
struct Inner {
    upstream: Endpoint,
    token: String,
    outgoing_token: Option<String>,
    permits: Arc<Semaphore>,
    shutdown: CancellationToken,
}

impl Relay {
    pub fn new(mut config: Config) -> Result<Self> {
        ensure!(
            (32..=256).contains(&config.ingress_token.len())
                && config.ingress_token.bytes().all(|b| b.is_ascii_graphic()),
            "invalid ingress token"
        );
        let ep = normalize_upstream(config.upstream.clone())?;
        let outgoing_token = ep.ingress_token.clone();
        if let Some(token) = &outgoing_token {
            ensure!(
                (32..=256).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic()),
                "invalid upstream ingress token"
            );
        }
        Ok(Self {
            inner: Arc::new(Inner {
                upstream: ep,
                token: std::mem::take(&mut config.ingress_token),
                outgoing_token,
                permits: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
                shutdown: CancellationToken::new(),
            }),
        })
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/transport/v1/ws", get(ws))
            .layer(DefaultBodyLimit::max(MAX_RECORD))
            .with_state(self.clone())
    }

    pub fn shutdown(&self) {
        self.inner.shutdown.cancel();
    }
}

fn normalize_upstream(mut endpoint: Endpoint) -> Result<Endpoint> {
    let mut url = url::Url::parse(&endpoint.url).context("invalid upstream URL")?;
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "invalid upstream URL components"
    );
    let host = url.host_str().context("upstream has no host")?;
    let loopback = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    ensure!(
        host.trim_matches(['[', ']']).parse::<IpAddr>().is_err() || loopback,
        "public upstreams must use ingress hostnames"
    );
    match endpoint.transport {
        Transport::Websocket => {
            let scheme = match url.scheme() {
                "https" | "wss" => "wss",
                "http" if loopback => "ws",
                "ws" if loopback => "ws",
                _ => anyhow::bail!("WebSocket upstream must use WSS (loopback WS allowed)"),
            };
            url.set_scheme(scheme)
                .map_err(|_| anyhow::anyhow!("invalid upstream scheme"))?;
            if url.path().is_empty() || url.path() == "/" {
                url.set_path("/transport/v1/ws");
            }
        }
        Transport::HttpsPolling => {
            ensure!(
                url.scheme() == "https" || (url.scheme() == "http" && loopback),
                "polling upstream must use HTTPS (loopback HTTP allowed)"
            );
            if url.path().is_empty() || url.path() == "/" {
                url.set_path("/transport/v1/poll");
            }
        }
        Transport::Tcp
        | Transport::DirectTls
        | Transport::Tls2
        | Transport::Tls3
        | Transport::DirectQuic
        | Transport::Http
        | Transport::Http2
        | Transport::Http2Connect
        | Transport::Http3
        | Transport::Smtp => {
            anyhow::bail!("direct carriers are for device profiles");
        }
        Transport::Tls | Transport::Quic => {
            let scheme = if endpoint.transport == Transport::Tls {
                "tls"
            } else {
                "quic"
            };
            ensure!(
                url.scheme() == scheme
                    && url.port().is_some_and(|port| port != 0)
                    && (url.path().is_empty() || url.path() == "/"),
                "native upstream requires {scheme}://hostname:port"
            );
            ensure!(
                endpoint.ingress_token.is_none(),
                "native upstream does not accept ingress bearer tokens"
            );
            use base64::Engine as _;
            let cert = endpoint
                .certificate_der
                .as_deref()
                .context("native upstream requires a pinned certificate")?;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(cert)
                .context("upstream certificate pin is not valid base64")?;
            ensure!(
                (1..=16 * 1024).contains(&decoded.len()),
                "invalid upstream certificate size"
            );
        }
    }
    endpoint.url = url.into();
    Ok(endpoint)
}

impl Drop for Config {
    fn drop(&mut self) {
        self.ingress_token.zeroize();
        self.upstream.ingress_token.zeroize();
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.token.zeroize();
        self.outgoing_token.zeroize();
        self.upstream.ingress_token.zeroize();
    }
}

async fn ws(
    State(relay): State<Relay>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> impl IntoResponse {
    if !valid_bearer(&headers, &relay.inner.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let hops = match headers
        .get(HOP_HEADER)
        .and_then(|h| h.to_str().ok())
        .map(str::parse::<u8>)
        .transpose()
    {
        Ok(Some(n)) if n < MAX_HOPS => n + 1,
        Ok(None) => 1,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let permit = match relay.inner.permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    upgrade
        .read_buffer_size(4096)
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_RECORD * 2)
        .max_message_size(MAX_RECORD)
        .max_frame_size(MAX_RECORD)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            let _ = serve(relay, socket, hops).await;
        })
        .into_response()
}

fn valid_bearer(headers: &HeaderMap, expected: &str) -> bool {
    let Some(value) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(token) = value.strip_prefix("Bearer ") else {
        return false;
    };
    constant_eq(token.as_bytes(), expected.as_bytes())
}
fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

async fn serve(relay: Relay, downstream_ws: axum::extract::ws::WebSocket, hops: u8) -> Result<()> {
    // Wait for the first opaque Noise record before dialing upstream. Bearer
    // authorization happened at the HTTP upgrade; only the exit authenticates
    // the Noise handshake. This avoids dialing upstream for idle ingress sockets.
    let mut down = carrier::from_websocket(downstream_ws);
    let first = tokio::select! {
        _ = relay.inner.shutdown.cancelled() => anyhow::bail!("relay shutdown"),
        result = timeout(Duration::from_secs(10), down.recv()) => result??,
    };

    let mut up = tokio::select! {
        _ = relay.inner.shutdown.cancelled() => anyhow::bail!("relay shutdown"),
        result = timeout(Duration::from_secs(10), connect_upstream(&relay.inner, hops)) => result??,
    };
    tokio::select! {
        _ = relay.inner.shutdown.cancelled() => anyhow::bail!("relay shutdown"),
        result = timeout(Duration::from_secs(10), up.send(first)) => result??,
    }
    let idle = tokio::time::sleep(Duration::from_secs(45));
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = relay.inner.shutdown.cancelled() => break,
            _ = &mut idle => break,
            record = down.recv() => match record {
                Ok(b) => {
                    tokio::select! {
                        _ = relay.inner.shutdown.cancelled() => break,
                        result = timeout(Duration::from_secs(45), up.send(b)) => result??,
                    }
                    idle.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(45));
                },
                Err(_) => break,
            },
            record = up.recv() => match record {
                Ok(b) => {
                    tokio::select! {
                        _ = relay.inner.shutdown.cancelled() => break,
                        result = timeout(Duration::from_secs(45), down.send(b)) => result??,
                    }
                    idle.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(45));
                },
                Err(_) => break,
            },
        }
    }
    Ok(())
}

async fn connect_upstream(inner: &Inner, hops: u8) -> Result<Link> {
    if inner.upstream.transport != Transport::Websocket {
        return carrier::connect(&inner.upstream).await;
    }
    let mut request = inner.upstream.url.as_str().into_client_request()?;
    if let Some(token) = &inner.outgoing_token {
        let mut auth = HeaderValue::from_str(&format!("Bearer {token}"))?;
        auth.set_sensitive(true);
        request
            .headers_mut()
            .insert(axum::http::header::AUTHORIZATION, auth);
    }
    request
        .headers_mut()
        .insert(HOP_HEADER, HeaderValue::from_str(&hops.to_string())?);
    let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .read_buffer_size(4096)
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_RECORD * 2)
        .max_message_size(Some(MAX_RECORD))
        .max_frame_size(Some(MAX_RECORD));
    let (socket, _) =
        tokio_tungstenite::connect_async_with_config(request, Some(config), true).await?;
    Ok(tungstenite_link(socket))
}

async fn send_cancellable<S>(sink: &mut S, message: Message, cancel: &CancellationToken) -> bool
where
    S: futures_util::Sink<Message> + Unpin,
{
    tokio::select! {
        _ = cancel.cancelled() => false,
        result = sink.send(message) => result.is_ok(),
    }
}

async fn forward_cancellable(
    incoming: &crate::channel::Sender<Result<Vec<u8>>>,
    record: Vec<u8>,
    cancel: &CancellationToken,
) -> bool {
    tokio::select! {
        _ = cancel.cancelled() => false,
        result = incoming.send(Ok(record)) => result.is_ok(),
    }
}

fn tungstenite_link(
    socket: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> Link {
    let (mut write, mut read) = socket.split();
    let (link, mut outgoing, incoming, cancel) = Link::channels();
    let done = cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = done.cancelled() => break,
                value = outgoing.recv() => match value {
                    Some(b) => if !send_cancellable(&mut write, Message::Binary(b.into()), &done).await { break },
                    None => break,
                },
                value = read.next() => match value {
                    Some(Ok(Message::Binary(b))) if b.len() <= MAX_RECORD => {
                        if !forward_cancellable(&incoming, b.to_vec(), &done).await { break }
                    }
                    Some(Ok(Message::Ping(b))) => {
                        if !send_cancellable(&mut write, Message::Pong(b), &done).await { break }
                    }
                    Some(Ok(Message::Pong(_))) => {},
                    _ => break,
                }
            }
        }
        done.cancel();
    });
    link
}

#[cfg(test)]
mod cancellation_tests {
    use super::{forward_cancellable, normalize_upstream, send_cancellable};
    use crate::profile::{Endpoint, Transport};
    use anyhow::Result;
    use futures_util::Sink;
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::time::{timeout, Duration};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_util::sync::CancellationToken;

    struct BlockedSink;
    impl Sink<Message> for BlockedSink {
        type Error = io::Error;
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn start_send(self: Pin<&mut Self>, _: Message) -> io::Result<()> {
            Ok(())
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn saturated_websocket_writer_is_cancel_safe() -> Result<()> {
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let mut sink = BlockedSink;
        let task = tokio::spawn(async move {
            send_cancellable(&mut sink, Message::Binary(vec![1].into()), &task_cancel).await
        });
        tokio::task::yield_now().await;
        cancel.cancel();
        anyhow::ensure!(
            !timeout(Duration::from_millis(200), task).await??,
            "blocked WebSocket writer did not cancel"
        );

        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let (tx, _rx) = crate::channel::bounded(1);
        tx.send(Ok(vec![0])).await?;
        let task =
            tokio::spawn(async move { forward_cancellable(&tx, vec![1], &task_cancel).await });
        tokio::task::yield_now().await;
        cancel.cancel();
        anyhow::ensure!(
            !timeout(Duration::from_millis(200), task).await??,
            "saturated receive queue did not cancel"
        );
        Ok(())
    }

    fn upstream(
        transport: Transport,
        url: &str,
        pin: Option<&str>,
        token: Option<&str>,
    ) -> Endpoint {
        Endpoint {
            id: "upstream".into(),
            url: url.into(),
            transport,
            certificate_der: pin.map(str::to_owned),
            ingress_token: token.map(str::to_owned),
        }
    }

    #[test]
    fn upstream_rejects_unsafe_hosts_and_url_components() {
        for url in [
            "wss://203.0.113.8/transport/v1/ws",
            "wss://[2001:db8::8]/transport/v1/ws",
            "http://upstream.example/transport/v1/ws",
            "https://user:secret@upstream.example/transport/v1/ws",
            "https://upstream.example/transport/v1/ws?token=secret",
            "https://upstream.example/transport/v1/ws#fragment",
        ] {
            assert!(
                normalize_upstream(upstream(Transport::Websocket, url, None, None)).is_err(),
                "unsafe WebSocket upstream accepted: {url}"
            );
        }
        for url in [
            "http://upstream.example/transport/v1/poll",
            "https://192.0.2.5/transport/v1/poll",
            "https://[2001:db8::5]/transport/v1/poll",
            "https://user:secret@upstream.example/transport/v1/poll",
            "https://upstream.example/transport/v1/poll?auth=secret",
            "https://upstream.example/transport/v1/poll#fragment",
        ] {
            assert!(
                normalize_upstream(upstream(Transport::HttpsPolling, url, None, None)).is_err(),
                "unsafe polling upstream accepted: {url}"
            );
        }
    }

    #[test]
    fn native_upstreams_require_scheme_port_pin_and_no_bearer() {
        let pin = "AQ==";
        for endpoint in [
            upstream(Transport::Tls, "tls://exit.example", Some(pin), None),
            upstream(Transport::Tls, "tls://exit.example:0", Some(pin), None),
            upstream(Transport::Tls, "tls://exit.example:443", None, None),
            upstream(Transport::Tls, "https://exit.example:443", Some(pin), None),
            upstream(
                Transport::Tls,
                "tls://exit.example:443/path",
                Some(pin),
                None,
            ),
            upstream(Transport::Tls, "tls://exit.example:443", Some("%%%"), None),
            upstream(
                Transport::Tls,
                "tls://exit.example:443",
                Some(pin),
                Some("x".repeat(40).as_str()),
            ),
            upstream(Transport::Quic, "quic://exit.example", Some(pin), None),
            upstream(Transport::Quic, "quic://exit.example:443", None, None),
            upstream(Transport::Quic, "tls://exit.example:443", Some(pin), None),
            upstream(
                Transport::Quic,
                "quic://exit.example:443/path",
                Some(pin),
                None,
            ),
            upstream(
                Transport::Quic,
                "quic://exit.example:443",
                Some("%%%"),
                None,
            ),
            upstream(
                Transport::Quic,
                "quic://exit.example:443",
                Some(pin),
                Some("x".repeat(40).as_str()),
            ),
        ] {
            let url = endpoint.url.clone();
            assert!(
                normalize_upstream(endpoint).is_err(),
                "invalid native upstream accepted: {url}"
            );
        }
    }

    #[test]
    fn websocket_and_polling_keep_custom_upstream_paths() {
        let websocket = normalize_upstream(upstream(
            Transport::Websocket,
            "https://relay.example/custom/ingress",
            None,
            None,
        ))
        .unwrap();
        assert_eq!(websocket.url, "wss://relay.example/custom/ingress");
        let polling = normalize_upstream(upstream(
            Transport::HttpsPolling,
            "https://exit.example/custom/poll",
            None,
            None,
        ))
        .unwrap();
        assert_eq!(polling.url, "https://exit.example/custom/poll");
        let polling_base = normalize_upstream(upstream(
            Transport::HttpsPolling,
            "https://exit.example/",
            None,
            None,
        ))
        .unwrap();
        assert_eq!(polling_base.url, "https://exit.example/transport/v1/poll");
        let base = normalize_upstream(upstream(
            Transport::Websocket,
            "https://relay.example/",
            None,
            None,
        ))
        .unwrap();
        assert_eq!(base.url, "wss://relay.example/transport/v1/ws");
    }
}
