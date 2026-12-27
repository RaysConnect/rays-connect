use crate::{
    carrier::{Link, MAX_RECORD},
    server::Server,
};
use anyhow::{ensure, Context, Result};
use axum::http::{Method, Request, Response, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const MAX_HEADER_BYTES: u64 = 4096;
const PATH: &str = "/transport/v1/h3";

/// Carry the same length-prefixed records across a streaming HTTP request and
/// response. HTTP DATA frames may split or combine records arbitrarily.
macro_rules! bridge {
    ($io:expr, $stream:expr) => {{
        let (mut input, mut output) = tokio::io::split($io);
        let (mut send, mut recv) = $stream.split();
        let upload = async {
            let mut buffer = vec![0; MAX_RECORD + 4];
            loop {
                let length = input.read(&mut buffer).await?;
                if length == 0 {
                    send.finish().await?;
                    break;
                }
                send.send_data(axum::body::Bytes::copy_from_slice(&buffer[..length]))
                    .await?;
            }
            Ok::<(), anyhow::Error>(())
        };
        let download = async {
            use axum::body::Bytes;
            use bytes::Buf;
            while let Some(mut data) = recv.recv_data().await? {
                let data: Bytes = data.copy_to_bytes(data.remaining());
                output.write_all(&data).await?;
            }
            Ok::<(), anyhow::Error>(())
        };
        tokio::select! {
            result = upload => result,
            result = download => result,
        }
    }};
}

fn carrier() -> (Link, DuplexStream) {
    let (link, io) = tokio::io::duplex(MAX_RECORD + 4);
    (crate::tls::link_from_stream(link), io)
}

pub(crate) async fn connect(
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    mut url: url::Url,
) -> Result<Link> {
    let (mut driver, mut requests) = h3::client::builder()
        .max_field_section_size(MAX_HEADER_BYTES)
        .build(h3_quinn::Connection::new(connection))
        .await?;
    url.set_path(PATH);
    let open = async {
        let request = Request::post(url.as_str()).body(())?;
        let mut stream = requests.send_request(request).await?;
        let response = stream.recv_response().await?;
        ensure!(
            response.status() == StatusCode::OK,
            "HTTP/3 carrier rejected"
        );
        Ok::<_, anyhow::Error>(stream)
    };
    let stream = tokio::select! {
        result = open => result?,
        error = std::future::poll_fn(|cx| driver.poll_close(cx)) => return Err(error.into()),
    };
    let (link, io) = carrier();
    let cancel = link.cancellation_token();
    tokio::spawn(async move {
        let _endpoint = endpoint;
        // Dropping the last request sender closes the HTTP/3 connection.
        let _requests = requests;
        tokio::select! {
            _ = cancel.cancelled() => {}
            _ = std::future::poll_fn(|cx| driver.poll_close(cx)) => {}
            _ = async { bridge!(io, stream) } => {}
        }
        cancel.cancel();
    });
    Ok(link)
}

pub(crate) async fn accept(server: Server, connection: quinn::Connection) -> Result<()> {
    let mut driver = h3::server::builder()
        .max_field_section_size(MAX_HEADER_BYTES)
        .build(h3_quinn::Connection::new(connection))
        .await?;
    let (request, mut stream) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let resolver = driver
            .accept()
            .await?
            .context("HTTP/3 carrier request missing")?;
        Ok::<_, anyhow::Error>(resolver.resolve_request().await?)
    })
    .await??;
    ensure!(
        request.method() == Method::POST
            && request
                .uri()
                .path_and_query()
                .is_some_and(|p| p.as_str() == PATH),
        "invalid HTTP/3 carrier request"
    );
    stream.send_response(Response::new(())).await?;
    let (link, io) = carrier();
    let cancel = link.cancellation_token();
    let carrier = server.accept_carrier(link);
    tokio::pin!(carrier);
    tokio::select! {
        result = &mut carrier => result,
        _ = driver.accept() => {
            cancel.cancel();
            carrier.await
        }
        _ = async { bridge!(io, stream) } => {
            cancel.cancel();
            carrier.await
        }
    }
}
