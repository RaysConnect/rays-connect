//! RFC 9113 §8.5. CONNECT terminates at the local Rays record service.
//! The authority is never resolved or dialed. A target requires Noise + enrollment.
use crate::carrier::{Link, MAX_RECORD};
use anyhow::{ensure, Context, Result};
use axum::http::{Method, Request, Response, StatusCode};
use bytes::Bytes;
use h2::{RecvStream, SendStream};
use std::future::poll_fn;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};

const SERVICE: &str = "rays.invalid:443";
const WINDOW: u32 = 1024 * 1024;
const MAX_HEADERS: u32 = 4096;

fn carrier() -> (Link, DuplexStream) {
    let (link, io) = tokio::io::duplex(MAX_RECORD + 4);
    (crate::tls::link_from_stream(link), io)
}

async fn bridge(io: DuplexStream, mut send: SendStream<Bytes>, mut recv: RecvStream) -> Result<()> {
    let (mut input, mut output) = tokio::io::split(io);
    let upload = async {
        let mut buf = vec![0; 16 * 1024];
        loop {
            let n = input.read(&mut buf).await?;
            if n == 0 {
                send.send_data(Bytes::new(), true)?;
                return Ok(());
            }
            let mut chunk = Bytes::copy_from_slice(&buf[..n]);
            while !chunk.is_empty() {
                send.reserve_capacity(chunk.len());
                let capacity = poll_fn(|cx| send.poll_capacity(cx))
                    .await
                    .context("HTTP/2 closed")??;
                if capacity > 0 {
                    send.send_data(chunk.split_to(capacity.min(chunk.len())), false)?;
                }
            }
        }
    };
    let download = async {
        while let Some(bytes) = recv.data().await {
            let bytes = bytes?;
            output.write_all(&bytes).await?;
            recv.flow_control().release_capacity(bytes.len())?;
        }
        Ok(())
    };
    tokio::select! { result = upload => result, result = download => result }
}

pub(crate) async fn connect<S>(socket: S) -> Result<Link>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (requests, driver) = h2::client::Builder::new()
        .enable_push(false)
        .max_header_list_size(MAX_HEADERS)
        .initial_connection_window_size(WINDOW)
        .initial_window_size(WINDOW)
        .handshake(socket)
        .await?;
    let mut driver = Box::pin(driver);
    let open = async move {
        let request = Request::connect(SERVICE).body(())?;
        let (response, send) = requests.ready().await?.send_request(request, false)?;
        let response = response.await?;
        ensure!(
            response.status() == StatusCode::OK,
            "HTTP/2 CONNECT refused"
        );
        Ok::<_, anyhow::Error>((send, response.into_body()))
    };
    let (send, recv) = tokio::select! {
        result = open => result?,
        _ = &mut driver => anyhow::bail!("HTTP/2 driver closed"),
    };
    let (link, io) = carrier();
    let cancel = link.cancellation_token();
    tokio::spawn(async move {
        tokio::select! {
            _ = cancel.cancelled() => {},
            _ = driver => {},
            _ = bridge(io,send,recv) => {},
        }
        cancel.cancel();
    });
    Ok(link)
}

pub(crate) async fn accept<S>(socket: S) -> Result<Link>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut driver = h2::server::Builder::new()
        .max_concurrent_streams(1)
        .max_header_list_size(MAX_HEADERS)
        .initial_connection_window_size(WINDOW)
        .initial_window_size(WINDOW)
        .handshake(socket)
        .await?;
    let (request, mut response) = driver.accept().await.context("missing CONNECT stream")??;
    ensure!(
        request.method() == Method::CONNECT
            && request
                .uri()
                .authority()
                .is_some_and(|a| a.as_str() == SERVICE)
            && request.uri().scheme().is_none()
            && request.uri().path_and_query().is_none()
            && !request.body().is_end_stream(),
        "invalid HTTP/2 CONNECT target"
    );
    let send = response.send_response(Response::new(()), false)?;
    let (link, io) = carrier();
    let cancel = link.cancellation_token();
    tokio::spawn(async move {
        tokio::select! {
            _ = cancel.cancelled() => {},
            _ = driver.accept() => {},
            _ = bridge(io,send,request.into_body()) => {},
        }
        cancel.cancel();
    });
    Ok(link)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn rejects_external_connect_authority() -> Result<()> {
        let (client, server) = tokio::io::duplex(8192);
        let serving = tokio::spawn(accept(server));
        let (mut sender, driver) = h2::client::handshake(client).await?;
        let drive = tokio::spawn(driver);
        let (response, _stream) =
            sender.send_request(Request::connect("other.invalid:443").body(())?, false)?;
        let _ = response.await;
        assert!(serving.await?.is_err());
        drive.abort();
        Ok(())
    }
}
