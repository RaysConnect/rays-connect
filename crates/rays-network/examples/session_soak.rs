//! Generated-data WebSocket soak through a selected local SOCKS listener.
use anyhow::{ensure, Result};
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{timeout, Duration},
};
#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let mut s = TcpStream::connect(&args[1]).await?;
    s.set_nodelay(true)?;
    s.write_all(&[5, 1, 0]).await?;
    let mut g = [0; 2];
    s.read_exact(&mut g).await?;
    ensure!(g == [5, 0], "SOCKS greeting rejected");
    let host = b"ws.postman-echo.com";
    let mut r = vec![5, 1, 0, 3, host.len() as u8];
    r.extend_from_slice(host);
    r.extend_from_slice(&443u16.to_be_bytes());
    s.write_all(&r).await?;
    let mut h = [0; 4];
    s.read_exact(&mut h).await?;
    ensure!(h[1] == 0, "SOCKS target rejected");
    let n = match h[3] {
        1 => 4,
        4 => 16,
        3 => s.read_u8().await? as usize,
        _ => anyhow::bail!("invalid SOCKS reply"),
    };
    let mut a = vec![0; n + 2];
    s.read_exact(&mut a).await?;
    let (mut ws, _) = timeout(
        Duration::from_secs(30),
        tokio_tungstenite::client_async_tls_with_config(
            "wss://ws.postman-echo.com/raw",
            s,
            None,
            None,
        ),
    )
    .await??;
    let start = std::time::Instant::now();
    for i in 0..19 {
        let text = format!("rays-generated-session-check-{i}");
        ws.send(tokio_tungstenite::tungstenite::Message::Text(
            text.clone().into(),
        ))
        .await?;
        timeout(Duration::from_secs(20), async {
            while let Some(m) = ws.next().await {
                match m? {
                    tokio_tungstenite::tungstenite::Message::Text(v) => {
                        ensure!(v.contains(&text), "echo mismatch");
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio_tungstenite::tungstenite::Message::Close(_) => {
                        anyhow::bail!("session closed")
                    }
                    _ => {}
                }
            }
            anyhow::bail!("session ended")
        })
        .await??;
        println!("echo {i} {:.1}s", start.elapsed().as_secs_f64());
        if i < 18 {
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    }
    ws.close(None).await?;
    println!("SESSION PASSED {:.1}s", start.elapsed().as_secs_f64());
    Ok(())
}
