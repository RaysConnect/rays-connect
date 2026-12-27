use anyhow::{ensure, Result};
use async_trait::async_trait;
use rays_network::{
    client, crypto, AccessControl, DeviceIdentity, Endpoint, Profile, Server, ServerConfig,
    Transport,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
struct Access {
    key: String,
}
#[async_trait]
impl AccessControl for Access {
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
        ensure!(
            token == "test-token-012345678901234567890123456789",
            "bad token"
        );
        Ok(DeviceIdentity {
            id: "device".into(),
            public_key: self.key.clone(),
        })
    }
    async fn lease(&self, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
    async fn charge(&self, _: &str, _: usize) -> Result<()> {
        Ok(())
    }
    async fn release(&self, _: &str) {}
}
#[tokio::test]
async fn socks_udp_round_trip_over_both_carriers() -> Result<()> {
    let (server_private, server_public) = crypto::keypair()?;
    let (device_private, device_public) = crypto::keypair()?;
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(server_private)?,
            allow_private_targets: true,
            max_carriers: 16,
            max_flows: 16,
        },
        Arc::new(Access { key: device_public }),
    )?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let router = server.router();
    let service = tokio::spawn(async move { axum::serve(listener, router).await });
    let echo = UdpSocket::bind("127.0.0.1:0").await?;
    let target = echo.local_addr()?;
    let echo_task = tokio::spawn(async move {
        let mut b = [0; 20000];
        while let Ok((n, p)) = echo.recv_from(&mut b).await {
            let _ = echo.send_to(&b[..n], p).await;
        }
    });
    for transport in [Transport::Websocket, Transport::HttpsPolling] {
        let url = match transport {
            Transport::Websocket => format!("ws://{address}/transport/v1/ws"),
            _ => format!("http://{address}/transport/v1/poll"),
        };
        let profile = Profile {
            secret: false,
            version: 1,
            name: "udp".into(),
            server_public_key: server_public.clone(),
            device_private_key: device_private.clone(),
            tunnel_token: "test-token-012345678901234567890123456789".into(),
            endpoints: vec![Endpoint {
                id: "test".into(),
                url,
                transport,
                certificate_der: None,
                ingress_token: None,
            }],
            manual_endpoint: None,
            policy: None,
        };
        let handle = client::start(profile, "127.0.0.1:0".parse()?).await?;
        let address = handle.status.borrow().socks_address.clone().unwrap();
        // RFC 1928 assigns BIND=2 and UDP ASSOCIATE=3. BIND is unsupported;
        // it must never accidentally create a UDP tunnel.
        let mut bind = TcpStream::connect(&address).await?;
        bind.write_all(&[5, 1, 0]).await?;
        let mut method = [0; 2];
        bind.read_exact(&mut method).await?;
        bind.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut rejected = [0; 10];
        timeout(Duration::from_secs(3), bind.read_exact(&mut rejected)).await??;
        ensure!(rejected[1] == 7, "BIND must be rejected as unsupported");
        let mut control = TcpStream::connect(address).await?;
        control.write_all(&[5, 1, 0]).await?;
        let mut method = [0; 2];
        control.read_exact(&mut method).await?;
        ensure!(method == [5, 0], "SOCKS negotiation");
        control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut reply = [0; 10];
        timeout(Duration::from_secs(10), control.read_exact(&mut reply)).await??;
        ensure!(reply[1] == 0, "UDP unavailable");
        let port = u16::from_be_bytes([reply[8], reply[9]]);
        let local = UdpSocket::bind("127.0.0.1:0").await?;
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend_from_slice(&target.port().to_be_bytes());
        packet.extend_from_slice(b"datagram without replay");
        local
            .send_to(&packet, (std::net::Ipv4Addr::LOCALHOST, port))
            .await?;
        let mut out = [0; 20000];
        let (n, _) = timeout(Duration::from_secs(10), local.recv_from(&mut out)).await??;
        ensure!(
            &out[10..n] == b"datagram without replay",
            "UDP payload mismatch"
        );
        // Fragmented SOCKS datagrams are rejected, without pretending to reassemble them.
        packet[2] = 1;
        local
            .send_to(&packet, (std::net::Ipv4Addr::LOCALHOST, port))
            .await?;
        ensure!(
            timeout(Duration::from_millis(150), local.recv_from(&mut out))
                .await
                .is_err(),
            "fragment was incorrectly accepted"
        );
        drop(control);
        handle.stop().await?;
    }
    server.shutdown();
    service.abort();
    echo_task.abort();
    Ok(())
}
