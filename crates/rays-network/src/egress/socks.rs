//! RFC 1928 gateway client. A UDP association lives exactly as long as
//! its control stream, and may only send to the configured loopback gateway.
use crate::{
    client::{decode_udp, encode_address},
    wire::CHUNK,
};
use anyhow::{bail, ensure, Context, Result};
use std::net::{IpAddr, SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

async fn open(
    proxy: SocketAddr,
    command: u8,
    target: SocketAddr,
    auth: Option<&super::GatewayAuth>,
) -> Result<(TcpStream, Option<SocketAddr>)> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.set_nodelay(true)?;
    let method = if auth.is_some() { 2 } else { 0 };
    stream.write_all(&[5, 1, method]).await?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    ensure!(greeting == [5, method], "gateway authentication refused");
    if let Some(auth) = auth {
        let mut credentials = zeroize::Zeroizing::new(Vec::with_capacity(
            3 + auth.username.len() + auth.password.len(),
        ));
        credentials.extend_from_slice(&[1, auth.username.len() as u8]);
        credentials.extend_from_slice(auth.username.as_bytes());
        credentials.push(auth.password.len() as u8);
        credentials.extend_from_slice(auth.password.as_bytes());
        stream.write_all(&credentials).await?;
        stream.read_exact(&mut greeting).await?;
        ensure!(greeting == [1, 0], "gateway authorization failed");
    }
    let mut request = vec![5, command, 0];
    encode_address(target, &mut request);
    stream.write_all(&request).await?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    ensure!(reply[..3] == [5, 0, 0], "gateway refused request");
    let address = match reply[3] {
        1 => {
            let mut ip = [0; 4];
            stream.read_exact(&mut ip).await?;
            Some(IpAddr::from(ip))
        }
        4 => {
            let mut ip = [0; 16];
            stream.read_exact(&mut ip).await?;
            Some(IpAddr::from(ip))
        }
        3 => {
            let n = stream.read_u8().await? as usize;
            ensure!(n > 0, "empty bound address");
            let mut name = [0; 255];
            stream.read_exact(&mut name[..n]).await?;
            None
        }
        _ => bail!("invalid bound address"),
    };
    let port = stream.read_u16().await?;
    Ok((stream, address.map(|ip| SocketAddr::new(ip, port))))
}

pub(super) async fn connect(
    proxy: SocketAddr,
    target: SocketAddr,
    auth: Option<&super::GatewayAuth>,
) -> Result<TcpStream> {
    Ok(open(proxy, 1, target, auth).await?.0)
}

pub(crate) enum Datagrams {
    Direct {
        v4: UdpSocket,
        v6: Option<UdpSocket>,
    },
    Gateway {
        index: usize,
        control: TcpStream,
        relay: UdpSocket,
    },
}

impl Datagrams {
    pub(crate) async fn direct() -> Result<Self> {
        Ok(Self::Direct {
            v4: UdpSocket::bind("0.0.0.0:0").await?,
            v6: UdpSocket::bind("[::]:0").await.ok(),
        })
    }

    pub(super) async fn associate(
        proxy: SocketAddr,
        index: usize,
        auth: Option<&super::GatewayAuth>,
    ) -> Result<Self> {
        let relay = UdpSocket::bind(SocketAddr::new(proxy.ip(), 0)).await?;
        let (control, bound) = open(proxy, 3, relay.local_addr()?, auth).await?;
        let bound = bound.context("UDP relay must be numeric")?;
        ensure!(
            bound.port() != 0 && (bound.ip().is_unspecified() || bound.ip() == proxy.ip()),
            "UDP relay must stay on the configured loopback gateway"
        );
        relay
            .connect(SocketAddr::new(proxy.ip(), bound.port()))
            .await?;
        Ok(Self::Gateway {
            index,
            control,
            relay,
        })
    }

    pub(crate) fn gateway(&self) -> Option<usize> {
        match self {
            Self::Direct { .. } => None,
            Self::Gateway { index, .. } => Some(*index),
        }
    }

    pub(crate) async fn send(&self, bytes: &[u8], address: SocketAddr) -> Result<()> {
        match self {
            Self::Direct { v4, v6 } => {
                let socket = if address.is_ipv4() {
                    v4
                } else {
                    v6.as_ref().context("IPv6 unavailable")?
                };
                socket.send_to(bytes, address).await?;
            }
            Self::Gateway { relay, .. } => {
                let mut packet = Vec::with_capacity(bytes.len() + 22);
                packet.extend_from_slice(&[0, 0, 0]);
                encode_address(address, &mut packet);
                packet.extend_from_slice(bytes);
                relay.send(&packet).await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn recv(
        &mut self,
        buf: &mut [u8],
        other: &mut [u8],
    ) -> Result<(usize, SocketAddr)> {
        match self {
            Self::Direct { v4, v6 } => tokio::select! {
                packet=v4.recv_from(buf)=>Ok(packet?),
                packet=async { match v6 {Some(v6)=>v6.recv_from(other).await,None=>std::future::pending().await} }=>{
                    let (n,from)=packet?;
                    buf[..n].copy_from_slice(&other[..n]);
                    Ok((n,from))
                },
            },
            Self::Gateway { control, relay, .. } => {
                let mut end = [0; 1];
                loop {
                    tokio::select! {
                        biased;
                        _ = control.read(&mut end)=>bail!("UDP control connection closed"),
                        received = relay.recv(other)=>{
                            let n=received?;
                            if n > CHUNK+22 || !matches!(other.get(3),Some(1|4)) {continue;}
                            let Ok((host,port,bytes))=decode_udp(&other[..n]) else {continue};
                            let ip=host.parse()?;
                            buf[..bytes.len()].copy_from_slice(&bytes);
                            return Ok((bytes.len(),SocketAddr::new(ip,port)));
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::GatewayAuth;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn authenticated_gateway_rejects_downgrade_and_wrong_password() -> Result<()> {
        for (method, status) in [(0, 0), (2, 1), (2, 0)] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let handler = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await?;
                let mut hello = [0; 3];
                socket.read_exact(&mut hello).await?;
                assert_eq!(hello, [5, 1, 2]);
                socket.write_all(&[5, method]).await?;
                if method == 2 {
                    let mut credentials = [0; 7];
                    socket.read_exact(&mut credentials).await?;
                    assert_eq!(&credentials, b"\x01\x02ab\x02cd");
                    socket.write_all(&[1, status]).await?;
                }
                if method == 2 && status == 0 {
                    let mut request = [0; 10];
                    socket.read_exact(&mut request).await?;
                    assert_eq!(request, [5, 1, 0, 1, 1, 1, 1, 1, 1, 187]);
                    socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 42]).await?;
                } else {
                    // Neither credentials nor a target may follow an invalid reply.
                    assert_eq!(socket.read(&mut hello).await?, 0);
                }
                Ok::<_, anyhow::Error>(())
            });
            let auth = GatewayAuth::parse(r#"{"username":"ab","password":"cd"}"#)?;
            let result = connect(address, "1.1.1.1:443".parse()?, Some(&auth)).await;
            assert_eq!(result.is_ok(), method == 2 && status == 0);
            drop(result);
            handler.await??;
        }
        Ok(())
    }
}
