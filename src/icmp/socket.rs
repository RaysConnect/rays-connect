use anyhow::Result;
use socket2::{Domain, Protocol, Socket, Type};
use std::io::ErrorKind;
use std::net::IpAddr;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::io::{AsRawFd, FromRawFd};
use tokio::io::unix::AsyncFd;

pub struct IcmpSocket {
    socket: AsyncFd<std::net::UdpSocket>,
}

impl IcmpSocket {
    pub fn new() -> Result<Self> {
        Self::new_on(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    pub fn new_on(bind_ip: IpAddr) -> Result<Self> {
        let bind_ip = match bind_ip {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => anyhow::bail!("legacy ICMP transport supports IPv4 only"),
        };
        let socket = Socket::new(
            Domain::IPV4,
            Type::from(libc::SOCK_RAW),
            Some(Protocol::ICMPV4),
        )?;

        socket.set_nonblocking(true)?;

        // Bind so incoming echo replies are delivered to this socket (matches pingtunnel ListenPacket).
        let bind_addr = SocketAddr::from((bind_ip, 0));
        socket.bind(&bind_addr.into())?;

        // Increase kernel socket buffers to reduce ICMP packet drops under load.
        // Errors are non-fatal; the socket still works with the default buffer size.
        if let Err(e) = socket.set_recv_buffer_size(4 * 1024 * 1024) {
            eprintln!("Warning: could not set ICMP recv buffer to 4 MB: {}", e);
        }
        if let Err(e) = socket.set_send_buffer_size(4 * 1024 * 1024) {
            eprintln!("Warning: could not set ICMP send buffer to 4 MB: {}", e);
        }

        let raw_fd = socket.as_raw_fd();
        std::mem::forget(socket);

        // Wrap raw socket as UdpSocket for convenience
        let std_socket = unsafe { std::net::UdpSocket::from_raw_fd(raw_fd) };
        let async_socket = AsyncFd::new(std_socket)?;

        println!("ICMP socket created successfully");

        Ok(Self {
            socket: async_socket,
        })
    }

    pub async fn recv(&self) -> Result<(usize, SocketAddr, Vec<u8>)> {
        loop {
            let mut buf = vec![0u8; 65536];
            let mut guard = self.socket.readable().await?;

            match guard.try_io(|inner| inner.get_ref().recv_from(&mut buf)) {
                Ok(Ok((size, addr))) => {
                    buf.truncate(size);
                    tracing::trace!(size, %addr, "icmp recv");
                    return Ok((size, addr, buf));
                }

                Ok(Err(e)) => {
                    eprintln!("ICMP recv error: {}", e);
                    return Err(e.into());
                }

                Err(_) => continue,
            }
        }
    }

    /// Non-blocking drain of packets already queued in the kernel receive buffer.
    pub fn drain_available(&self, max_packets: usize) -> Result<Vec<(usize, SocketAddr, Vec<u8>)>> {
        let mut batch = Vec::new();
        let sock = self.socket.get_ref();
        loop {
            if batch.len() >= max_packets {
                break;
            }
            let mut buf = vec![0u8; 65536];
            match sock.recv_from(&mut buf) {
                Ok((size, addr)) => {
                    buf.truncate(size);
                    tracing::trace!(size, %addr, "icmp drain");
                    batch.push((size, addr, buf));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(batch)
    }

    /// Drain every ICMP packet currently queued in the kernel (one readable wait).
    pub async fn recv_batch(
        &self,
        max_packets: usize,
    ) -> Result<Vec<(usize, SocketAddr, Vec<u8>)>> {
        let mut guard = self.socket.readable().await?;
        let mut batch = Vec::new();
        loop {
            if batch.len() >= max_packets {
                break;
            }
            let mut buf = vec![0u8; 65536];
            match guard.try_io(|inner| inner.get_ref().recv_from(&mut buf)) {
                Ok(Ok((size, addr))) => {
                    buf.truncate(size);
                    tracing::trace!(size, %addr, "icmp recv batch");
                    batch.push((size, addr, buf));
                }
                Ok(Err(e)) => {
                    eprintln!("ICMP recv error: {}", e);
                    return Err(e.into());
                }
                Err(_) => break,
            }
        }
        Ok(batch)
    }

    pub async fn send_to(&self, packet: &[u8], addr: SocketAddr) -> Result<()> {
        loop {
            let mut guard = self.socket.writable().await?;

            match guard.try_io(|inner| inner.get_ref().send_to(packet, addr)) {
                Ok(Ok(_n)) => {
                    tracing::trace!(%addr, len = packet.len(), "icmp sent");
                    return Ok(());
                }

                Ok(Err(e)) => {
                    eprintln!("ICMP send_to error to {}: {}", addr, e);
                    return Err(e.into());
                }

                Err(_) => continue,
            }
        }
    }
}
