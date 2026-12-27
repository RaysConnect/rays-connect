use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

/// True when the client likely shares a kernel with the server (loopback or same egress IP).
pub fn is_colocated_server(server: IpAddr) -> bool {
    if server.is_loopback() {
        return true;
    }
    match local_outbound_ip(server) {
        Ok(local) => local == server,
        Err(_) => false,
    }
}

fn local_outbound_ip(server: IpAddr) -> std::io::Result<IpAddr> {
    let bind_addr: SocketAddr = if server.is_ipv6() {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(bind_addr)?;
    sock.connect((server, 0))?;
    Ok(sock.local_addr()?.ip())
}
