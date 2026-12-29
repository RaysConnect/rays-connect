//! Physical-interface DNS and sockets for direct rules while a desktop TUN VPN is active.
//!
//! The helper supplies this context only after its authenticated status confirms that its
//! physical route plan is active. DNS is sent directly to the captured pre-VPN resolvers;
//! system resolution would return tun2proxy's synthetic Virtual DNS addresses.

#[cfg(windows)]
use std::os::windows::io::AsSocket as AsSocketHandle;
#[cfg(unix)]
use std::{ffi::CString, os::fd::AsFd as AsSocketHandle};
use std::{
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::{Arc, OnceLock, RwLock},
    time::Duration,
};

use crate::dns::{validate_response, MAX_RESULTS};
use anyhow::{anyhow, ensure, Context as _};
#[cfg(test)]
use hickory_proto::{
    op::OpCode,
    rr::{rdata::A, RData},
};
use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RecordType},
};
#[cfg(unix)]
use socket2::SockRef;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::Semaphore,
    time::timeout,
};

const DNS_TIMEOUT: Duration = Duration::from_millis(900);
const MAX_DNS_SERVERS: usize = 4;
const MAX_CONTEXT_DNS_SERVERS: usize = 16;
const MAX_DNS_PACKET: usize = 16 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Context {
    pub interface: String,
    pub dns_servers: Vec<IpAddr>,
}

static CONTEXT: OnceLock<RwLock<Option<Context>>> = OnceLock::new();
static DNS_LOOKUPS: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn context_lock() -> &'static RwLock<Option<Context>> {
    CONTEXT.get_or_init(|| RwLock::new(None))
}

/// Store or clear the physical egress context supplied by the authenticated VPN helper.
pub fn set_context(context: Option<Context>) -> anyhow::Result<()> {
    if let Some(context) = &context {
        #[cfg(unix)]
        {
            let bytes = context.interface.as_bytes();
            ensure!(
                !bytes.is_empty()
                    && bytes.len() < libc::IFNAMSIZ
                    && bytes.iter().all(|byte| byte.is_ascii_alphanumeric()
                        || *byte == b'_'
                        || *byte == b'-'
                        || *byte == b'.'),
                "invalid physical interface name"
            );
        }
        ensure!(
            !context.dns_servers.is_empty() && context.dns_servers.len() <= MAX_CONTEXT_DNS_SERVERS,
            "physical DNS resolver list is empty or too large"
        );
        ensure!(
            context
                .dns_servers
                .iter()
                .all(|ip| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()),
            "physical DNS resolver list contains an unusable address"
        );
        ensure!(
            interface_index(&context.interface).is_ok(),
            "physical network interface is unavailable"
        );
    }
    *context_lock()
        .write()
        .map_err(|_| anyhow!("physical egress context is unavailable"))? = context;
    Ok(())
}

pub fn clear_context() {
    if let Ok(mut current) = context_lock().write() {
        *current = None;
    }
}

pub fn has_context() -> bool {
    context_lock()
        .read()
        .map(|current| current.is_some())
        .unwrap_or(true)
}

pub fn context() -> anyhow::Result<Option<Context>> {
    context_lock()
        .read()
        .map(|current| current.clone())
        .map_err(|_| anyhow!("physical egress context is unavailable"))
}

fn interface_index(interface: &str) -> anyhow::Result<u32> {
    #[cfg(unix)]
    {
        let name = CString::new(interface).context("invalid physical interface name")?;
        // SAFETY: `name` is a valid NUL-terminated interface name.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        ensure!(index != 0, "physical network interface is unavailable");
        Ok(index)
    }
    #[cfg(windows)]
    {
        let index: u32 = interface
            .parse()
            .context("invalid physical interface index")?;
        ensure!(
            (1..1 << 24).contains(&index),
            "invalid physical interface index"
        );
        let mut name = [0u8; 257];
        // SAFETY: Windows requires an IF_MAX_STRING_SIZE + 1 byte output buffer.
        let found = unsafe {
            windows_sys::Win32::NetworkManagement::IpHelper::if_indextoname(
                index,
                name.as_mut_ptr(),
            )
        };
        ensure!(
            !found.is_null(),
            "physical network interface is unavailable"
        );
        Ok(index)
    }
}

fn bind_socket(socket: &Socket, context: &Context, ipv4: bool) -> anyhow::Result<()> {
    bind_physical(socket, context, ipv4)?;
    Ok(())
}

fn bind_physical<S: AsSocketHandle>(
    socket: &S,
    context: &Context,
    ipv4: bool,
) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = ipv4;
        SockRef::from(socket).bind_device(Some(context.interface.as_bytes()))?;
    }
    #[cfg(target_os = "macos")]
    {
        let index = std::num::NonZeroU32::new(interface_index(&context.interface)?)
            .ok_or_else(|| anyhow!("physical network interface is unavailable"))?;
        if ipv4 {
            SockRef::from(socket).bind_device_by_index_v4(Some(index))?;
        } else {
            SockRef::from(socket).bind_device_by_index_v6(Some(index))?;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            setsockopt, WSAGetLastError, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF,
        };
        let index = interface_index(&context.interface)?;
        // IPv4 takes network byte order; IPv6 takes host byte order.
        let value = if ipv4 { index.to_be() } else { index };
        // SAFETY: the borrowed socket is live and value points to a DWORD.
        let result = unsafe {
            setsockopt(
                socket.as_socket().as_raw_socket() as _,
                if ipv4 { IPPROTO_IP } else { IPPROTO_IPV6 },
                if ipv4 { IP_UNICAST_IF } else { IPV6_UNICAST_IF },
                (&value as *const u32).cast(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if result != 0 {
            return Err(std::io::Error::from_raw_os_error(unsafe {
                WSAGetLastError()
            }))
            .context("Could not bind direct traffic to the physical interface");
        }
    }
    Ok(())
}

/// Keep tunnel carriers on physical egress when a desktop VPN changes default routes.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub async fn carrier_tcp(address: SocketAddr) -> std::io::Result<TcpStream> {
    carrier_tcp_on(address, context().map_err(std::io::Error::other)?.as_ref()).await
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn carrier_tcp_on(
    address: SocketAddr,
    context: Option<&Context>,
) -> std::io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if let Some(context) = context {
        bind_physical(&socket, context, address.is_ipv4()).map_err(std::io::Error::other)?;
    }
    socket.connect(address).await
}

/// Resolve a host through captured physical DNS servers, never through macOS system DNS.
pub async fn resolve(host: &str, port: u16) -> anyhow::Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    let context = context()?.ok_or_else(|| anyhow!("physical DNS context is unavailable"))?;
    let limiter = DNS_LOOKUPS
        .get_or_init(|| Arc::new(Semaphore::new(16)))
        .clone();
    let _permit = timeout(Duration::from_secs(3), limiter.acquire_owned()).await??;
    let qname = Name::from_ascii(host.trim_end_matches('.'))
        .context("invalid DNS name")?
        .to_lowercase();
    ensure!(!qname.is_root(), "empty DNS name");
    let v4 = query_type(&context, qname.clone(), RecordType::A);
    let v6 = query_type(&context, qname.clone(), RecordType::AAAA);
    let (v4, v6) = tokio::join!(v4, v6);
    let mut addresses = v4.unwrap_or_default();
    addresses.extend(v6.unwrap_or_default());
    addresses.sort();
    addresses.dedup();
    addresses.truncate(MAX_RESULTS);
    ensure!(
        !addresses.is_empty(),
        "destination did not resolve through physical DNS"
    );
    Ok(addresses
        .into_iter()
        .map(|address| SocketAddr::new(address, port))
        .collect())
}

async fn query_type(
    context: &Context,
    name: Name,
    record_type: RecordType,
) -> anyhow::Result<Vec<IpAddr>> {
    let mut query = Message::query();
    let id = query.metadata.id;
    query.add_query(Query::query(name.clone(), record_type));
    query.metadata.recursion_desired = true;
    let bytes = query.to_vec()?;
    let index = interface_index(&context.interface)?;
    let mut last_error = None;
    for server in context.dns_servers.iter().take(MAX_DNS_SERVERS) {
        let server = dns_socket_addr(*server, index);
        match timeout(
            DNS_TIMEOUT,
            query_server(context, index, server, &bytes, id, &name, record_type),
        )
        .await
        {
            Ok(Ok(response)) => return Ok(extract_addresses(&response, &name, record_type)),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => last_error = Some(anyhow!("physical DNS query timed out")),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("no physical DNS resolver is available")))
}

fn dns_socket_addr(server: IpAddr, index: u32) -> SocketAddr {
    match server {
        IpAddr::V4(address) => SocketAddr::V4(SocketAddrV4::new(address, 53)),
        IpAddr::V6(address) => SocketAddr::V6(SocketAddrV6::new(
            address,
            53,
            0,
            if address.is_unicast_link_local() {
                index
            } else {
                0
            },
        )),
    }
}

async fn query_server(
    context: &Context,
    index: u32,
    server: SocketAddr,
    query: &[u8],
    id: u16,
    qname: &Name,
    record_type: RecordType,
) -> anyhow::Result<Message> {
    let domain = if server.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    bind_socket(&socket, context, server.is_ipv4())?;
    let local = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    socket.bind(
        &local
            .parse::<SocketAddr>()
            .context("invalid DNS bind address")?
            .into(),
    )?;
    socket.set_nonblocking(true)?;
    let udp = UdpSocket::from_std(socket.into())?;
    udp.connect(server).await?;
    udp.send(query).await?;
    let mut response = vec![0u8; MAX_DNS_PACKET];
    let count = udp.recv(&mut response).await?;
    response.truncate(count);
    let parsed = validate_response(&response, id, qname, record_type)?;
    if parsed.metadata.truncation {
        query_server_tcp(context, index, server, query, id, qname, record_type).await
    } else {
        Ok(parsed)
    }
}

async fn query_server_tcp(
    context: &Context,
    _index: u32,
    server: SocketAddr,
    query: &[u8],
    id: u16,
    qname: &Name,
    record_type: RecordType,
) -> anyhow::Result<Message> {
    let socket = if server.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    bind_physical(&socket, context, server.is_ipv4())?;
    let mut stream = timeout(DNS_TIMEOUT, socket.connect(server)).await??;
    let size = u16::try_from(query.len()).context("DNS query is too large")?;
    stream.write_u16(size).await?;
    stream.write_all(query).await?;
    let response_size = stream.read_u16().await? as usize;
    ensure!(
        (12..=MAX_DNS_PACKET).contains(&response_size),
        "invalid DNS TCP reply length"
    );
    let mut response = vec![0; response_size];
    timeout(DNS_TIMEOUT, stream.read_exact(&mut response)).await??;
    validate_response(&response, id, qname, record_type)
}

fn extract_addresses(response: &Message, qname: &Name, record_type: RecordType) -> Vec<IpAddr> {
    crate::dns::extract_addresses(response, qname, record_type)
        .into_iter()
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast())
        .collect()
}

/// Connect a direct TCP flow using the captured interface and physical resolver.
pub async fn connect_tcp(host: &str, port: u16) -> anyhow::Result<TcpStream> {
    let context = context()?.ok_or_else(|| anyhow!("physical egress context is unavailable"))?;
    let addresses = resolve(host, port).await?;
    let mut last_error = None;
    for address in addresses {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        bind_physical(&socket, &context, address.is_ipv4())?;
        match timeout(Duration::from_secs(5), socket.connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => {
                last_error = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "direct connection timed out",
                ))
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| std::io::Error::other("direct connection failed"))
        .into())
}

/// Bind an any-address UDP socket to the physical interface when context is active.
pub async fn udp_socket(ipv4: bool) -> anyhow::Result<UdpSocket> {
    let local = if ipv4 { "0.0.0.0:0" } else { "[::]:0" };
    let socket = Socket::new(
        if ipv4 { Domain::IPV4 } else { Domain::IPV6 },
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    socket.bind(
        &local
            .parse::<SocketAddr>()
            .context("invalid UDP bind address")?
            .into(),
    )?;
    if let Some(context) = context()? {
        bind_socket(&socket, &context, ipv4)?;
    }
    socket.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(socket.into())?)
}

#[cfg(test)]
mod tests {
    const LOOPBACK: &str = if cfg!(target_os = "linux") {
        "lo"
    } else if cfg!(windows) {
        "1"
    } else {
        "lo0"
    };
    use super::*;
    use hickory_proto::rr::Record;
    use std::net::Ipv4Addr;

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn carrier_sockets_keep_the_selected_interface_for_both_address_families() {
        let context = Context {
            interface: LOOPBACK.into(),
            dns_servers: vec!["127.0.0.1".parse().unwrap()],
        };
        let expected = std::num::NonZeroU32::new(interface_index(LOOPBACK).unwrap());
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let listener = tokio::net::TcpListener::bind(address).await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut client = carrier_tcp_on(address, Some(&context)).await.unwrap();
            let bound = if address.is_ipv4() {
                SockRef::from(&client).device_index_v4().unwrap()
            } else {
                SockRef::from(&client).device_index_v6().unwrap()
            };
            assert_eq!(
                bound, expected,
                "carrier must not follow a later default-route change"
            );
            let (mut peer, _) = listener.accept().await.unwrap();
            client.write_all(b"bound").await.unwrap();
            let mut bytes = [0; 5];
            peer.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"bound");
        }
        let missing = Context {
            interface: "rays-missing".into(),
            ..context
        };
        assert!(
            carrier_tcp_on("127.0.0.1:9".parse().unwrap(), Some(&missing))
                .await
                .is_err(),
            "a missing physical interface must not silently use the VPN route"
        );
    }

    fn response(id: u16, qname: &Name, record_type: RecordType, answers: Vec<Record>) -> Vec<u8> {
        let mut message = Message::response(id, OpCode::Query);
        message.add_query(Query::query(qname.clone(), record_type));
        for answer in answers {
            message.add_answer(answer);
        }
        message.to_vec().unwrap()
    }

    #[test]
    fn validates_transaction_and_question_before_accepting_answers() {
        let qname = Name::from_ascii("example.test").unwrap();
        let bytes = response(
            45,
            &qname,
            RecordType::A,
            vec![Record::from_rdata(
                qname.clone(),
                60,
                RData::A(A(Ipv4Addr::new(203, 0, 113, 9))),
            )],
        );
        let parsed = validate_response(&bytes, 45, &qname, RecordType::A).unwrap();
        assert_eq!(
            extract_addresses(&parsed, &qname, RecordType::A),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]
        );
        assert!(validate_response(&bytes, 46, &qname, RecordType::A).is_err());
        assert!(validate_response(
            &bytes,
            45,
            &Name::from_ascii("other.test").unwrap(),
            RecordType::A
        )
        .is_err());
    }

    #[test]
    fn follows_cname_chain_and_deduplicates_addresses() {
        let qname = Name::from_ascii("example.test").unwrap();
        let target = Name::from_ascii("edge.test").unwrap();
        let parsed = Message::from_vec(&response(
            9,
            &qname,
            RecordType::A,
            vec![
                Record::from_rdata(
                    qname.clone(),
                    60,
                    RData::CNAME(hickory_proto::rr::rdata::CNAME(target.clone())),
                ),
                Record::from_rdata(
                    target.clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(203, 0, 113, 10))),
                ),
                Record::from_rdata(
                    target.clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(203, 0, 113, 10))),
                ),
                Record::from_rdata(
                    Name::from_ascii("unrelated.test").unwrap(),
                    60,
                    RData::A(A(Ipv4Addr::new(203, 0, 113, 11))),
                ),
            ],
        ))
        .unwrap();
        assert_eq!(
            extract_addresses(&parsed, &qname, RecordType::A),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]
        );
    }

    #[tokio::test]
    async fn context_fails_closed_for_invalid_resolvers_and_binds_direct_tcp() {
        clear_context();
        assert!(set_context(Some(Context {
            interface: "en0".into(),
            dns_servers: vec![]
        }))
        .is_err());
        assert!(set_context(Some(Context {
            interface: "en0".into(),
            dns_servers: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        }))
        .is_err());
        assert!(!has_context());

        #[cfg(windows)]
        for interface in ["0", "16777216", "16777215"] {
            assert!(
                set_context(Some(Context {
                    interface: interface.into(),
                    dns_servers: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53))],
                }))
                .is_err(),
                "an invalid interface must not restore default routing"
            );
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        set_context(Some(Context {
            interface: LOOPBACK.into(),
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 53))],
        }))
        .unwrap();
        let host = address.ip().to_string();
        let (connected, accepted) =
            tokio::join!(connect_tcp(&host, address.port()), listener.accept(),);
        assert!(connected.is_ok());
        assert!(accepted.is_ok());
        clear_context();
        assert!(!has_context());
    }

    #[tokio::test]
    async fn physical_query_uses_bound_interface_and_retries_truncated_udp_over_tcp() {
        use tokio::net::{TcpListener, UdpSocket};

        // Windows can exclude different contiguous ranges for TCP and UDP.
        // After the first ephemeral allocation, choose independent loopback
        // ports so the OS does not repeatedly return adjacent excluded ports.
        let mut pair = None;
        for attempt in 0..64 {
            let port = if attempt == 0 {
                0
            } else {
                49152 + rand::random::<u16>() % 16384
            };
            let tcp = match TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
                Ok(tcp) => tcp,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                    ) =>
                {
                    continue
                }
                Err(e) => panic!("DNS fixture TCP bind failed: {e}"),
            };
            match UdpSocket::bind(tcp.local_addr().unwrap()).await {
                Ok(udp) => {
                    pair = Some((udp, tcp));
                    break;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                    ) =>
                {
                    continue
                }
                Err(e) => panic!("DNS fixture UDP bind failed: {e}"),
            }
        }
        let (udp, tcp) = pair.expect("No available UDP/TCP fixture port pair");
        let server = udp.local_addr().unwrap();
        let context = Context {
            interface: LOOPBACK.into(),
            dns_servers: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        };
        let qname = Name::from_ascii("direct.example.test").unwrap();

        let udp_task = tokio::spawn(async move {
            let mut request = [0; 2048];
            let (count, peer) = udp.recv_from(&mut request).await.unwrap();
            let query = Message::from_vec(&request[..count]).unwrap();
            let mut truncated = Message::response(query.metadata.id, OpCode::Query);
            truncated.metadata.truncation = true;
            truncated.add_query(query.queries[0].clone());
            let response = truncated.to_vec().unwrap();
            udp.send_to(&response, peer).await.unwrap();
        });
        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let length = stream.read_u16().await.unwrap() as usize;
            let mut request = vec![0; length];
            stream.read_exact(&mut request).await.unwrap();
            let query = Message::from_vec(&request).unwrap();
            let mut answer = Message::response(query.metadata.id, OpCode::Query);
            answer.add_query(query.queries[0].clone());
            answer.add_answer(Record::from_rdata(
                Name::from_ascii("direct.example.test.").unwrap(),
                60,
                RData::A(A(Ipv4Addr::new(203, 0, 113, 42))),
            ));
            let bytes = answer.to_vec().unwrap();
            stream.write_u16(bytes.len() as u16).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
        });

        let mut query = Message::query();
        let id = query.metadata.id;
        query.add_query(Query::query(qname.clone(), RecordType::A));
        let result = timeout(
            Duration::from_secs(3),
            query_server(
                &context,
                interface_index(LOOPBACK).unwrap(),
                server,
                &query.to_vec().unwrap(),
                id,
                &qname,
                RecordType::A,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            extract_addresses(&result, &qname, RecordType::A),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]
        );
        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    }
}
