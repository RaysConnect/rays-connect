//! Standalone macOS TUN packet bridge.
//!
//! This crate does not read or retain a Rays profile. It forwards packets from an already
//! configured TUN device to the app's loopback SOCKS listener. Route planning is pure and
//! read-only; route installation is deliberately owned by the privileged launcher.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

const TUN_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const TUN_PEER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const TUN_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);
const VIRTUAL_DNS_POOL_CIDR: &str = "198.19.0.0/16";
const MAX_CAPTURED_DNS_SERVERS: usize = 4;
pub const DEFAULT_MTU: u16 = 1400;
pub const MAX_INGRESS_PEERS: usize = 16;
pub const MAX_DIRECT_ROUTES: usize = 256;
/// Hard bound for concurrent tun2proxy TCP and UDP sessions. The 20% headroom
/// over the requested 1,000 flows accommodates DNS and other short auxiliary
/// flows while keeping the bridge's admission memory finite.
pub const MAX_CONCURRENT_SESSIONS: usize = 1_200;

pub mod ipc;
pub mod route_apply;
#[cfg(target_os = "macos")]
pub mod session;
#[cfg(target_os = "macos")]
pub mod watchdog;

#[derive(Debug, Error)]
pub enum Error {
    #[error("SOCKS listener must be a nonzero port on 127.0.0.1")]
    InvalidSocksAddress,
    #[error("a unicast DNS resolver is required")]
    InvalidDnsResolver,
    #[error("MTU must be between 576 and 9000 bytes")]
    InvalidMtu,
    #[error("at least one explicit physical ingress peer is required")]
    MissingIngressPeer,
    #[error("too many physical ingress peers (maximum {MAX_INGRESS_PEERS})")]
    TooManyIngressPeers,
    #[error("too many direct routes (maximum {MAX_DIRECT_ROUTES})")]
    TooManyDirectRoutes,
    #[error("default-route bypass is not allowed")]
    DefaultBypassNotAllowed,
    #[error("direct routes must be canonical networks")]
    InvalidDirectRoute,
    #[error("direct route {0} contains an existing more-specific utun route")]
    DirectRouteConflict(IpNet),
    #[error("an existing route overlaps the synthetic virtual DNS address pool")]
    VirtualDnsRouteConflict,
    #[error("an ingress peer must be a unicast IP address and cannot be the TUN peer")]
    InvalidIngressPeer,
    #[error("a physical default route and interface are required for address family {0}")]
    MissingPhysicalRoute(&'static str),
    #[error("macOS system command failed: {0}")]
    SystemCommand(String),
    #[error("the standalone TUN bridge is supported only on macOS")]
    UnsupportedPlatform,
    #[error("the approved route plan no longer matches the current network state")]
    StalePlanApproval,
    #[error("helper singleton lock path is not the fixed protected path")]
    UnsafeStatePath,
    #[error("the local SOCKS listener did not accept a connection")]
    SocksUnavailable,
    #[error("standalone start requires IPv6 capture to avoid direct IPv6 bypass")]
    Ipv6CaptureRequired,
    #[error("route helper lifecycle failed: {0}")]
    RouteLifecycle(String),
    #[error("a prior route journal requires explicit recovery before a new session")]
    RecoveryRequired,
    #[error("TUN packet bridge failed")]
    Bridge,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Config {
    pub socks_addr: SocketAddr,
    pub dns_resolver: IpAddr,
    pub ingress_peers: Vec<IpAddr>,
    #[serde(default)]
    pub direct_routes: Vec<IpNet>,
    #[serde(default)]
    pub virtual_dns: bool,
    pub ipv6_enabled: bool,
    pub mtu: u16,
}

impl Config {
    pub fn validate(&self) -> Result<(), Error> {
        if !self.socks_addr.ip().is_loopback()
            || !self.socks_addr.ip().is_ipv4()
            || self.socks_addr.port() == 0
        {
            return Err(Error::InvalidSocksAddress);
        }
        if self.dns_resolver.is_unspecified() || self.dns_resolver.is_multicast() {
            return Err(Error::InvalidDnsResolver);
        }
        if !(576..=9000).contains(&self.mtu) {
            return Err(Error::InvalidMtu);
        }
        if self.ingress_peers.is_empty() {
            return Err(Error::MissingIngressPeer);
        }
        if self.ingress_peers.len() > MAX_INGRESS_PEERS {
            return Err(Error::TooManyIngressPeers);
        }
        if self.direct_routes.len() > MAX_DIRECT_ROUTES {
            return Err(Error::TooManyDirectRoutes);
        }
        let mut unique_routes = std::collections::BTreeSet::new();
        let virtual_dns_pool: Ipv4Net = VIRTUAL_DNS_POOL_CIDR
            .parse()
            .expect("fixed virtual DNS pool");
        for route in &self.direct_routes {
            if route.prefix_len() == 0 {
                return Err(Error::DefaultBypassNotAllowed);
            }
            if !unique_routes.insert(*route)
                || route.trunc() != *route
                || route.addr().is_multicast()
                || route.addr().is_unspecified()
            {
                return Err(Error::InvalidDirectRoute);
            }
            if let IpNet::V4(network) = route {
                let tun_network: Ipv4Net = "198.18.0.0/30".parse().expect("fixed TUN subnet");
                if network.contains(&TUN_ADDRESS) || tun_network.contains(&network.network()) {
                    return Err(Error::InvalidDirectRoute);
                }
                if self.virtual_dns && ipv4_networks_overlap(network, &virtual_dns_pool) {
                    return Err(Error::InvalidDirectRoute);
                }
            }
        }
        for peer in &self.ingress_peers {
            if peer.is_unspecified()
                || peer.is_multicast()
                || *peer == IpAddr::V4(TUN_PEER)
                || *peer == IpAddr::V4(TUN_ADDRESS)
            {
                return Err(Error::InvalidIngressPeer);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PhysicalRoute {
    pub gateway: IpAddr,
    pub interface: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub ipv4: PhysicalRoute,
    pub ipv6: Option<PhysicalRoute>,
    #[serde(default)]
    pub scoped_ipv4: Option<PhysicalRoute>,
    #[serde(default)]
    pub scoped_ipv6: Option<PhysicalRoute>,
    pub network_service: String,
    pub dns_setting: DnsSetting,
    pub active_dns_servers: Vec<IpAddr>,
    pub preexisting_specific_routes: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "servers", rename_all = "snake_case")]
pub enum DnsSetting {
    Dynamic,
    Static(Vec<IpAddr>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RouteAction {
    pub family: String,
    pub destination: IpNet,
    pub gateway: IpAddr,
    pub interface: String,
    #[serde(default)]
    pub scope: Option<String>,
    pub purpose: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoutePlan {
    pub schema_version: u8,
    /// Approved bridge admission ceiling (TCP and UDP sessions combined).
    pub max_concurrent_sessions: usize,
    pub tunnel_ipv4_address: Ipv4Addr,
    pub tunnel_ipv4_peer: Ipv4Addr,
    pub mtu: u16,
    pub physical_ipv4: PhysicalRoute,
    pub physical_ipv6: Option<PhysicalRoute>,
    pub physical_scoped_ipv4: Option<PhysicalRoute>,
    pub physical_scoped_ipv6: Option<PhysicalRoute>,
    pub virtual_dns: bool,
    pub network_service: String,
    pub dns_setting: DnsSetting,
    pub dns_resolver: IpAddr,
    pub bypass_routes: Vec<RouteAction>,
    pub direct_routes: Vec<RouteAction>,
    pub default_routes: Vec<RouteAction>,
    pub dns_before: Vec<IpAddr>,
    pub preexisting_specific_routes: Vec<String>,
    pub route_coverage_notice: String,
    pub dns_behavior: String,
    pub ipv6_behavior: String,
    pub credentials_forwarded_to_helper: bool,
}

impl RoutePlan {
    pub fn digest(&self) -> Result<String, Error> {
        use sha2::{Digest, Sha256};
        // ARP/neighbor expiry and cloned host routes are diagnostic data, not operations.
        // Their churn must not invalidate approval while the OS password prompt is open.
        let mut approval = serde_json::to_value(self).map_err(|_| Error::Bridge)?;
        approval
            .as_object_mut()
            .ok_or(Error::Bridge)?
            .remove("preexisting_specific_routes");
        let encoded = serde_json::to_vec_pretty(&approval).map_err(|_| Error::Bridge)?;
        Ok(format!("{:x}", Sha256::digest(encoded)))
    }

    pub fn create(config: &Config, snapshot: &Snapshot) -> Result<Self, Error> {
        config.validate()?;
        if config.virtual_dns {
            let virtual_dns_pool: Ipv4Net = VIRTUAL_DNS_POOL_CIDR
                .parse()
                .expect("fixed virtual DNS pool");
            if snapshot.preexisting_specific_routes.iter().any(|row| {
                let fields: Vec<_> = row.split_whitespace().collect();
                if fields.len() < 3 || fields[0] != "IPv4" {
                    return false;
                }
                parse_snapshot_route(fields[1], fields[2], true).is_some_and(|route| {
                    matches!(route, IpNet::V4(route) if ipv4_networks_overlap(&route, &virtual_dns_pool))
                })
            }) {
                return Err(Error::VirtualDnsRouteConflict);
            }
        }
        if snapshot.ipv4.interface.is_empty() || snapshot.ipv4.gateway.is_ipv6() {
            return Err(Error::MissingPhysicalRoute("IPv4"));
        }
        if snapshot.ipv4.interface.starts_with("utun")
            || snapshot
                .ipv6
                .as_ref()
                .is_some_and(|route| route.interface.starts_with("utun"))
        {
            return Err(Error::SystemCommand(
                "an existing utun default route must be stopped before planning".to_owned(),
            ));
        }

        let mut bypass_routes = Vec::new();
        for peer in &config.ingress_peers {
            let (family, gateway, interface) = if peer.is_ipv4() {
                ("IPv4", snapshot.ipv4.gateway, &snapshot.ipv4.interface)
            } else {
                let route = snapshot
                    .ipv6
                    .as_ref()
                    .ok_or(Error::MissingPhysicalRoute("IPv6 ingress peer"))?;
                ("IPv6", route.gateway, &route.interface)
            };
            bypass_routes.push(RouteAction {
                family: family.to_owned(),
                destination: IpNet::new(*peer, if peer.is_ipv4() { 32 } else { 128 })
                    .expect("host prefix is valid"),
                gateway,
                interface: interface.clone(),
                scope: None,
                purpose: "keep authenticated carrier peer on the physical interface".to_owned(),
            });
        }
        bypass_routes.sort_by_key(|route| route.destination.to_string());

        let mut direct_routes = Vec::new();
        for destination in &config.direct_routes {
            // A direct rule identical to an ingress host route is already satisfied by
            // the pinned ingress route; avoid double-journaling the same destination.
            if bypass_routes
                .iter()
                .any(|route| route.destination == *destination)
            {
                continue;
            }
            if snapshot.preexisting_specific_routes.iter().any(|row| {
                let fields: Vec<_> = row.split_whitespace().collect();
                if fields.len() < 5 || !fields[4].starts_with("utun") {
                    return false;
                }
                let ipv4 = fields[0] == "IPv4";
                if ipv4 != destination.addr().is_ipv4() {
                    return false;
                }
                parse_snapshot_route(fields[1], fields[3], ipv4).is_some_and(|existing| {
                    existing.prefix_len() > destination.prefix_len()
                        && destination.contains(&existing.network())
                })
            }) {
                return Err(Error::DirectRouteConflict(*destination));
            }
            let physical = if destination.addr().is_ipv4() {
                &snapshot.ipv4
            } else {
                snapshot
                    .ipv6
                    .as_ref()
                    .ok_or(Error::MissingPhysicalRoute("IPv6 direct route"))?
            };
            direct_routes.push(RouteAction {
                family: if destination.addr().is_ipv4() {
                    "IPv4"
                } else {
                    "IPv6"
                }
                .to_owned(),
                destination: *destination,
                gateway: physical.gateway,
                interface: physical.interface.clone(),
                scope: None,
                purpose: "explicit user direct route through the physical interface".to_owned(),
            });
        }
        direct_routes.sort_by_key(|route| route.destination.to_string());

        let mut scoped_bypass_routes = Vec::new();
        if config.virtual_dns {
            scoped_bypass_routes.push(scoped_physical_default(
                "IPv4",
                snapshot.scoped_ipv4.as_ref().unwrap_or(&snapshot.ipv4),
                &snapshot.ipv4.interface,
            ));
            if let Some(physical_ipv6) = &snapshot.ipv6 {
                scoped_bypass_routes.push(scoped_physical_default(
                    "IPv6",
                    snapshot.scoped_ipv6.as_ref().unwrap_or(physical_ipv6),
                    &physical_ipv6.interface,
                ));
            }
        }

        let mut default_routes = vec![RouteAction {
            family: "IPv4".to_owned(),
            destination: Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0)
                .expect("IPv4 default is valid")
                .into(),
            gateway: IpAddr::V4(TUN_PEER),
            interface: "<allocated-utun>".to_owned(),
            scope: None,
            purpose: "capture all IPv4 destinations for SOCKS-over-Noise forwarding".to_owned(),
        }];
        if config.ipv6_enabled {
            default_routes.push(RouteAction {
                family: "IPv6".to_owned(),
                destination: IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                    .expect("IPv6 default is valid"),
                gateway: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                interface: "<allocated-utun>".to_owned(),
                scope: None,
                purpose: "capture all IPv6 destinations; requires IPv6-enabled packet bridge"
                    .to_owned(),
            });
        }

        Ok(Self {
            schema_version: 1,
            max_concurrent_sessions: MAX_CONCURRENT_SESSIONS,
            tunnel_ipv4_address: TUN_ADDRESS,
            tunnel_ipv4_peer: TUN_PEER,
            mtu: config.mtu,
            physical_ipv4: snapshot.ipv4.clone(),
            physical_ipv6: snapshot.ipv6.clone(),
            physical_scoped_ipv4: snapshot.scoped_ipv4.clone(),
            physical_scoped_ipv6: snapshot.scoped_ipv6.clone(),
            virtual_dns: config.virtual_dns,
            network_service: snapshot.network_service.clone(),
            dns_setting: snapshot.dns_setting.clone(),
            dns_resolver: config.dns_resolver,
            bypass_routes: bypass_routes.into_iter().chain(scoped_bypass_routes).collect(),
            direct_routes,
            default_routes,
            dns_before: snapshot.active_dns_servers.clone(),
            preexisting_specific_routes: snapshot.preexisting_specific_routes.clone(),
            route_coverage_notice: "pre-existing more-specific routes are listed and can remain physical; review their destinations before claiming full-route coverage".to_owned(),
            dns_behavior: if config.virtual_dns {
                format!(
                    "set primary service DNS to {}; virtual DNS preserves query names for SOCKS routing, and only matching direct-domain flows use captured physical resolvers",
                    config.dns_resolver
                )
            } else {
                format!(
                    "set primary service DNS to {}; port-53 queries travel as TCP through the SOCKS session",
                    config.dns_resolver
                )
            },
            ipv6_behavior: if config.ipv6_enabled {
                "capture IPv6 default route through TUN".to_owned()
            } else {
                "IPv6 is not captured; the launcher must fail closed or explicitly disclose physical IPv6 bypass".to_owned()
            },
            credentials_forwarded_to_helper: false,
        })
    }
}

fn ipv4_networks_overlap(left: &Ipv4Net, right: &Ipv4Net) -> bool {
    left.contains(&right.network()) || right.contains(&left.network())
}

fn scoped_physical_default(family: &str, route: &PhysicalRoute, scope: &str) -> RouteAction {
    RouteAction {
        family: family.to_owned(),
        destination: if family == "IPv4" {
            Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0)
                .expect("IPv4 default is valid")
                .into()
        } else {
            IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).expect("IPv6 default is valid")
        },
        gateway: route.gateway,
        interface: route.interface.clone(),
        scope: Some(scope.to_owned()),
        purpose: "preserve physical routing for interface-bound egress sockets".to_owned(),
    }
}

fn parse_snapshot_route(destination: &str, flags: &str, ipv4: bool) -> Option<IpNet> {
    let (address, prefix) = match destination.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix.parse::<u8>().ok()?)),
        None => (destination, None),
    };
    let address = address.split_once('%').map_or(address, |(ip, _)| ip);
    if let Ok(ip) = address.parse::<IpAddr>() {
        if ip.is_ipv4() != ipv4 {
            return None;
        }
        return IpNet::new(
            ip,
            prefix.unwrap_or_else(|| {
                if flags.contains('H') {
                    if ipv4 {
                        32
                    } else {
                        128
                    }
                } else if ipv4 {
                    24
                } else {
                    64
                }
            }),
        )
        .ok();
    }
    if !ipv4 {
        return None;
    }
    let components: Vec<_> = address.split('.').collect();
    if components.is_empty()
        || components.len() >= 4
        || components.iter().any(|part| part.parse::<u8>().is_err())
    {
        return None;
    }
    let mut octets = [0_u8; 4];
    for (slot, value) in octets.iter_mut().zip(components.iter()) {
        *slot = value.parse().ok()?;
    }
    IpNet::new(
        IpAddr::V4(octets.into()),
        prefix.unwrap_or((components.len() * 8) as u8),
    )
    .ok()
}

/// Build a plan from the machine's current routing and resolver state without changing it.
#[cfg(target_os = "macos")]
pub fn snapshot_system() -> Result<Snapshot, Error> {
    let ipv4 = route_get("-inet", "default", false)?.ok_or(Error::MissingPhysicalRoute("IPv4"))?;
    let ipv6 = route_get("-inet6", "default", true)?;
    let services = command("/usr/sbin/networksetup", &["-listnetworkserviceorder"])?;
    let network_service = service_for_interface(&services, &ipv4.interface)?;
    let configured = command(
        "/usr/sbin/networksetup",
        &["-getdnsservers", &network_service],
    )?;
    let dns_setting = parse_networksetup_dns(&configured, &network_service)?;
    let dns = command("/usr/sbin/scutil", &["--dns"])?;
    let active_dns_servers = parse_dns_servers(&dns);
    let routes_v4 = command("/usr/sbin/netstat", &["-rn", "-f", "inet"])?;
    let routes_v6 = command("/usr/sbin/netstat", &["-rn", "-f", "inet6"])?;
    let scoped_ipv4 = parse_scoped_default_route(&routes_v4, "IPv4", &ipv4.interface)?;
    let scoped_ipv6 = match &ipv6 {
        Some(route) => parse_scoped_default_route(&routes_v6, "IPv6", &route.interface)?,
        None => None,
    };
    let mut preexisting_specific_routes = parse_specific_routes(&routes_v4, "IPv4");
    preexisting_specific_routes.extend(parse_specific_routes(&routes_v6, "IPv6"));
    Ok(Snapshot {
        ipv4,
        ipv6,
        scoped_ipv4,
        scoped_ipv6,
        network_service,
        dns_setting,
        active_dns_servers,
        preexisting_specific_routes,
    })
}

fn parse_scoped_default_route(
    output: &str,
    family: &str,
    scope: &str,
) -> Result<Option<PhysicalRoute>, Error> {
    let expected_v6 = family == "IPv6";
    let mut selected = None;
    for line in output.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 4
            || fields[0] != "default"
            || !fields[2].contains('I')
            || fields[3] != scope
        {
            continue;
        }
        let gateway = fields[1].split_once('%').map_or(fields[1], |(ip, _)| ip);
        let gateway = gateway.parse::<IpAddr>().map_err(|error| {
            Error::SystemCommand(format!(
                "invalid {family} interface-scoped gateway: {error}"
            ))
        })?;
        if gateway.is_ipv6() != expected_v6 {
            return Err(Error::SystemCommand(format!(
                "invalid {family} interface-scoped gateway family"
            )));
        }
        if selected.is_some() {
            return Err(Error::SystemCommand(format!(
                "multiple interface-scoped {family} defaults for {scope}"
            )));
        }
        selected = Some(PhysicalRoute {
            gateway,
            interface: scope.to_owned(),
        });
    }
    Ok(selected)
}

#[cfg(not(target_os = "macos"))]
pub fn snapshot_system() -> Result<Snapshot, Error> {
    Err(Error::UnsupportedPlatform)
}

#[cfg(target_os = "macos")]
fn route_get(family: &str, target: &str, optional: bool) -> Result<Option<PhysicalRoute>, Error> {
    let output = std::process::Command::new("/sbin/route")
        .args(["-n", "get", family, target])
        .output()
        .map_err(|error| Error::SystemCommand(error.to_string()))?;
    if !output.status.success() {
        let message = format!(
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let lower = message.to_ascii_lowercase();
        if optional
            && (lower.contains("not in table")
                || lower.contains("not found")
                || lower.contains("network is unreachable"))
        {
            return Ok(None);
        }
        return Err(Error::SystemCommand(format!(
            "default route lookup failed: {}",
            message.trim()
        )));
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|error| Error::SystemCommand(error.to_string()))?;
    if optional && text.trim().is_empty() {
        return Ok(None);
    }
    let ipv6 = family == "-inet6";
    Ok(Some(parse_route_get(&text, ipv6)?))
}

#[cfg(target_os = "macos")]
fn command(program: &str, args: &[&str]) -> Result<String, Error> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|error| Error::SystemCommand(error.to_string()))?;
    if !output.status.success() {
        return Err(Error::SystemCommand(format!(
            "{} {:?} exited {}",
            program, args, output.status
        )));
    }
    String::from_utf8(output.stdout).map_err(|error| Error::SystemCommand(error.to_string()))
}

#[cfg(target_os = "macos")]
fn parse_route_get(output: &str, ipv6: bool) -> Result<PhysicalRoute, Error> {
    let gateway = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("gateway:").map(str::trim));
    let interface = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:").map(str::trim));
    let (Some(gateway), Some(interface)) = (gateway, interface) else {
        return Err(Error::SystemCommand(
            "default route output lacked gateway or interface".to_owned(),
        ));
    };
    let gateway = gateway
        .split_once('%')
        .map_or(gateway, |(address, _)| address);
    let gateway: IpAddr = gateway
        .parse()
        .map_err(|error: std::net::AddrParseError| Error::SystemCommand(error.to_string()))?;
    if gateway.is_ipv6() != ipv6 || interface.is_empty() {
        return Err(Error::SystemCommand(
            "default route family or interface was invalid".to_owned(),
        ));
    }
    Ok(PhysicalRoute {
        gateway,
        interface: interface.to_owned(),
    })
}

fn parse_dns_servers(output: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for line in output.lines() {
        let Some(value) = line.trim().strip_prefix("nameserver[") else {
            continue;
        };
        let Some((_, value)) = value.split_once(']') else {
            continue;
        };
        let Some(address) = value.trim().strip_prefix(':') else {
            continue;
        };
        let Ok(address) = address.trim().parse::<IpAddr>() else {
            continue;
        };
        if address.is_unspecified()
            || address.is_multicast()
            || address.is_loopback()
            || servers.contains(&address)
        {
            continue;
        }
        servers.push(address);
        if servers.len() == MAX_CAPTURED_DNS_SERVERS {
            break;
        }
    }
    servers
}

#[cfg(target_os = "macos")]
fn parse_specific_routes(output: &str, family: &str) -> Vec<String> {
    let mut in_table = false;
    let mut routes = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line == "Internet:" || line == "Internet6:" {
            in_table = true;
            continue;
        }
        if line.starts_with("Routing tables") || line.is_empty() || line.starts_with("Destination ")
        {
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        if in_table && fields.len() >= 4 && fields[0] != "default" {
            routes.push(format!("{family} {line}"));
        }
    }
    routes
}

#[cfg(any(test, target_os = "macos"))]
fn service_for_interface(output: &str, interface: &str) -> Result<String, Error> {
    let mut service = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some((index, name)) = trimmed
            .strip_prefix('(')
            .and_then(|line| line.split_once(')'))
        {
            // Service records are `(N) Name`; the following hardware record is
            // `(Hardware Port: ..., Device: ...)` and must not clear the current name.
            if index.parse::<u32>().is_ok() && !name.trim().is_empty() {
                service = Some(name.trim().to_owned());
            }
        }
        // A substring match for en1 also matches en10 and can change DNS on
        // the wrong service. Only accept the device field of a hardware row.
        if trimmed.strip_prefix("(Hardware Port:")
            .and_then(|row| row.strip_suffix(')'))
            .and_then(|row| row.rsplit_once("Device:"))
            .is_some_and(|(_, device)| device.trim() == interface)
        {
            return service
                .ok_or_else(|| Error::SystemCommand("network service name missing".to_owned()));
        }
    }
    Err(Error::SystemCommand(format!(
        "no network service found for {interface}"
    )))
}

#[cfg(target_os = "macos")]
pub(crate) fn parse_networksetup_dns(output: &str, service: &str) -> Result<DnsSetting, Error> {
    let output = output.trim();
    if output == format!("There aren't any DNS Servers set on {service}.") {
        return Ok(DnsSetting::Dynamic);
    }
    let mut addresses = Vec::new();
    for line in output.lines() {
        let address = line.trim().parse::<IpAddr>().map_err(|_| {
            Error::SystemCommand("could not distinguish DHCP DNS from configured DNS".to_owned())
        })?;
        if address.is_unspecified() || address.is_multicast() {
            return Err(Error::SystemCommand(
                "configured DNS address was invalid".to_owned(),
            ));
        }
        addresses.push(address);
    }
    if addresses.is_empty() {
        return Err(Error::SystemCommand(
            "networksetup returned an empty DNS setting".to_owned(),
        ));
    }
    Ok(DnsSetting::Static(addresses))
}

/// Run the packet bridge on a TUN device. This function never edits routes or DNS settings.
/// The caller must install a reviewed route plan and own its teardown before calling it.
pub async fn bridge_device<D>(
    device: D,
    config: &Config,
    shutdown: CancellationToken,
) -> Result<usize, Error>
where
    D: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    config.validate()?;
    use tun2proxy::ArgProxy;
    let proxy = ArgProxy::try_from(format!("socks5://{}", config.socks_addr).as_str())
        .map_err(|_| Error::InvalidSocksAddress)?;
    let args = bridge_args(config, proxy);
    tun2proxy::run(device, config.mtu, args, shutdown)
        .await
        .map_err(|_| Error::Bridge)
}

fn bridge_args(config: &Config, proxy: tun2proxy::ArgProxy) -> tun2proxy::Args {
    use tun2proxy::{ArgDns, Args};
    Args {
        proxy,
        setup: false,
        dns: if config.virtual_dns {
            ArgDns::Virtual
        } else {
            ArgDns::OverTcp
        },
        dns_addr: config.dns_resolver,
        ipv6_enabled: config.ipv6_enabled,
        mtu: config.mtu,
        max_sessions: MAX_CONCURRENT_SESSIONS,
        virtual_dns_pool: VIRTUAL_DNS_POOL_CIDR
            .parse()
            .expect("fixed virtual DNS pool"),
        daemonize: false,
        // Over-capacity flows must be rejected individually; they must not terminate the
        // whole bridge (which would strand the helper-owned route transaction).
        exit_on_fatal_error: false,
        ..Args::default()
    }
}

/// Create an unconfigured macOS utun and run the packet bridge. Route installation remains
/// external and must be based on a current [`RoutePlan`].
#[cfg(target_os = "macos")]
pub async fn create_and_bridge(
    config: &Config,
    shutdown: CancellationToken,
) -> Result<usize, Error> {
    config.validate()?;
    let mut tun_config = tun::Configuration::default();
    tun_config
        .layer(tun::Layer::L3)
        .address(TUN_ADDRESS)
        .destination(TUN_PEER)
        .netmask(TUN_NETMASK)
        .mtu(config.mtu)
        .up()
        .platform_config(|platform| {
            platform.packet_information(false);
            platform.enable_routing(false);
        });
    let device = tun::create_as_async(&tun_config).map_err(|_| Error::Bridge)?;
    bridge_device(device, config, shutdown).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config {
            socks_addr: "127.0.0.1:1080".parse().unwrap(),
            dns_resolver: "1.1.1.1".parse().unwrap(),
            ingress_peers: vec!["198.51.100.67".parse().unwrap()],
            direct_routes: Vec::new(),
            virtual_dns: false,
            ipv6_enabled: true,
            mtu: DEFAULT_MTU,
        }
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            ipv4: PhysicalRoute {
                gateway: "192.0.2.1".parse().unwrap(),
                interface: "en0".to_owned(),
            },
            ipv6: Some(PhysicalRoute {
                gateway: "fe80::1".parse().unwrap(),
                interface: "en0".to_owned(),
            }),
            scoped_ipv4: None,
            scoped_ipv6: None,
            network_service: "Wi-Fi".to_owned(),
            dns_setting: DnsSetting::Dynamic,
            active_dns_servers: vec!["192.0.2.53".parse().unwrap()],
            preexisting_specific_routes: vec!["IPv4 192.168.0.0/16 link#4 UCS en0".to_owned()],
        }
    }

    #[test]
    fn route_approval_ignores_neighbor_churn_but_rejects_gateway_or_dns_changes() {
        let initial = RoutePlan::create(&config(), &snapshot()).unwrap();
        let mut changed = initial.clone();
        changed
            .preexisting_specific_routes
            .push("volatile ARP expiry changed".into());
        assert_eq!(initial.digest().unwrap(), changed.digest().unwrap());
        changed.physical_ipv4.gateway = "192.0.2.2".parse().unwrap();
        assert_ne!(initial.digest().unwrap(), changed.digest().unwrap());
        changed = initial.clone();
        changed.dns_setting = DnsSetting::Static(vec!["9.9.9.9".parse().unwrap()]);
        assert_ne!(initial.digest().unwrap(), changed.digest().unwrap());
    }

    #[test]
    fn plan_keeps_ingress_peer_physical_and_captures_both_default_families() {
        let plan = RoutePlan::create(&config(), &snapshot()).unwrap();
        assert_eq!(plan.bypass_routes.len(), 1);
        assert_eq!(
            plan.bypass_routes[0].destination.to_string(),
            "198.51.100.67/32"
        );
        assert_eq!(plan.bypass_routes[0].gateway.to_string(), "192.0.2.1");
        assert_eq!(plan.bypass_routes[0].interface, "en0");
        assert_eq!(plan.default_routes.len(), 2);
        assert_eq!(plan.preexisting_specific_routes.len(), 1);
        assert!(plan.dns_behavior.contains("1.1.1.1"));
        assert!(!plan.credentials_forwarded_to_helper);
        assert_eq!(
            plan.dns_before,
            vec!["192.0.2.53".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn virtual_dns_plan_keeps_physical_interface_defaults_scoped() {
        let mut config = config();
        config.virtual_dns = true;
        let plan = RoutePlan::create(&config, &snapshot()).unwrap();
        let scoped: Vec<_> = plan
            .bypass_routes
            .iter()
            .filter(|route| route.scope.is_some())
            .collect();
        assert_eq!(scoped.len(), 2);
        assert!(scoped
            .iter()
            .all(|route| route.scope.as_deref() == Some("en0")));
        assert!(scoped
            .iter()
            .any(|route| route.destination == "0.0.0.0/0".parse().unwrap()));
        assert!(scoped
            .iter()
            .any(|route| route.destination == "::/0".parse().unwrap()));

        let mut no_ipv6 = snapshot();
        no_ipv6.ipv6 = None;
        let mut ipv4_only = config;
        ipv4_only.ipv6_enabled = false;
        let plan = RoutePlan::create(&ipv4_only, &no_ipv6).unwrap();
        assert_eq!(
            plan.bypass_routes
                .iter()
                .filter(|route| route.scope.is_some())
                .count(),
            1
        );
    }

    #[test]
    fn plan_rejects_ipv6_capture_without_physical_ipv6_route() {
        let mut physical = snapshot();
        physical.ipv6 = None;
        let plan = RoutePlan::create(&config(), &physical).unwrap();
        assert!(plan
            .default_routes
            .iter()
            .any(|route| route.family == "IPv6"));
        let mut value = config();
        value.ingress_peers = vec!["2001:db8::42".parse().unwrap()];
        assert!(matches!(
            RoutePlan::create(&value, &physical),
            Err(Error::MissingPhysicalRoute("IPv6 ingress peer"))
        ));
    }

    #[test]
    fn plan_uses_the_physical_gateway_for_explicit_ipv4_and_ipv6_rules() {
        let mut value = config();
        value.direct_routes = vec![
            "10.20.0.0/16".parse().unwrap(),
            "2001:db8:42::/48".parse().unwrap(),
        ];
        let plan = RoutePlan::create(&value, &snapshot()).unwrap();
        assert_eq!(plan.direct_routes.len(), 2);
        assert_eq!(
            plan.direct_routes[0].destination.to_string(),
            "10.20.0.0/16"
        );
        assert_eq!(plan.direct_routes[0].gateway.to_string(), "192.0.2.1");
        assert_eq!(plan.direct_routes[0].interface, "en0");
        assert_eq!(plan.direct_routes[1].gateway.to_string(), "fe80::1");
        assert_ne!(
            plan.digest().unwrap(),
            RoutePlan::create(&config(), &snapshot())
                .unwrap()
                .digest()
                .unwrap()
        );
    }

    #[test]
    fn direct_route_validation_rejects_defaults_and_non_unicast_destinations() {
        let mut value = config();
        value.direct_routes = vec!["0.0.0.0/0".parse().unwrap()];
        assert!(matches!(
            value.validate(),
            Err(Error::DefaultBypassNotAllowed)
        ));
        value.direct_routes = vec!["224.0.0.0/4".parse().unwrap()];
        assert!(matches!(value.validate(), Err(Error::InvalidDirectRoute)));
        value.direct_routes = vec!["198.18.0.2/32".parse().unwrap()];
        assert!(matches!(value.validate(), Err(Error::InvalidDirectRoute)));
    }

    #[test]
    fn virtual_dns_pool_is_disjoint_and_cidr_rules_cannot_overlap_it() {
        let mut value = config();
        value.direct_routes = vec!["198.19.8.0/24".parse().unwrap()];
        assert!(
            value.validate().is_ok(),
            "CIDR-only routing may use this range"
        );
        value.virtual_dns = true;
        assert!(matches!(value.validate(), Err(Error::InvalidDirectRoute)));
        value.direct_routes.clear();
        assert!(value.validate().is_ok());
        let args = bridge_args(
            &value,
            tun2proxy::ArgProxy::try_from("socks5://127.0.0.1:1080").unwrap(),
        );
        assert_eq!(args.virtual_dns_pool.to_string(), VIRTUAL_DNS_POOL_CIDR);
    }

    #[test]
    fn virtual_dns_plan_rejects_preexisting_route_over_the_synthetic_pool() {
        let mut value = config();
        value.virtual_dns = true;
        let mut physical = snapshot();
        physical.preexisting_specific_routes = vec!["IPv4 198.19.8/24 link#4 UCS en0".to_owned()];
        assert!(matches!(
            RoutePlan::create(&value, &physical),
            Err(Error::VirtualDnsRouteConflict)
        ));
    }

    #[test]
    fn direct_cidr_refuses_an_existing_more_specific_utun_route() {
        let mut value = config();
        value.direct_routes = vec!["192.0.0.0/8".parse().unwrap()];
        let mut physical = snapshot();
        physical.preexisting_specific_routes = vec!["IPv4 192.168.0.0/16 link#4 UCS utun5".into()];
        assert!(matches!(
            RoutePlan::create(&value, &physical),
            Err(Error::DirectRouteConflict(route)) if route.to_string() == "192.0.0.0/8"
        ));
    }

    #[test]
    fn mac_network_service_parser_ignores_parenthesized_hardware_rows() {
        let output = "An asterisk denotes a disabled service.\n(1) Ethernet Service\n(Hardware Port: Ethernet, Device: en0)\n(2) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en1)\n";
        assert_eq!(
            service_for_interface(output, "en0").unwrap(),
            "Ethernet Service"
        );
        assert_eq!(service_for_interface(output, "en1").unwrap(), "Wi-Fi");
    }

    #[test]
    fn service_lookup_requires_exact_device_name() {
        let output = "(1) USB\n(Hardware Port: Dock, Device: en10)\n(2) Wi-Fi\n(Hardware Port: Wireless, Device: en1)\n";
        assert_eq!(service_for_interface(output, "en1").unwrap(), "Wi-Fi");
        assert_eq!(service_for_interface(output, "en10").unwrap(), "USB");
        assert!(service_for_interface(output, "en").is_err());
    }

    #[test]
    fn scutil_dns_parser_accepts_spacing_deduplicates_and_caps_resolvers() {
        let fixture = "\
DNS configuration\n\
resolver #1\n\
  nameserver[0] : 192.168.100.1\n\
  nameserver[1]: 1.1.1.1\n\
resolver #2\n\
  nameserver[0] : 192.168.100.1\n\
  nameserver[1] : 8.8.8.8\n\
  nameserver[2]: 9.9.9.9\n\
  nameserver[3] : 203.0.113.53\n\
  nameserver[4] : 192.0.2.53\n\
  nameserver[5] : 127.0.0.1\n\
  nameserver[6] : not-an-address\n";
        assert_eq!(
            parse_dns_servers(fixture),
            vec![
                "192.168.100.1".parse::<IpAddr>().unwrap(),
                "1.1.1.1".parse().unwrap(),
                "8.8.8.8".parse().unwrap(),
                "9.9.9.9".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn helper_requires_loopback_socks_explicit_dns_and_physical_peer() {
        let mut value = config();
        value.socks_addr = "0.0.0.0:1080".parse().unwrap();
        assert!(matches!(value.validate(), Err(Error::InvalidSocksAddress)));
        let mut value = config();
        value.ingress_peers.clear();
        assert!(matches!(value.validate(), Err(Error::MissingIngressPeer)));
        let mut value = config();
        value.ingress_peers = vec!["0.0.0.0".parse().unwrap()];
        assert!(matches!(value.validate(), Err(Error::InvalidIngressPeer)));
    }

    #[test]
    fn bridge_rejects_excess_sessions_without_terminating_the_bridge() {
        let config = Config {
            socks_addr: SocketAddr::from(([127, 0, 0, 1], 1080)),
            dns_resolver: "1.1.1.1".parse().unwrap(),
            ingress_peers: vec!["198.51.100.67".parse().unwrap()],
            direct_routes: Vec::new(),
            virtual_dns: false,
            ipv6_enabled: true,
            mtu: 1400,
        };
        let proxy = tun2proxy::ArgProxy::try_from("socks5://127.0.0.1:1080").unwrap();
        let args = bridge_args(&config, proxy);
        assert_eq!(args.max_sessions, MAX_CONCURRENT_SESSIONS);
        assert!(args.max_sessions >= 1_000);
        assert_eq!(args.max_sessions, 1_200);
        assert!(!args.exit_on_fatal_error);
        assert!(matches!(args.dns, tun2proxy::ArgDns::OverTcp));
        assert_eq!(
            RoutePlan::create(&config, &snapshot())
                .unwrap()
                .max_concurrent_sessions,
            args.max_sessions
        );
    }

    #[test]
    fn ipv6_disabled_plan_spells_out_physical_bypass_risk() {
        let mut value = config();
        value.ipv6_enabled = false;
        let plan = RoutePlan::create(&value, &snapshot()).unwrap();
        assert_eq!(plan.default_routes.len(), 1);
        assert!(plan.ipv6_behavior.contains("physical IPv6 bypass"));
    }
}
