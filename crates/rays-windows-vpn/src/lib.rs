use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// Existing Windows DNS rules remain owned by Windows or their administrator.
/// Only rules that collide with the VPN's root/transport policy or physical
/// resolver exceptions prevent setup; unrelated namespace rules can coexist.
#[derive(Clone, Debug, Deserialize)]
pub struct DnsPolicy {
    pub namespace: String,
    #[serde(default)]
    pub servers: Vec<IpAddr>,
}

pub fn validate_dns_policies(
    policies: &[DnsPolicy],
    ingress_names: &[String],
    bypass_addresses: &[IpAddr],
) -> anyhow::Result<()> {
    for policy in policies {
        let namespace = policy.namespace.trim_end_matches('.').to_ascii_lowercase();
        anyhow::ensure!(!namespace.is_empty(),
            "Another DNS policy already controls all domains. Stop the other VPN or ask your administrator to resolve the DNS policy conflict.");
        let transport_conflict = ingress_names.iter().any(|host| {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            host == namespace || (namespace.starts_with('.') &&
                (host == namespace.trim_start_matches('.') || host.ends_with(&namespace)))
        });
        anyhow::ensure!(!transport_conflict,
            "An existing DNS policy controls a Rays server hostname. Ask your administrator to resolve the DNS policy conflict.");
        anyhow::ensure!(!policy.servers.iter().any(|ip| bypass_addresses.contains(ip)),
            "An existing DNS policy uses a resolver reserved for the physical connection. Resolve this DNS policy conflict before starting VPN to keep those queries inside the tunnel.");
    }
    Ok(())
}

/// No profile, server credentials, executable paths or shell commands cross this boundary.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionConfig {
    pub control: SocketAddr,
    pub token: String,
    pub session: uuid::Uuid,
    pub ingress: Vec<IpAddr>,
    pub ingress_names: Vec<String>,
    pub dns: IpAddr,
    pub ipv6_egress: bool,
    #[serde(default)]
    pub physical_interface: Option<u32>,
}

impl SessionConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.physical_interface.is_none_or(|index| (1..1 << 24).contains(&index)), "Invalid physical interface index");
        anyhow::ensure!(
            self.control.ip() == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                && self.control.port() != 0,
            "Control channel must be IPv4 loopback"
        );
        anyhow::ensure!(
            self.token.len() == 64 && self.token.bytes().all(|b| b.is_ascii_hexdigit()),
            "Invalid session token"
        );
        anyhow::ensure!(
            !self.ingress.is_empty() && self.ingress.len() <= 64,
            "Expected 1..64 ingress addresses"
        );
        anyhow::ensure!(
            self.ingress
                .iter()
                .all(|ip| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()),
            "Invalid ingress address"
        );
        anyhow::ensure!(
            self.dns.is_ipv4()
                && !self.dns.is_unspecified()
                && !self.dns.is_multicast()
                && !self.dns.is_loopback(),
            "DNS must be a unicast IPv4 resolver"
        );
        anyhow::ensure!(
            self.ingress_names.len() <= 32
                && self.ingress_names.iter().all(|name| name.len() <= 253
                    && name.contains('.')
                    && name.split('.').all(|label| !label.is_empty()
                        && label.len() <= 63
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-'))),
            "Invalid ingress DNS names"
        );
        Ok(())
    }
    pub fn adapter(&self) -> String {
        format!("Rays VPN {}", &self.session.simple().to_string()[..12])
    }
    pub fn rule(&self) -> String {
        format!("Rays Connect VPN {}", self.session)
    }
    pub fn metric(&self) -> u32 {
        10000 + (self.session.as_u128() % 40000) as u32
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnStatus {
    pub state: String,
    pub cleanup_pending: bool,
    pub socks_ready: bool,
    pub interface: Option<String>,
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unrelated_windows_delivery_dns_policy_does_not_block_vpn() {
        let policies = [DnsPolicy { namespace: "fe3cr.delivery.mp.microsoft.com".into(), servers: vec!["162.159.36.2".parse().unwrap()] }];
        assert!(validate_dns_policies(&policies, &["rays.example.net".into()], &["192.168.0.1".parse().unwrap()]).is_ok());
        assert!(validate_dns_policies(&[], &[], &[]).is_ok());
    }
    #[test]
    fn dns_policy_conflicts_do_not_weaken_tunnel_dns_or_bootstrap() {
        for namespace in [".", ".EXAMPLE.NET.", ".RAYS.EXAMPLE.NET.", "RAYS.EXAMPLE.NET."] {
            let policies = [DnsPolicy { namespace: namespace.into(), servers: vec![] }];
            assert!(validate_dns_policies(&policies, &["rays.example.net".into()], &[]).is_err(), "{namespace}");
        }
        let policies = [DnsPolicy { namespace: ".unrelated.net".into(), servers: vec!["192.168.0.1".parse().unwrap()] }];
        assert!(validate_dns_policies(&policies, &[], &["192.168.0.1".parse().unwrap()]).is_err());
        let policies = [DnsPolicy { namespace: "example.net".into(), servers: vec![] }];
        assert!(validate_dns_policies(&policies, &["rays.example.net".into()], &[]).is_ok(), "an exact name is not a suffix rule");
        let policies = [DnsPolicy { namespace: ".ample.net".into(), servers: vec![] }];
        assert!(validate_dns_policies(&policies, &["example.net".into()], &[]).is_ok());
    }
    fn config() -> SessionConfig {
        SessionConfig {
            control: "127.0.0.1:1234".parse().unwrap(),
            token: "ab".repeat(32),
            session: uuid::Uuid::new_v4(),
            ingress: vec!["203.0.113.1".parse().unwrap()],
            ingress_names: vec!["connect.example.net".into()],
            dns: "1.1.1.1".parse().unwrap(),
            ipv6_egress: false,
            physical_interface: None,
        }
    }
    #[test]
    fn helper_accepts_only_bounded_typed_network_configuration() {
        let mut c = config();
        assert!(c.validate().is_ok());
        c.control = "0.0.0.0:1234".parse().unwrap();
        assert!(c.validate().is_err());
        c = config();
        c.ingress = vec!["127.0.0.1".parse().unwrap()];
        assert!(c.validate().is_err());
        c = config();
        c.ingress = vec!["203.0.113.1".parse().unwrap(); 65];
        assert!(c.validate().is_err());
        c = config();
        c.dns = "::1".parse().unwrap();
        assert!(c.validate().is_err());
        c = config();
        c.token = "not a token".into();
        assert!(c.validate().is_err());
        c = config();
        c.ingress_names = vec!["example.net'; exit 0; #".into()];
        assert!(c.validate().is_err());
        assert!(serde_json::from_value::<SessionConfig>(
            serde_json::json!({"command":"powershell"})
        )
        .is_err());
    }
}
