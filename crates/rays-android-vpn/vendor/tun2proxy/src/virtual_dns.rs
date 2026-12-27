use crate::error::Result;
use std::{
    collections::HashMap,
    convert::TryInto,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use tproxy_config::IpCidr;

// Apps can keep resolved addresses for the lifetime of a connection pool,
// beyond DNS TTL. Never recycle a synthetic address while this VPN is alive.
// Bound memory by rejecting additional names at capacity, not by silently
// forgetting (or reassigning) addresses still cached by applications.
const MAX_MAPPINGS: usize = 16_384;

/// Stable, bounded synthetic address mappings for one VPN lifetime.
pub struct VirtualDns {
    trailing_dot: bool,
    ip_to_name: HashMap<IpAddr, String>,
    name_to_ip: HashMap<String, IpAddr>,
    network_addr: IpAddr,
    broadcast_addr: IpAddr,
    next_addr: IpAddr,
}

impl VirtualDns {
    pub fn new(ip_pool: IpCidr) -> Self {
        Self {
            trailing_dot: false,
            next_addr: ip_pool.first_address(),
            name_to_ip: HashMap::default(),
            network_addr: ip_pool.first_address(),
            broadcast_addr: ip_pool.last_address(),
            ip_to_name: HashMap::new(),
        }
    }

    /// Returns the DNS response to send back to the client.
    pub fn generate_query(&mut self, data: &[u8]) -> Result<(Vec<u8>, String, IpAddr)> {
        use crate::dns;
        let message = dns::parse_data_to_dns_message(data, false)?;
        let qname = dns::extract_domain_from_dns_message(&message)?;
        let ip = self.find_or_allocate_ip(qname.clone())?;
        let message = dns::build_dns_response(message, &qname, ip, 5)?;
        Ok((message.to_vec()?, qname, ip))
    }

    fn increment_ip(addr: IpAddr) -> Result<IpAddr> {
        let mut ip_bytes = match addr as IpAddr {
            IpAddr::V4(ip) => Vec::<u8>::from(ip.octets()),
            IpAddr::V6(ip) => Vec::<u8>::from(ip.octets()),
        };

        // Traverse bytes from right to left and stop when we can add one.
        for j in 0..ip_bytes.len() {
            let i = ip_bytes.len() - 1 - j;
            if ip_bytes[i] != 255 {
                // We can add 1 without carry and are done.
                ip_bytes[i] += 1;
                break;
            } else {
                // Zero this byte and carry over to the next one.
                ip_bytes[i] = 0;
            }
        }
        let addr = if addr.is_ipv4() {
            let bytes: [u8; 4] = ip_bytes.as_slice().try_into()?;
            IpAddr::V4(Ipv4Addr::from(bytes))
        } else {
            let bytes: [u8; 16] = ip_bytes.as_slice().try_into()?;
            IpAddr::V6(Ipv6Addr::from(bytes))
        };
        Ok(addr)
    }

    // Kept for the packet-loop API; mappings are now stable for this VPN run.
    pub fn touch_ip(&mut self, _addr: &IpAddr) {}

    pub fn resolve_ip(&mut self, addr: &IpAddr) -> Option<&String> {
        self.ip_to_name.get(addr)
    }

    fn find_or_allocate_ip(&mut self, name: String) -> Result<IpAddr> {
        // This function is a search and creation function.
        // Thus, it is sufficient to canonicalize the name here.
        let insert_name = if name.ends_with('.') && !self.trailing_dot {
            String::from(name.trim_end_matches('.'))
        } else {
            name
        };

        // Return the IP if it is stored inside our LRU cache.
        if let Some(ip) = self.name_to_ip.get(&insert_name) {
            let ip = *ip;
            self.touch_ip(&ip);
            return Ok(ip);
        }

        if self.ip_to_name.len() >= MAX_MAPPINGS {
            return Err("Virtual DNS mapping capacity reached".into());
        }
        let started_at = self.next_addr;

        loop {
            if let std::collections::hash_map::Entry::Vacant(vacant) = self.ip_to_name.entry(self.next_addr) {
                vacant.insert(insert_name.clone());
                self.name_to_ip.insert(insert_name, self.next_addr);
                return Ok(self.next_addr);
            }
            self.next_addr = Self::increment_ip(self.next_addr)?;
            if self.next_addr == self.broadcast_addr {
                // Wrap around.
                self.next_addr = self.network_addr;
            }
            if self.next_addr == started_at {
                return Err("Virtual IP space for DNS exhausted".into());
            }
        }
    }
}

#[cfg(test)]
mod mapping_tests {
    use super::*;

    #[test]
    fn cached_addresses_remain_bound_to_the_same_name_at_capacity() {
        let mut dns = VirtualDns::new("198.18.0.0/15".parse().unwrap());
        let original = dns.find_or_allocate_ip("cached.instagram.com".into()).unwrap();
        for index in 1..MAX_MAPPINGS {
            dns.find_or_allocate_ip(format!("host{index}.example.org")).unwrap();
        }
        assert!(dns.find_or_allocate_ip("overflow.example.org".into()).is_err());
        assert_eq!(dns.resolve_ip(&original).map(String::as_str), Some("cached.instagram.com"));
        assert_eq!(dns.find_or_allocate_ip("cached.instagram.com".into()).unwrap(), original);
        assert_eq!(dns.ip_to_name.len(), MAX_MAPPINGS);
    }
}
