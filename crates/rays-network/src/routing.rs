//! Explicit client-side destination bypass rules.
//!
//! With an empty rule list, every SOCKS destination continues through the
//! authenticated tunnel. Domain rules apply only to domain names supplied in a
//! SOCKS request. IP and CIDR rules apply to literal IP destinations; the
//! client does not resolve otherwise-tunneled hostnames locally to test them.

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_BYPASS_RULES: usize = 256;

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoutingRules {
    #[serde(default)]
    pub bypass: Vec<BypassRule>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BypassRule {
    Ip { address: IpAddr },
    Cidr { network: IpAddr, prefix: u8 },
    DomainExact { domain: String },
    DomainSuffix { domain: String },
}

impl RoutingRules {
    /// Parse and validate a local client routing configuration, capped at 128
    /// KiB before deserialization.
    pub fn parse_json(text: &str) -> Result<Self> {
        ensure!(text.len() <= 128 * 1024, "routing rules are too large");
        let rules: Self = serde_json::from_str(text)?;
        rules.validate()?;
        Ok(rules)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.bypass.len() <= MAX_BYPASS_RULES,
            "too many direct-route rules"
        );
        for rule in &self.bypass {
            match rule {
                BypassRule::Ip { .. } => {}
                BypassRule::Cidr { network, prefix } => match network {
                    IpAddr::V4(address) => {
                        ensure!(*prefix <= 32, "invalid IPv4 prefix length");
                        ensure!(
                            mask_v4(*address, *prefix) == *address,
                            "CIDR network has host bits set"
                        );
                    }
                    IpAddr::V6(address) => {
                        ensure!(*prefix <= 128, "invalid IPv6 prefix length");
                        ensure!(
                            mask_v6(*address, *prefix) == *address,
                            "CIDR network has host bits set"
                        );
                    }
                },
                BypassRule::DomainExact { domain } => {
                    ensure!(
                        canonical_route_domain(domain, false).is_some(),
                        "domain rules must use lowercase ASCII DNS names without a trailing dot"
                    );
                }
                BypassRule::DomainSuffix { domain } => {
                    ensure!(
                        canonical_route_domain(domain, true).is_some(),
                        "domain rules must use lowercase ASCII DNS names without a trailing dot"
                    );
                }
            }
        }
        Ok(())
    }

    /// Returns whether the request's literal IP or SOCKS hostname matches an
    /// explicitly configured bypass rule.
    pub fn matches_host(&self, host: &str) -> bool {
        if let Ok(address) = host.parse::<IpAddr>() {
            return self.bypass.iter().any(|rule| match rule {
                BypassRule::Ip { address: allowed } => *allowed == address,
                BypassRule::Cidr { network, prefix } => contains(*network, *prefix, address),
                _ => false,
            });
        }
        let Some(host) = canonical_domain(host) else {
            return false;
        };
        self.bypass.iter().any(|rule| match rule {
            BypassRule::DomainExact { domain } => host == *domain,
            BypassRule::DomainSuffix { domain } => canonical_route_domain(domain, true)
                .is_some_and(|domain| {
                    host == domain
                        || host
                            .strip_suffix(&domain)
                            .is_some_and(|prefix| prefix.ends_with('.'))
                }),
            _ => false,
        })
    }
}

/// A leading dot is a common suffix-rule shorthand (.ir means ir and all
/// subdomains). Normalize it at the matching boundary; stored rules remain
/// compatible with callers that preserve the user's shorthand.
fn canonical_route_domain(domain: &str, suffix: bool) -> Option<String> {
    let domain = if suffix {
        domain.strip_prefix('.').unwrap_or(domain)
    } else {
        domain
    };
    canonical_domain(domain).filter(|canonical| canonical == domain)
}

fn canonical_domain(domain: &str) -> Option<String> {
    let domain = domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 || domain.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !domain.is_ascii() {
        return None;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    Some(domain)
}

fn contains(network: IpAddr, prefix: u8, address: IpAddr) -> bool {
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) if prefix <= 32 => {
            mask_v4(address, prefix) == network
        }
        (IpAddr::V6(network), IpAddr::V6(address)) if prefix <= 128 => {
            mask_v6(address, prefix) == network
        }
        _ => false,
    }
}

fn mask_v4(address: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ipv4Addr::from(u32::from(address) & mask)
}

fn mask_v6(address: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    Ipv6Addr::from(u128::from(address) & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_literal_ip_and_v4_v6_cidrs() {
        let rules = RoutingRules {
            bypass: vec![
                BypassRule::Ip {
                    address: "192.0.2.7".parse().unwrap(),
                },
                BypassRule::Cidr {
                    network: "10.20.0.0".parse().unwrap(),
                    prefix: 16,
                },
                BypassRule::Cidr {
                    network: "2001:db8:abcd::".parse().unwrap(),
                    prefix: 48,
                },
            ],
        };
        rules.validate().unwrap();
        assert!(rules.matches_host("192.0.2.7"));
        assert!(!rules.matches_host("192.0.2.8"));
        assert!(rules.matches_host("10.20.9.1"));
        assert!(!rules.matches_host("10.21.0.1"));
        assert!(rules.matches_host("2001:db8:abcd:1::5"));
        assert!(!rules.matches_host("2001:db8:abce::5"));
    }

    #[test]
    fn domain_matching_is_exact_or_label_bounded_suffix() {
        let rules = RoutingRules {
            bypass: vec![
                BypassRule::DomainExact {
                    domain: "example.org".into(),
                },
                BypassRule::DomainSuffix {
                    domain: "bypass.test".into(),
                },
            ],
        };
        rules.validate().unwrap();
        assert!(rules.matches_host("EXAMPLE.ORG"));
        assert!(!rules.matches_host("www.example.org"));
        assert!(rules.matches_host("bypass.test"));
        assert!(rules.matches_host("a.bypass.test"));
        assert!(!rules.matches_host("notbypass.test"));
        assert!(!rules.matches_host("bypass.test.attacker"));
    }

    #[test]
    fn leading_dot_suffix_is_generic_and_label_bounded() {
        let rules = RoutingRules {
            bypass: vec![
                BypassRule::DomainSuffix {
                    domain: ".ir".into(),
                },
                BypassRule::DomainSuffix {
                    domain: ".cn".into(),
                },
                BypassRule::DomainSuffix {
                    domain: ".example.com".into(),
                },
            ],
        };
        rules.validate().unwrap();
        assert!(rules.matches_host("ir"));
        assert!(rules.matches_host("example.ir"));
        assert!(rules.matches_host("a.example.ir"));
        assert!(!rules.matches_host("exampleir"));
        assert!(!rules.matches_host("example.ir.attacker"));
        assert!(rules.matches_host("example.cn"));
        assert!(rules.matches_host("a.example.cn"));
        assert!(!rules.matches_host("examplecn"));
        assert!(!rules.matches_host("example.cn.attacker"));
        assert!(rules.matches_host("example.com"));
        assert!(rules.matches_host("a.example.com"));
        assert!(!rules.matches_host("notexample.com"));
        assert!(!RoutingRules::default().matches_host("example.ir"));
        assert!(RoutingRules {
            bypass: vec![BypassRule::DomainSuffix {
                domain: "..ir".into(),
            }],
        }
        .validate()
        .is_err());
    }

    #[test]
    fn rules_reject_ambiguous_or_unbounded_inputs() {
        assert!(RoutingRules {
            bypass: vec![BypassRule::DomainExact {
                domain: "*.example.org".into(),
            }],
        }
        .validate()
        .is_err());
        assert!(RoutingRules {
            bypass: vec![BypassRule::Cidr {
                network: "10.20.1.1".parse().unwrap(),
                prefix: 16,
            }],
        }
        .validate()
        .is_err());
        assert!(RoutingRules {
            bypass: (0..=MAX_BYPASS_RULES)
                .map(|_| BypassRule::Ip {
                    address: "127.0.0.1".parse().unwrap(),
                })
                .collect(),
        }
        .validate()
        .is_err());
    }

    #[test]
    fn rules_round_trip_as_local_client_configuration() {
        let rules = RoutingRules {
            bypass: vec![BypassRule::DomainSuffix {
                domain: "corp.example".into(),
            }],
        };
        let text = serde_json::to_string(&rules).unwrap();
        assert_eq!(RoutingRules::parse_json(&text).unwrap(), rules);
    }

    #[test]
    fn parser_bounds_json_before_deserializing() {
        assert!(RoutingRules::parse_json(&" ".repeat(128 * 1024 + 1)).is_err());
    }
}
