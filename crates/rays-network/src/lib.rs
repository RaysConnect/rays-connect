//! Rays' transport-independent engine. Production qualification is tracked separately.
mod accept;
mod adaptive;
mod buffer_budget;
pub mod carrier;
pub mod catalog;
mod channel;
pub mod client;
pub mod crypto;
pub mod diagnostics;
mod dns;
pub mod egress;
pub mod enrollment;
pub mod health;
mod http2_connect;
mod http3;
pub mod ingress_dns;
#[cfg(any(target_os = "macos", target_os = "linux", windows))]
pub mod mac_egress;
mod multiplex;
pub mod policy;
pub mod profile;
pub mod quic;
pub mod registry;
pub mod relay;
pub mod routing;
pub mod server;
pub mod storage;
pub mod tls;
pub mod wire;
pub use client::{
    run_socks, run_socks_with_routing, start, start_with_checkpoint_and_routing,
    start_with_routing, ClientStatus,
};
pub use profile::{Endpoint, PolicySource, Profile, Transport};
pub use routing::{BypassRule, RoutingRules};
pub use server::{AccessControl, DeviceIdentity, Server, ServerConfig};
