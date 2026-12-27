# Rays Android patch of tun2proxy 0.8.3

The default `standalone` feature retains the upstream binaries and timestamp format.
Rays builds this library with default features disabled. Embedded builds omit the
standalone daemon and calendar dependencies, use a reproducible build label and
record Unix seconds in the optional dump callback. Messages with interior NULs
are discarded before crossing the callback boundary.

Source: crates.io tun2proxy 0.8.3 (MIT; LICENSE retained). Only source and build inputs are vendored.

`src/dns.rs`: synthetic responses honor the requested DNS class and address record type. An IPv4 pool returns an empty successful response for AAAA and HTTPS queries, allowing resolvers to use their A answer rather than receiving a mismatched record. Responses preserve the question and clear request-supplied answer/authority/additional sections. Regression tests encode and decode A, AAAA and HTTPS packets.

The Android bridge, native helpers, plugin and Tauri workspace use this shared
copy. Run `cargo test --manifest-path crates/rays-android-vpn/vendor/tun2proxy/Cargo.toml --lib --locked --no-default-features`
to check the embedded configuration.

`src/virtual_dns.rs`: keep synthetic IP-to-name mappings stable throughout the VPN worker lifetime. The original 60-second eviction lost names still cached by applications. A hard 16,384-name bound prevents unbounded memory use; existing mappings continue working at capacity, while new names are rejected rather than reassigned to cached IPs. A capacity regression verifies original mappings remain intact.
