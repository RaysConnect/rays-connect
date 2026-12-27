use serde::Serialize;
#[derive(Clone, Serialize)]
pub struct Capability {
    pub id: &'static str,
    pub state: &'static str,
    pub streams: bool,
    pub datagrams: bool,
    pub ingress: &'static str,
    pub reason: &'static str,
}
pub fn catalog() -> Vec<Capability> {
    let mut v = vec![
        Capability {
            id: "websocket",
            state: "implemented",
            streams: true,
            datagrams: false,
            ingress: "http",
            reason: "Noise-protected Rays stream carrier; qualification pending",
        },
        Capability {
            id: "https_polling",
            state: "implemented",
            streams: true,
            datagrams: false,
            ingress: "http",
            reason: "bounded POST and long-poll fallback; qualification pending",
        },
        Capability {
            id: "native_tls",
            state: "implemented",
            streams: true,
            datagrams: false,
            ingress: "tcp",
            reason: "TLS 1.3 ALPN rays/1 with pinned certificates and bounded framed records",
        },
        Capability {
            id: "native_quic",
            state: "implemented",
            streams: true,
            datagrams: false,
            ingress: "relay",
            reason: "pinned TLS QUIC carrier with bounded reliable streams; datagrams unsupported",
        },
    ];
    for (id, ingress, reason) in [
        ("tcp", "tcp", "Direct Noise records over TCP"),
        (
            "smtp",
            "tcp",
            "SMTP greeting and X-RAYS upgrade on a dedicated TCP port",
        ),
        (
            "direct_tls",
            "tcp",
            "Pinned TLS with TLS 1.2 or 1.3 negotiation",
        ),
        ("tls2", "tcp", "Pinned TLS 1.2"),
        ("tls3", "tcp", "Pinned TLS 1.3"),
        ("http", "http", "Direct HTTP/1.1 polling"),
        ("http2", "http", "Direct cleartext HTTP/2 polling"),
        (
            "http2_connect",
            "tcp",
            "HTTP/2 CONNECT on pinned TLS 1.3 to a fixed Rays service",
        ),
        (
            "http3",
            "udp",
            "Pinned HTTP/3 streaming request and response",
        ),
        ("direct_quic", "udp", "Pinned QUIC with Rays ALPN"),
    ] {
        v.push(Capability {
            id,
            state: "implemented",
            streams: true,
            datagrams: false,
            ingress,
            reason,
        });
    }
    for (id, udp, ingress) in [
        ("xhttp_packet_up", false, "http"),
        ("hysteria2", true, "relay"),
        ("tuic_v5", true, "relay"),
        ("anytls_v2", false, "relay"),
        ("shadowsocks_2022", true, "relay"),
        ("shadowtls_v3", false, "relay"),
        ("masque", true, "relay"),
        ("wireguard", true, "node_link"),
        ("reality", false, "relay"),
        ("trusttunnel", true, "relay"),
        ("webtransport", true, "relay"),
        ("webrtc", true, "turn"),
        ("dnstt", false, "dns"),
        ("amneziawg_3_1", true, "relay"),
    ] {
        v.push(Capability {
            id,
            state: "planned",
            streams: id != "wireguard",
            datagrams: udp,
            ingress,
            reason: "adapter not yet implemented; excluded from selection",
        });
    }
    v
}
#[cfg(test)]
mod tests {
    #[test]
    fn unimplemented_protocols_cannot_claim_available() {
        let c = super::catalog();
        assert_eq!(c.iter().filter(|c| c.state == "implemented").count(), 14);
        let quic = c.iter().find(|c| c.id == "native_quic").unwrap();
        assert_eq!(quic.state, "implemented");
        assert!(quic.streams);
        assert!(!quic.datagrams);
        let tls = c.iter().find(|c| c.id == "native_tls").unwrap();
        assert_eq!(tls.state, "implemented");
        assert!(tls.streams);
        assert!(!tls.datagrams);
        assert!(c
            .iter()
            .any(|c| c.id == "hysteria2" && c.state == "planned"));
    }
}
