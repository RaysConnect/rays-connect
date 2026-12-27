use bytes::{BufMut, BytesMut};

use crate::config::{ICMP_TUNNEL_MAGIC, ICMP_TUNNEL_REPLY, ICMP_TUNNEL_REQUEST};

use super::checksum::checksum;

pub const MARKER_REQUEST: u8 = 1;
pub const MARKER_REPLY: u8 = 2;

#[repr(C, packed)]
pub struct IcmpHeader {
    pub icmp_type: u8,
    pub code: u8,
    pub checksum: u16,
    pub identifier: u16,
    pub sequence: u16,
}

/// Prepend the tunnel header (INFR magic + direction marker) to `frame` so
/// that the combined blob can be encrypted as a single unit.
///
/// Wire format after encryption:
///   ICMP header (8 bytes) | encrypt(INFR[4] + marker[1] + frame[N])
///
/// Hiding magic + marker inside the encrypted payload means DPI systems see
/// only opaque random-looking bytes after the standard ICMP header — no static
/// fingerprint to match against.
pub fn wrap_tunnel_payload(marker: u8, frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ICMP_TUNNEL_MAGIC.len() + 1 + frame.len());
    out.extend_from_slice(&ICMP_TUNNEL_MAGIC);
    out.push(marker);
    out.extend_from_slice(frame);
    out
}

/// After decryption, validate that the blob starts with the tunnel magic and
/// extract `(marker, frame_data)`.  Returns `None` for non-tunnel packets.
pub fn validate_tunnel_payload(decrypted: &[u8]) -> Option<(u8, &[u8])> {
    if decrypted.len() < ICMP_TUNNEL_MAGIC.len() + 1 {
        return None;
    }
    if decrypted.get(0..4) != Some(&ICMP_TUNNEL_MAGIC) {
        return None;
    }
    let marker = decrypted[4];
    if marker != MARKER_REQUEST && marker != MARKER_REPLY {
        return None;
    }
    Some((marker, &decrypted[5..]))
}

/// Build a client→server ICMP echo-request packet.
/// `payload` must already be the *encrypted* blob from `wrap_tunnel_payload`.
pub fn build_echo_request(identifier: u16, sequence: u16, payload: &[u8]) -> BytesMut {
    build_packet(ICMP_TUNNEL_REQUEST, identifier, sequence, payload)
}

/// Build a server→client ICMP echo-reply packet.
///
/// `identifier` and `sequence` should mirror the values from the client's most
/// recent echo request so stateful firewalls and NAT boxes recognise this as
/// the matching reply.
///
/// `payload` must already be the *encrypted* blob from `wrap_tunnel_payload`.
pub fn build_echo_reply(identifier: u16, sequence: u16, payload: &[u8]) -> BytesMut {
    build_packet(ICMP_TUNNEL_REPLY, identifier, sequence, payload)
}

/// Build an outbound ICMP packet using the stored type (8 = request, 0 = reply).
pub fn build_icmp_outbound(
    icmp_type: u8,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
) -> BytesMut {
    if icmp_type == ICMP_TUNNEL_REPLY {
        build_echo_reply(identifier, sequence, payload)
    } else {
        build_echo_request(identifier, sequence, payload)
    }
}

fn build_packet(icmp_type: u8, identifier: u16, sequence: u16, payload: &[u8]) -> BytesMut {
    let mut buf = BytesMut::with_capacity(8 + payload.len());

    buf.put_u8(icmp_type);
    buf.put_u8(0);
    buf.put_u16(0); // checksum placeholder
    buf.put_u16(identifier);
    buf.put_u16(sequence);
    buf.extend_from_slice(payload);

    let csum = checksum(&buf);
    buf[2] = (csum >> 8) as u8;
    buf[3] = (csum & 0xff) as u8;

    buf
}

/// Parse the ICMP header and return `(icmp_type, identifier, sequence, raw_payload)`.
///
/// The raw payload is opaque — callers must decrypt it first, then call
/// `validate_tunnel_payload` to check the INFR magic and extract the marker.
///
/// Returns `None` only if the packet is too short to contain an ICMP header.
pub fn parse_icmp_packet(packet: &[u8]) -> Option<(u8, u8, u16, u16, &[u8])> {
    if packet.len() < 9 {
        // Minimum: 8-byte ICMP header + at least 1 byte of payload
        return None;
    }

    let icmp_type = packet[0];
    let identifier = u16::from_be_bytes([packet[4], packet[5]]);
    let sequence = u16::from_be_bytes([packet[6], packet[7]]);

    // Return a placeholder marker=0; the real marker is inside the encrypted payload.
    Some((icmp_type, 0, identifier, sequence, &packet[8..]))
}
