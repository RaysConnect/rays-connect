/// Strip IPv4 header when present; return ICMP payload slice.
pub fn extract_icmp_payload(buf: &[u8], size: usize) -> Option<&[u8]> {
    if size == 0 || buf.len() < size {
        return None;
    }

    let first = buf[0];
    let version = first >> 4;

    if version == 4 && size >= 20 {
        let ip_header_len = ((first & 0x0f) as usize) * 4;
        if size <= ip_header_len {
            return None;
        }
        Some(&buf[ip_header_len..size])
    } else {
        Some(&buf[..size])
    }
}
