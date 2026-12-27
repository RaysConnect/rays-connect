use bytes::{BufMut, BytesMut};

#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct TunnelHeader {
    pub version: u8,
    pub flags: u8,
    pub stream_id: u16,
    pub seq: u32,
    pub ack: u32,
    pub window: u32,
    pub timestamp: u64,
}

impl TunnelHeader {
    pub fn serialize(&self, buf: &mut BytesMut) {
        buf.put_u8(self.version);
        buf.put_u8(self.flags);
        buf.put_u16(self.stream_id);
        buf.put_u32(self.seq);
        buf.put_u32(self.ack);
        buf.put_u32(self.window);
        buf.put_u64(self.timestamp);
    }
}

pub fn build_packet(header: TunnelHeader, payload: &[u8]) -> BytesMut {
    let mut buf = BytesMut::with_capacity(8 + 24 + payload.len());

    header.serialize(&mut buf);

    buf.extend_from_slice(payload);

    buf
}
