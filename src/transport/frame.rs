use bytes::{BufMut, BytesMut};

// Frame flags
pub const FRAME_FLAG_DATA: u8 = 0x01;
pub const FRAME_FLAG_ACK: u8 = 0x02;
pub const FRAME_FLAG_CONNECT: u8 = 0x04;
pub const FRAME_FLAG_CONNECTED: u8 = 0x08;
pub const FRAME_FLAG_CLOSE: u8 = 0x10;
pub const FRAME_FLAG_FIN: u8 = 0x20;
pub const FRAME_FLAG_NACK: u8 = 0x40;
/// Path-level control (probe + config); use stream_id = PATH_CONTROL_STREAM_ID.
pub const FRAME_FLAG_PATH: u8 = 0x80;

pub const PATH_MSG_PROBE: u8 = 1;
pub const PATH_MSG_PROBE_ACK: u8 = 2;
pub const PATH_MSG_CONFIG: u8 = 3;
pub const PATH_MSG_CONFIG_ACK: u8 = 4;

pub const PATH_PAYLOAD_V1_LEN: usize = 32;

/// v1 path control payload (32 bytes, big-endian).
#[derive(Clone, Copy, Debug, Default)]
pub struct PathPayloadV1 {
    pub version: u8,
    pub msg_type: u8,
    pub chunk_plaintext: u16,
    pub max_wire: u16,
    pub initial_cwnd: u16,
    pub max_cwnd: u16,
    pub flags: u16,
    pub probe_seq: u32,
    pub probe_ts_ms: u64,
}

impl PathPayloadV1 {
    pub fn encode(&self) -> [u8; PATH_PAYLOAD_V1_LEN] {
        let mut buf = [0u8; PATH_PAYLOAD_V1_LEN];
        buf[0] = self.version;
        buf[1] = self.msg_type;
        buf[2..4].copy_from_slice(&self.chunk_plaintext.to_be_bytes());
        buf[4..6].copy_from_slice(&self.max_wire.to_be_bytes());
        buf[6..8].copy_from_slice(&self.initial_cwnd.to_be_bytes());
        buf[8..10].copy_from_slice(&self.max_cwnd.to_be_bytes());
        buf[10..12].copy_from_slice(&self.flags.to_be_bytes());
        buf[12..16].copy_from_slice(&self.probe_seq.to_be_bytes());
        buf[16..24].copy_from_slice(&self.probe_ts_ms.to_be_bytes());
        buf
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < PATH_PAYLOAD_V1_LEN {
            return None;
        }
        Some(Self {
            version: buf[0],
            msg_type: buf[1],
            chunk_plaintext: u16::from_be_bytes([buf[2], buf[3]]),
            max_wire: u16::from_be_bytes([buf[4], buf[5]]),
            initial_cwnd: u16::from_be_bytes([buf[6], buf[7]]),
            max_cwnd: u16::from_be_bytes([buf[8], buf[9]]),
            flags: u16::from_be_bytes([buf[10], buf[11]]),
            probe_seq: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
            probe_ts_ms: u64::from_be_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
        })
    }
}

pub fn encode_path_frame(payload: &PathPayloadV1) -> BytesMut {
    encode_frame(
        FrameHeader {
            stream_id: crate::config::PATH_CONTROL_STREAM_ID,
            seq: payload.probe_seq,
            ack: 0,
            flags: FRAME_FLAG_PATH,
            length: PATH_PAYLOAD_V1_LEN as u16,
        },
        &payload.encode(),
    )
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FrameHeader {
    pub stream_id: u32,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub length: u16,
}

impl FrameHeader {
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u32(self.stream_id);
        buf.put_u32(self.seq);
        buf.put_u32(self.ack);
        buf.put_u8(self.flags);
        buf.put_u16(self.length);
    }
}

pub fn encode_frame(header: FrameHeader, payload: &[u8]) -> BytesMut {
    let mut buf = BytesMut::with_capacity(4 + 4 + 4 + 1 + 2 + payload.len());
    header.encode(&mut buf);
    buf.extend_from_slice(payload);
    buf
}

pub fn decode_frame(buf: &[u8]) -> Option<(FrameHeader, &[u8])> {
    if buf.len() < 15 {
        return None;
    }

    let stream_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let seq = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let ack = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let flags = buf[12];
    let length = u16::from_be_bytes([buf[13], buf[14]]) as usize;

    if buf.len() < 15 + length {
        return None;
    }

    let header = FrameHeader {
        stream_id,
        seq,
        ack,
        flags,
        length: length as u16,
    };

    Some((header, &buf[15..15 + length]))
}

/// True for control/small DATA frames that should use the high-priority sender lane.
pub fn frame_is_high_priority(frame: &[u8]) -> bool {
    let Some((hdr, payload)) = decode_frame(frame) else {
        return true;
    };
    if hdr.flags & (FRAME_FLAG_CONNECT | FRAME_FLAG_CONNECTED | FRAME_FLAG_FIN | FRAME_FLAG_CLOSE)
        != 0
    {
        return true;
    }
    if hdr.flags & FRAME_FLAG_DATA != 0 {
        return payload.len() <= crate::config::PRIORITY_DATA_MAX_BYTES;
    }
    true
}
