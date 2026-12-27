use bytes::BytesMut;

pub struct PacketBatch {
    packets: Vec<BytesMut>,
    max_size: usize,
}

impl PacketBatch {
    pub fn new(max_size: usize) -> Self {
        Self {
            packets: Vec::with_capacity(max_size),
            max_size,
        }
    }

    pub fn push(&mut self, packet: BytesMut) -> bool {
        self.packets.push(packet);
        self.packets.len() >= self.max_size
    }

    pub fn drain(&mut self) -> Vec<BytesMut> {
        let out = self.packets.split_off(0);
        self.packets.clear();
        out
    }

    pub fn len(&self) -> usize {
        self.packets.len()
    }
}
