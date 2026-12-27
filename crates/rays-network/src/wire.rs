use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
pub const CHUNK: usize = 16 * 1024;
pub const REPLAY_BUDGET: usize = 512 * 1024;
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Frame {
    Probe,
    OpenDatagram,
    DatagramReady,
    Datagram {
        host: String,
        port: u16,
        bytes: Vec<u8>,
    },
    Auth {
        token: String,
    },
    Open {
        host: String,
        port: u16,
    },
    Resume {
        id: String,
        secret: String,
        received: u64,
    },
    Resumed {
        uploaded: u64,
    },
    Opened {
        id: String,
        secret: String,
    },
    Data {
        offset: u64,
        bytes: Vec<u8>,
    },
    Ack {
        offset: u64,
    },
    Fin {
        offset: u64,
    },
    Ping,
    Pong,
    Error {
        code: String,
    },
    // Append-only: preserve the postcard discriminants used by v1 peers.
    Multiplex,
    MultiplexReady,
}
impl Frame {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let b = postcard::to_allocvec(self)?;
        ensure!(b.len() <= CHUNK + 1024, "frame too large");
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        ensure!(b.len() <= CHUNK + 1024, "frame too large");
        let (value, rest) = postcard::take_from_bytes(b)?;
        ensure!(rest.is_empty(), "trailing frame bytes");
        Ok(value)
    }
}
