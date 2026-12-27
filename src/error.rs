use thiserror::Error;

#[derive(Error, Debug)]
pub enum TunnelError {
    #[error("io error")]
    Io(#[from] std::io::Error),

    #[error("invalid packet")]
    InvalidPacket,

    #[error("checksum failed")]
    ChecksumFailed,
}
