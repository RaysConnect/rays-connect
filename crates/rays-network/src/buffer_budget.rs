//! Demand-allocated traffic buffers. Idle sockets own no CHUNK-sized buffer.
use crate::wire::CHUNK;
use anyhow::Result;
use std::{ops::Deref, sync::Arc};
use tokio::{
    net::tcp::OwnedReadHalf,
    sync::{OwnedSemaphorePermit, Semaphore},
};

pub(crate) struct Buffer {
    bytes: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}
impl Buffer {
    pub(crate) fn new(bytes: Vec<u8>, permit: OwnedSemaphorePermit) -> Self {
        Self {
            bytes,
            _permit: permit,
        }
    }
}
impl Deref for Buffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}
pub(crate) async fn read(socket: &OwnedReadHalf, budget: &Arc<Semaphore>) -> Result<Arc<Buffer>> {
    loop {
        socket.readable().await?;
        let permit = budget.clone().acquire_owned().await?;
        let mut bytes = vec![0; CHUNK];
        match socket.try_read(&mut bytes) {
            Ok(n) => {
                bytes.truncate(n);
                bytes.shrink_to_fit();
                return Ok(Arc::new(Buffer::new(bytes, permit)));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
    }
}
