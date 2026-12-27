//! Small bounded record queues. Tokio mpsc allocates blocks of 32 items even
//! for a capacity of four; that is expensive for tens of thousands of flows.
//! A reservation keeps encryption nonce advancement cancellation-safe.
use anyhow::{anyhow, Result};
use std::sync::Arc;
use tokio::sync::{Semaphore, SemaphorePermit};

pub(crate) struct Sender<T> {
    queue: async_channel::Sender<T>,
    slots: Arc<Semaphore>,
}
pub(crate) struct Receiver<T> {
    queue: async_channel::Receiver<T>,
    slots: Arc<Semaphore>,
}
pub(crate) struct Permit<'a, T> {
    sender: &'a Sender<T>,
    slot: SemaphorePermit<'a>,
}
pub(crate) fn bounded<T>(capacity: usize) -> (Sender<T>, Receiver<T>) {
    let (tx, rx) = async_channel::bounded(capacity);
    let slots = Arc::new(Semaphore::new(capacity));
    (
        Sender {
            queue: tx,
            slots: slots.clone(),
        },
        Receiver { queue: rx, slots },
    )
}
impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        Self {
            queue: self.queue.clone(),
            slots: self.slots.clone(),
        }
    }
}
impl<T> Sender<T> {
    pub(crate) async fn reserve(&self) -> Result<Permit<'_, T>> {
        let slot = self.slots.acquire().await?;
        if self.queue.is_closed() {
            return Err(anyhow!("record receiver closed"));
        }
        Ok(Permit { sender: self, slot })
    }
    pub(crate) async fn send(&self, value: T) -> Result<()> {
        let permit = self.reserve().await?;
        permit.commit(value)
    }
}
impl<T> Permit<'_, T> {
    fn commit(self, value: T) -> Result<()> {
        // Only reserved sends can enter the private queue. Receiver shutdown
        // is the only possible failure; capacity cannot race with another send.
        self.sender
            .queue
            .try_send(value)
            .map_err(|_| anyhow!("record receiver closed"))?;
        self.slot.forget();
        Ok(())
    }
    pub(crate) fn send(self, value: T) {
        let _ = self.commit(value);
    }
}
impl<T> Receiver<T> {
    pub(crate) async fn recv(&mut self) -> Option<T> {
        let value = self.queue.recv().await.ok()?;
        self.slots.add_permits(1);
        Some(value)
    }
}
impl<T> Drop for Receiver<T> {
    fn drop(&mut self) {
        self.queue.close();
        self.slots.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn canceled_reservation_restores_capacity_and_close_wakes_waiters() {
        let (tx, mut rx) = bounded(1);
        drop(tx.reserve().await.unwrap());
        tx.send(1).await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(5), tx.reserve())
                .await
                .is_err()
        );
        assert_eq!(rx.recv().await, Some(1));
        tx.send(2).await.unwrap();
        drop(rx);
        assert!(tx.reserve().await.is_err());
    }
    #[tokio::test]
    async fn receiver_drains_queued_records_after_last_sender_drops() {
        let (tx, mut rx) = bounded(2);
        tx.send(7).await.unwrap();
        tx.send(9).await.unwrap();
        drop(tx);
        assert_eq!(rx.recv().await, Some(7));
        assert_eq!(rx.recv().await, Some(9));
        assert_eq!(rx.recv().await, None);
    }
}
