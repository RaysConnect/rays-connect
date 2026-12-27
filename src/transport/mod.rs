pub mod ack;
pub mod ack_coalesce;
pub mod congestion;
pub mod frame;
pub mod pacing;
pub mod packet_pool;
pub mod path_config;
pub mod path_detect;
pub mod path_probe;
pub mod path_rtt;
pub mod queue;
pub mod reciever;
pub mod relay;
pub mod retransmit;
pub mod sender;
pub mod sender_queue;
pub mod session;
pub mod stream;
pub mod timer;

use once_cell::sync::Lazy;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::icmp::socket::IcmpSocket;

pub static ICMP_SOCKET: Lazy<RwLock<Option<Arc<IcmpSocket>>>> = Lazy::new(|| RwLock::new(None));

pub fn set_socket(sock: Arc<IcmpSocket>) {
    tokio::spawn(async move {
        *ICMP_SOCKET.write().await = Some(sock);
    });
}
