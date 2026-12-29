//! Authenticated server-owned Worker account administration. Secrets are write-only.
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerAccountInput {
    pub account_id: String,
    pub label: String,
    #[serde(default)]
    pub api_token: String,
    #[serde(default)]
    pub analytics_token: String,
    pub daily_limit: Option<u64>,
}
impl Drop for WorkerAccountInput {
    fn drop(&mut self) {
        self.api_token.zeroize();
        self.analytics_token.zeroize();
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerAccountEnabledInput {
    pub enabled: bool,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerAccountStatus {
    pub account_id: String,
    pub label: String,
    pub primary: bool,
    pub enabled: bool,
    pub origin: Option<String>,
    pub state: String,
    pub checked_at: Option<u64>,
    pub retry_at: Option<u64>,
    pub used_today: Option<u64>,
    pub remaining_today: Option<u64>,
    pub daily_limit: Option<u64>,
    pub usage_state: String,
    pub usage_updated_at: Option<u64>,
    pub usage_day: u64,
    pub resets_at: u64,
}
#[derive(Serialize, Deserialize)]
pub struct WorkerAccountsStatus {
    pub accounts: Vec<WorkerAccountStatus>,
    pub max_accounts: usize,
    pub server_time: u64,
}
pub enum WorkerAccountOperation {
    List,
    Upsert(WorkerAccountInput),
    Remove(String),
    SetEnabled { id: String, enabled: bool },
}
pub struct WorkerAccountCommand {
    pub operation: WorkerAccountOperation,
    pub reply: oneshot::Sender<Result<WorkerAccountsStatus, String>>,
}
pub type WorkerAccountSender = mpsc::Sender<WorkerAccountCommand>;
