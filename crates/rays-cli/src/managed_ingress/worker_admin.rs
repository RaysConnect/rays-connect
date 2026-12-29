//! Live, serialized account changes and bounded provider analytics. Never returns credentials.
use super::{worker_bridge, worker_pool::WorkerPool, Config, WorkerAccount};
use anyhow::{ensure, Context, Result};
use rays_control::{worker_accounts::*, ApiState};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn reset(ts: u64) -> u64 {
    (ts / 86400 + 1) * 86400
}
#[derive(Clone)]
struct Usage {
    day: u64,
    used: Option<u64>,
    state: String,
    updated: Option<u64>,
}
#[derive(Clone)]
struct Account {
    id: String,
    label: String,
    token: PathBuf,
    analytics: Option<PathBuf>,
    limit: Option<u64>,
    primary: bool,
    enabled: bool,
}

pub struct WorkerAdmin {
    config: Config,
    config_path: PathBuf,
    state: PathBuf,
    base_origins: Vec<String>,
    pub pool: WorkerPool,
    usage: HashMap<String, Usage>,
    policy: ApiState,
}
impl WorkerAdmin {
    pub fn new(
        config: Config,
        config_path: PathBuf,
        state: PathBuf,
        pool: WorkerPool,
        base_origins: Vec<String>,
        policy: ApiState,
    ) -> Self {
        Self {
            config,
            config_path,
            state,
            pool,
            base_origins,
            usage: HashMap::new(),
            policy,
        }
    }
    fn accounts(&self) -> Vec<Account> {
        let mut accounts = Vec::new();
        if self.config.worker_bridge {
            accounts.push(Account {
                id: self.config.account_id.clone(),
                label: self.config.worker_label.clone(),
                token: self
                    .config
                    .worker_api_token_file
                    .clone()
                    .unwrap_or_else(|| self.config.api_token_file.clone()),
                analytics: self.config.worker_analytics_token_file.clone(),
                limit: self.config.worker_daily_limit,
                primary: true,
                enabled: self.config.worker_enabled,
            });
        }
        accounts.extend(self.config.worker_accounts.iter().map(|a| Account {
            id: a.account_id.clone(),
            label: a.label.clone(),
            token: a.api_token_file.clone(),
            analytics: a.analytics_token_file.clone(),
            limit: a.daily_limit,
            primary: false,
            enabled: a.enabled,
        }));
        accounts
    }
    fn checkpoint(&self, account: &Account) -> PathBuf {
        self.state.join("cloudflare").join(if account.primary {
            "worker-origin.json".into()
        } else {
            format!("worker-{}.json", account.id)
        })
    }
    fn origin(&self, account: &Account) -> Option<String> {
        let encoded =
            crate::read_private_file(&self.state.join("cloudflare/plan.json"), 64 * 1024).ok()?;
        let plan: rays_runtime::cloudflare::CloudflarePlan = serde_json::from_str(&encoded).ok()?;
        super::cached_worker_origin(&self.checkpoint(account), plan.tunnel_id()?)
            .ok()
            .flatten()
    }
    fn max_accounts(&self) -> usize {
        let bases: std::collections::HashSet<_> = self.base_origins.iter().collect();
        super::MAX_WORKER_ACCOUNTS.min(super::MAX_POOL_ORIGINS.saturating_sub(bases.len()))
    }
    fn retire(&self, previous: Option<&Account>) {
        let Some(previous) = previous else {
            return;
        };
        let live = self.accounts();
        let directory = self.state.join("worker-accounts");
        for path in std::iter::once(&previous.token).chain(previous.analytics.iter()) {
            if path.parent() == Some(directory.as_path())
                && path != &self.config.api_token_file
                && !live
                    .iter()
                    .any(|a| &a.token == path || a.analytics.as_ref() == Some(path))
                && crate::check_private_destination(path).is_ok()
            {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    pub fn status(&self) -> WorkerAccountsStatus {
        let ts = now();
        let day = ts / 86400 * 86400;
        WorkerAccountsStatus {
            server_time: ts,
            max_accounts: self.max_accounts(),
            accounts: self
                .accounts()
                .iter()
                .map(|account| {
                    let origin = self.origin(account);
                    let (state, checked_at, retry_at) = if !account.enabled {
                        ("disabled".into(), None, None)
                    } else {
                        origin.as_ref().map(|u| self.pool.status(u)).unwrap_or((
                            "unavailable".into(),
                            None,
                            None,
                        ))
                    };
                    let usage = self.usage.get(&account.id).filter(|u| u.day == day);
                    let used = usage.and_then(|u| u.used);
                    WorkerAccountStatus {
                        account_id: account.id.clone(),
                        label: if account.label.is_empty() {
                            format!("Account {}", &account.id[..8])
                        } else {
                            account.label.clone()
                        },
                        primary: account.primary,
                        enabled: account.enabled,
                        origin,
                        state,
                        checked_at,
                        retry_at,
                        used_today: used,
                        remaining_today: account
                            .limit
                            .zip(used)
                            .map(|(limit, used)| limit.saturating_sub(used)),
                        daily_limit: account.limit,
                        usage_state: usage
                            .map(|u| u.state.clone())
                            .unwrap_or_else(|| "checking".into()),
                        usage_updated_at: usage.and_then(|u| u.updated),
                        usage_day: day,
                        resets_at: reset(ts),
                    }
                })
                .collect(),
        }
    }
    fn rebuild_pool(&mut self) -> Result<()> {
        let mut origins = self.base_origins.clone();
        origins.extend(
            self.accounts()
                .iter()
                .filter(|a| a.enabled)
                .filter_map(|a| self.origin(a)),
        );
        self.pool.replace_origins(origins)?;
        self.policy
            .update_policy_endpoints(self.pool.available_origins())?;
        Ok(())
    }
    fn commit(&mut self, next: Config) -> Result<()> {
        let previous = self.config.clone();
        crate::replace_private_file(&self.config_path, &serde_json::to_vec_pretty(&next)?)?;
        self.config = next;
        if let Err(error) = self.rebuild_pool() {
            self.config = previous;
            crate::replace_private_file(
                &self.config_path,
                &serde_json::to_vec_pretty(&self.config)?,
            )?;
            self.rebuild_pool()?;
            return Err(error);
        }
        Ok(())
    }
    async fn upsert(&mut self, input: &WorkerAccountInput) -> Result<()> {
        let id = input.account_id.trim().to_ascii_lowercase();
        ensure!(
            id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
            "Enter a valid 32-character account ID."
        );
        let label = input.label.trim();
        ensure!(
            !label.is_empty()
                && label.chars().count() <= 128
                && !label.chars().any(char::is_control),
            "Enter a name of at most 128 characters."
        );
        ensure!(
            input
                .daily_limit
                .is_none_or(|n| n > 0 && n <= 1_000_000_000),
            "Invalid daily request limit."
        );
        let existing = self.accounts().into_iter().find(|a| a.id == id);
        ensure!(
            existing.is_some() || !input.api_token.trim().is_empty(),
            "An API token is required for a new account."
        );
        let primary = id == self.config.account_id;
        let total = self.config.worker_accounts.len() + usize::from(self.config.worker_bridge);
        ensure!(
            existing.is_some() || total < self.max_accounts(),
            "The managed Worker account pool is full. Remove an account first."
        );
        let directory = self.state.join("worker-accounts");
        if !directory.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new().mode(0o700).create(&directory)?;
            }
            #[cfg(not(unix))]
            anyhow::bail!("Managed Worker credentials require private Unix files.");
        }
        super::private_directory(&directory)?;
        let mut token = existing.as_ref().map(|a| a.token.clone());
        let mut analytics = existing.as_ref().and_then(|a| a.analytics.clone());
        let mut worker_origin = None;
        if !input.api_token.trim().is_empty() {
            rays_runtime::cloudflare::CloudflareApiToken::new(input.api_token.trim().to_owned())
                .context("Invalid token format.")?;
            let encoded =
                crate::read_private_file(&self.state.join("cloudflare/plan.json"), 64 * 1024)?;
            let plan: rays_runtime::cloudflare::CloudflarePlan = serde_json::from_str(&encoded)?;
            let tunnel = plan
                .tunnel_id()
                .context("Managed tunnel identity unavailable.")?;
            worker_origin=Some(tokio::time::timeout(Duration::from_secs(25),worker_bridge::provision(&id,input.api_token.trim(),tunnel,&self.config.public_base())).await.context("Cloudflare provisioning timed out. You may safely retry.")?.context("Cloudflare rejected provisioning. Check the account ID, verification, and Workers Scripts: Edit permission.")?);
            let path = directory.join(format!("{id}-{:016x}.token", rand::random::<u64>()));
            crate::replace_private_file(&path, input.api_token.trim().as_bytes())?;
            token = Some(path);
        }
        if !input.analytics_token.trim().is_empty() {
            rays_runtime::cloudflare::CloudflareApiToken::new(
                input.analytics_token.trim().to_owned(),
            )
            .context("Invalid analytics token format.")?;
            let path = directory.join(format!(
                "{id}-{:016x}.analytics-token",
                rand::random::<u64>()
            ));
            crate::replace_private_file(&path, input.analytics_token.trim().as_bytes())?;
            analytics = Some(path);
        }
        let token = token.context("Missing Worker token.")?;
        let mut next = self.config.clone();
        if primary {
            next.worker_bridge = true;
            next.worker_enabled = existing.as_ref().is_none_or(|a| a.enabled);
            next.worker_label = label.into();
            next.worker_daily_limit = input.daily_limit;
            next.worker_api_token_file = Some(token);
            next.worker_analytics_token_file = analytics;
        } else {
            next.worker_accounts.retain(|a| a.account_id != id);
            next.worker_accounts.push(WorkerAccount {
                enabled: existing.as_ref().is_none_or(|a| a.enabled),
                account_id: id.clone(),
                api_token_file: token,
                label: label.into(),
                daily_limit: input.daily_limit,
                analytics_token_file: analytics,
            });
        }
        if let Some(origin) = worker_origin {
            let checkpoint = self.state.join("cloudflare").join(if primary {
                "worker-origin.json".into()
            } else {
                format!("worker-{id}.json")
            });
            crate::replace_private_file(
                &checkpoint,
                &serde_json::to_vec(&json!({"origin":origin}))?,
            )?;
        }
        self.commit(next)?;
        self.retire(existing.as_ref());
        self.usage.remove(&id);
        Ok(())
    }
    fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<()> {
        let existing = self
            .accounts()
            .into_iter()
            .find(|a| a.id == id)
            .context("Account not found.")?;
        if existing.enabled == enabled {
            return Ok(());
        }
        let mut next = self.config.clone();
        if existing.primary {
            next.worker_enabled = enabled;
        } else {
            next.worker_accounts
                .iter_mut()
                .find(|a| a.account_id == id)
                .context("Account not found.")?
                .enabled = enabled;
        }
        // Keep credentials, provider Workers, usage and live sessions intact.
        self.commit(next)
    }
    fn remove(&mut self, id: &str) -> Result<()> {
        let existing = self
            .accounts()
            .into_iter()
            .find(|a| a.id == id)
            .context("Account not found.")?;
        let mut next = self.config.clone();
        if id == next.account_id {
            next.worker_bridge = false;
        } else {
            next.worker_accounts.retain(|a| a.account_id != id);
        }
        // Unlink from policy without deleting the provider Worker or closing carriers.
        self.commit(next)?;
        self.retire(Some(&existing));
        self.usage.remove(id);
        Ok(())
    }
    pub async fn command(&mut self, command: WorkerAccountCommand) {
        // Mutations are serialized with health publication. Dropping a queued read is harmless.
        if command.reply.is_closed() {
            return;
        }
        let result = match command.operation {
            WorkerAccountOperation::List => Ok(()),
            WorkerAccountOperation::Upsert(input) => self.upsert(&input).await,
            WorkerAccountOperation::Remove(id) => self.remove(&id),
            WorkerAccountOperation::SetEnabled { id, enabled } => self.set_enabled(&id, enabled),
        };
        let reply = result
            .map(|_| self.status())
            .map_err(|error| error.to_string());
        let _ = command.reply.send(reply);
    }
    pub async fn refresh(&mut self) -> Result<()> {
        let origins = self.pool.refresh().await?;
        self.policy.update_policy_endpoints(origins)?;
        Ok(())
    }
    pub async fn refresh_usage(&mut self) {
        let ts = now();
        let day = ts / 86400 * 86400;
        let mut checks = tokio::task::JoinSet::new();
        for account in self.accounts().into_iter().filter(|a| a.enabled) {
            if self.usage.get(&account.id).is_some_and(|u| {
                u.day == day && u.updated.is_some_and(|at| ts.saturating_sub(at) < 120)
            }) {
                continue;
            }
            checks.spawn(async move {
                let result = analytics(&account, day, ts).await;
                (account.id, result)
            });
        }
        while let Some(Ok((id, result))) = checks.join_next().await {
            match result {
                Ok(used) => {
                    self.usage.insert(
                        id,
                        Usage {
                            day,
                            used: Some(used),
                            state: "ok".into(),
                            updated: Some(ts),
                        },
                    );
                }
                Err(state) => {
                    let old = self.usage.get(&id).filter(|u| u.day == day);
                    self.usage.insert(
                        id,
                        Usage {
                            day,
                            used: old.and_then(|u| u.used),
                            updated: old.and_then(|u| u.updated),
                            state: state.into(),
                        },
                    );
                }
            }
        }
    }
}
fn analytics_query(account: &str, start: u64, end: u64) -> Value {
    // No script filter: Cloudflare's Free daily budget is shared by every script in an account.
    json!({"query":"query($account: string, $start: string, $end: string) { viewer { accounts(filter:{accountTag:$account}) { workersInvocationsAdaptive(limit:1,filter:{datetime_geq:$start,datetime_lt:$end}) { sum { requests } } } } }", "variables":{"account":account,"start":rfc3339(start),"end":rfc3339(end)}})
}
fn rfc3339(ts: u64) -> String {
    // Unix-day to civil date (Gregorian), avoiding local timezone / platform commands.
    let z = (ts / 86400) as i64 + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        ts / 3600 % 24,
        ts / 60 % 60,
        ts % 60
    )
}
fn usage_from_json(value: &Value) -> Result<u64, &'static str> {
    if let Some(errors) = value
        .get("errors")
        .and_then(Value::as_array)
        .filter(|e| !e.is_empty())
    {
        let permission = errors.iter().any(|e| {
            e["message"].as_str().is_some_and(|s| {
                let s = s.to_ascii_lowercase();
                s.contains("permission")
                    || s.contains("authorized")
                    || s.contains("access")
                    || s.contains("auth")
            })
        });
        return Err(if permission {
            "permission_required"
        } else {
            "unavailable"
        });
    }
    let accounts = value
        .pointer("/data/viewer/accounts")
        .and_then(Value::as_array)
        .filter(|a| a.len() == 1)
        .ok_or("unavailable")?;
    let rows = accounts[0]["workersInvocationsAdaptive"]
        .as_array()
        .ok_or("unavailable")?;
    rows.iter().try_fold(0u64, |sum, row| {
        sum.checked_add(
            row.pointer("/sum/requests")
                .and_then(Value::as_u64)
                .ok_or("unavailable")?,
        )
        .ok_or("unavailable")
    })
}
async fn analytics(account: &Account, day: u64, end: u64) -> Result<u64, &'static str> {
    let path = account.analytics.as_ref().unwrap_or(&account.token);
    let token = Zeroizing::new(crate::read_private_file(path, 4096).map_err(|_| "unavailable")?);
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|_| "unavailable")?;
    let mut response = client
        .post("https://api.cloudflare.com/client/v4/graphql")
        .bearer_auth(token.trim())
        .json(&analytics_query(&account.id, day, end))
        .send()
        .await
        .map_err(|_| "unavailable")?;
    if matches!(response.status().as_u16(), 401 | 403) {
        return Err("permission_required");
    }
    if !response.status().is_success() {
        return Err("unavailable");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "unavailable")? {
        if bytes.len() + chunk.len() > 256 * 1024 {
            return Err("unavailable");
        }
        bytes.extend_from_slice(&chunk);
    }
    usage_from_json(&serde_json::from_slice(&bytes).map_err(|_| "unavailable")?)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (tempfile::TempDir, WorkerAdmin) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let directory = root.join("worker-accounts");
        std::fs::create_dir(&directory).unwrap();
        std::fs::create_dir(root.join("cloudflare")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [root, &directory, &root.join("cloudflare")] {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        let primary = root.join("primary.token");
        let additional = directory.join("additional.token");
        crate::replace_private_file(&primary, b"private-primary-token").unwrap();
        crate::replace_private_file(&additional, b"private-additional-token").unwrap();
        let config_path = root.join("config.json");
        let a = "a".repeat(32);
        let b = "b".repeat(32);
        crate::replace_private_file(&config_path,&serde_json::to_vec(&json!({"account_id":a,"zone_id":"c".repeat(32),"hostname":"origin.example.com","api_token_file":primary,"cloudflared_binary":root.join("cloudflared"),"worker_bridge":true,"worker_accounts":[{"account_id":b,"api_token_file":additional}]})).unwrap()).unwrap();
        let config = Config::load(&config_path, "127.0.0.1:18765".parse().unwrap(), None).unwrap();
        let tunnel = "12345678-1234-1234-1234-123456789012";
        crate::replace_private_file(&root.join("cloudflare/plan.json"),&serde_json::to_vec(&json!({"account_id":a,"zone_id":"c".repeat(32),"zone_name":"example.com","hostname":"origin.example.com","upstream":"http://127.0.0.1:18765","tunnel_name":"rays-test","tunnel_id":tunnel})).unwrap()).unwrap();
        let worker = "https://rays-connect-12345678.owner.workers.dev";
        for name in ["worker-origin.json".into(), format!("worker-{b}.json")] {
            crate::replace_private_file(
                &root.join("cloudflare").join(name),
                &serde_json::to_vec(&json!({"origin":worker})).unwrap(),
            )
            .unwrap();
        }
        let policy = ApiState::new(
            rays_control::ControlStore::open_in_memory().unwrap(),
            "fixture-admin-password",
        )
        .unwrap()
        .with_policy_signing_key(
            [9; 32],
            vec!["https://origin.example.com".into(), worker.into()],
        )
        .unwrap();
        let pool = WorkerPool::new(
            vec!["https://origin.example.com".into(), worker.into()],
            root.join("worker-health.json"),
        )
        .unwrap();
        let admin = WorkerAdmin::new(
            config,
            config_path,
            root.to_owned(),
            pool,
            vec!["https://origin.example.com".into()],
            policy,
        );
        (temp, admin)
    }
    #[tokio::test]
    async fn live_metadata_and_remove_persist_without_restarting_or_losing_primary_credentials() {
        let (temp, mut admin) = fixture();
        let id = "b".repeat(32);
        let input = WorkerAccountInput {
            account_id: id.clone(),
            label: "Updated label".into(),
            api_token: String::new(),
            analytics_token: String::new(),
            daily_limit: Some(150000),
        };
        admin.upsert(&input).await.unwrap();
        let status = admin.status();
        let row = status.accounts.iter().find(|a| a.account_id == id).unwrap();
        assert_eq!(row.label, "Updated label");
        assert_eq!(row.daily_limit, Some(150000));
        assert_eq!(row.used_today, None);
        assert!(!serde_json::to_string(&status)
            .unwrap()
            .contains("private-additional-token"));
        let config =
            Config::load(&admin.config_path, "127.0.0.1:18765".parse().unwrap(), None).unwrap();
        assert_eq!(config.worker_accounts[0].label, "Updated label");
        admin.remove(&id).unwrap();
        assert_eq!(admin.status().accounts.len(), 1);
        assert!(!temp
            .path()
            .join("worker-accounts/additional.token")
            .exists());
        admin.remove(&"a".repeat(32)).unwrap();
        assert!(admin.status().accounts.is_empty());
        assert!(temp.path().join("primary.token").exists());
        assert_eq!(
            admin.pool.available_origins(),
            vec!["https://origin.example.com"]
        );
    }
    #[tokio::test]
    async fn disabling_preserves_credentials_usage_and_survives_reload_and_edit() {
        let (_temp, mut admin) = fixture();
        let original_accounts = admin.accounts();
        let credentials: Vec<_> = original_accounts
            .iter()
            .map(|a| (a.token.clone(), std::fs::read(&a.token).unwrap()))
            .collect();
        // Legacy configurations default to enabled, including the primary Worker.
        assert!(admin.status().accounts.iter().all(|a| a.enabled));
        for account in &original_accounts {
            admin.usage.insert(
                account.id.clone(),
                Usage {
                    day: now() / 86400 * 86400,
                    used: Some(123),
                    state: "ok".into(),
                    updated: Some(now()),
                },
            );
            admin.set_enabled(&account.id, false).unwrap();
            admin.set_enabled(&account.id, false).unwrap();
        }
        assert_eq!(
            admin.pool.available_origins(),
            vec!["https://origin.example.com"]
        );
        assert!(admin.status().accounts.iter().all(|a| !a.enabled
            && a.state == "disabled"
            && a.used_today == Some(123)
            && a.retry_at.is_none()));
        admin.config =
            Config::load(&admin.config_path, "127.0.0.1:18765".parse().unwrap(), None).unwrap();
        admin.rebuild_pool().unwrap();
        assert!(admin.config.worker_bridge); // Base tunnel and primary credentials remain linked.
        assert!(!admin.config.worker_enabled);
        assert!(admin.config.worker_accounts.iter().all(|a| !a.enabled));
        assert_eq!(
            admin.pool.available_origins(),
            vec!["https://origin.example.com"]
        );
        for account in &original_accounts {
            admin
                .upsert(&WorkerAccountInput {
                    account_id: account.id.clone(),
                    label: "Edited while disabled".into(),
                    api_token: String::new(),
                    analytics_token: String::new(),
                    daily_limit: Some(100000),
                })
                .await
                .unwrap();
        }
        assert!(admin.status().accounts.iter().all(|a| !a.enabled));
        assert_eq!(
            admin.pool.available_origins(),
            vec!["https://origin.example.com"]
        );
        for (path, bytes) in credentials {
            assert_eq!(std::fs::read(path).unwrap(), bytes);
        }
        assert!(admin.set_enabled(&"f".repeat(32), true).is_err());
        for account in &original_accounts {
            admin.set_enabled(&account.id, true).unwrap();
            assert!(admin
                .pool
                .available_origins()
                .iter()
                .any(|u| u.ends_with(".workers.dev")));
        }
        let restored =
            Config::load(&admin.config_path, "127.0.0.1:18765".parse().unwrap(), None).unwrap();
        assert!(restored.worker_enabled && restored.worker_accounts.iter().all(|a| a.enabled));
    }
    #[tokio::test]
    async fn twenty_five_accounts_persist_with_a_bounded_signed_policy() {
        let (_temp, mut admin) = fixture();
        let token = admin.config.worker_accounts[0].api_token_file.clone();
        for index in 1..24 {
            let id = format!("{index:032x}");
            crate::replace_private_file(
                &admin
                    .state
                    .join("cloudflare")
                    .join(format!("worker-{id}.json")),
                &serde_json::to_vec(&json!({
                    "origin": format!("https://rays-connect-12345678.reserve-{index}.workers.dev")
                }))
                .unwrap(),
            )
            .unwrap();
            admin.config.worker_accounts.push(WorkerAccount {
                enabled: true,
                account_id: id,
                api_token_file: token.clone(),
                label: format!("Reserve {index}"),
                daily_limit: Some(100000),
                analytics_token_file: None,
            });
        }
        admin.commit(admin.config.clone()).unwrap();
        assert_eq!(admin.status().accounts.len(), 25);
        assert_eq!(admin.max_accounts(), 25);
        assert_eq!(admin.pool.available_origins().len(), 8);
        let restored =
            Config::load(&admin.config_path, "127.0.0.1:18765".parse().unwrap(), None).unwrap();
        assert_eq!(restored.worker_accounts.len(), 24);
        let extra = WorkerAccountInput {
            account_id: "f".repeat(32),
            label: "Overflow".into(),
            api_token: "secret".into(),
            analytics_token: String::new(),
            daily_limit: Some(100000),
        };
        assert!(admin
            .upsert(&extra)
            .await
            .unwrap_err()
            .to_string()
            .contains("pool is full"));
    }
    #[tokio::test]
    async fn rejects_untrusted_account_ids_before_writing_or_provisioning() {
        let (_temp, mut admin) = fixture();
        let input = WorkerAccountInput {
            account_id: "../credentials".into(),
            label: "test".into(),
            api_token: "secret".into(),
            analytics_token: String::new(),
            daily_limit: Some(100000),
        };
        assert!(admin.upsert(&input).await.is_err());
        assert_eq!(admin.status().accounts.len(), 2);
    }
    #[test]
    fn utc_window_and_account_budget_are_correct() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1792022400), "2026-10-15T00:00:00Z");
        assert_eq!(reset(86399), 86400);
        assert!(!analytics_query("account", 0, 1)
            .to_string()
            .contains("scriptName"));
    }
    #[test]
    fn unknown_usage_is_never_reported_as_zero() {
        assert_eq!(
            usage_from_json(&json!({"errors":[{"message":"not authorized"}]})),
            Err("permission_required")
        );
        assert!(usage_from_json(&json!({"data":{"viewer":{"accounts":[]}}})).is_err());
        assert!(usage_from_json(&json!({"data":{"viewer":{"accounts":[{}]}}})).is_err());
        assert_eq!(
            usage_from_json(
                &json!({"data":{"viewer":{"accounts":[{"workersInvocationsAdaptive":[{"sum":{"requests":15}}]}]}}})
            ),
            Ok(15)
        );
    }
}
