//! Service-owned Cloudflare provisioning. No credentials are accepted in argv or logged.
use anyhow::{ensure, Context, Result};
use rays_runtime::{
    cloudflare::{CloudflareApiToken, CloudflarePlan, CloudflareProvisioner},
    connector::{CloudflaredConnector, ConnectorOptions},
};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;
pub mod worker_admin;
mod worker_bridge;
pub mod worker_pool;

pub const MAX_WORKER_ACCOUNTS: usize = 25;
pub const MAX_POOL_ORIGINS: usize = 32;
pub const MAX_POLICY_ORIGINS: usize = 8;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    account_id: String,
    zone_id: String,
    hostname: String,
    #[serde(default)]
    additional_hostnames: Vec<String>,
    api_token_file: PathBuf,
    cloudflared_binary: PathBuf,
    #[serde(default = "default_protocol")]
    protocol: String,
    #[serde(default)]
    worker_bridge: bool,
    #[serde(default = "default_enabled")]
    worker_enabled: bool,
    #[serde(default)]
    worker_accounts: Vec<WorkerAccount>,
    #[serde(default)]
    worker_label: String,
    #[serde(default = "default_daily_limit")]
    worker_daily_limit: Option<u64>,
    #[serde(default)]
    worker_api_token_file: Option<PathBuf>,
    #[serde(default)]
    worker_analytics_token_file: Option<PathBuf>,
    #[serde(skip)]
    upstream: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkerAccount {
    #[serde(default = "default_enabled")]
    enabled: bool,
    account_id: String,
    api_token_file: PathBuf,
    #[serde(default)]
    label: String,
    #[serde(default = "default_daily_limit")]
    daily_limit: Option<u64>,
    #[serde(default)]
    analytics_token_file: Option<PathBuf>,
}
fn default_enabled() -> bool {
    true
}

fn default_daily_limit() -> Option<u64> {
    Some(100_000)
}

fn default_protocol() -> String {
    "http2".into()
}

impl Config {
    pub fn load(path: &Path, listen: SocketAddr, public_base: Option<&str>) -> Result<Self> {
        private_directory(path.parent().context("configuration directory missing")?)?;
        let mut config: Self = serde_json::from_str(&super::read_private_file(path, 64 * 1024)?)
            .context("invalid managed Cloudflare configuration")?;
        ensure!(
            listen.ip().is_loopback() && listen.port() != 0,
            "managed ingress requires a fixed loopback origin"
        );
        ensure!(
            config.api_token_file.is_absolute() && config.cloudflared_binary.is_absolute(),
            "managed ingress requires absolute credential and binary paths"
        );
        ensure!(
            matches!(config.protocol.as_str(), "http2" | "auto" | "quic"),
            "invalid connector protocol"
        );
        ensure!(
            config.worker_accounts.len() + usize::from(config.worker_bridge) <= MAX_WORKER_ACCOUNTS,
            "Worker accounts exceed the managed account bound"
        );
        ensure!(
            1 + config.additional_hostnames.len()
                + usize::from(config.worker_bridge)
                + config.worker_accounts.len()
                <= MAX_POOL_ORIGINS,
            "managed ingress exceeds the origin pool bound"
        );
        let mut accounts =
            std::collections::HashSet::from([config.account_id.to_ascii_lowercase()]);
        for account in &mut config.worker_accounts {
            account.account_id.make_ascii_lowercase();
            ensure!(
                account.account_id.len() == 32
                    && account
                        .account_id
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit())
                    && account.api_token_file.is_absolute()
                    && accounts.insert(account.account_id.clone()),
                "invalid or duplicate Worker account"
            );
        }
        ensure!(
            config
                .worker_api_token_file
                .as_ref()
                .is_none_or(|p| p.is_absolute())
                && config
                    .worker_analytics_token_file
                    .as_ref()
                    .is_none_or(|p| p.is_absolute())
                && config.worker_accounts.iter().all(|a| a
                    .analytics_token_file
                    .as_ref()
                    .is_none_or(|p| p.is_absolute())),
            "Worker token paths must be absolute"
        );
        let url = reqwest::Url::parse(&config.public_base())?;
        ensure!(
            url.host_str() == Some(config.hostname.as_str())
                && url.path() == "/"
                && url.port().is_none()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "managed ingress requires a hostname without a port or path"
        );
        ensure!(
            public_base.is_none_or(|base| base.trim_end_matches('/') == config.public_base()),
            "public base conflicts with managed ingress hostname"
        );
        ensure!(
            config.additional_hostnames.len() <= 3,
            "at most three additional ingress hostnames are supported"
        );
        let mut hosts = std::collections::HashSet::from([config.hostname.clone()]);
        for host in &config.additional_hostnames {
            let url = reqwest::Url::parse(&format!("https://{host}"))?;
            ensure!(
                url.host_str() == Some(host.as_str())
                    && url.path() == "/"
                    && url.port().is_none()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && host.len() <= 253
                    && host.contains('.')
                    && host
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
                    && hosts.insert(host.clone()),
                "invalid or duplicate additional ingress hostname"
            );
        }
        config.upstream = format!("http://{listen}");
        Ok(config)
    }

    pub fn instances(&self, state: &Path) -> Vec<(Self, PathBuf)> {
        let mut primary = self.clone();
        primary.additional_hostnames.clear();
        let mut instances = vec![(primary, state.to_owned())];
        for hostname in &self.additional_hostnames {
            let mut config = self.clone();
            config.hostname = hostname.clone();
            config.additional_hostnames.clear();
            config.worker_bridge = false;
            config.worker_accounts.clear();
            // Each hostname owns a separate checkpoint and connector; restarting
            // or reprovisioning one must never overwrite another tunnel's routes.
            instances.push((config, state.join(format!("ingress-{hostname}"))));
        }
        instances
    }

    pub fn public_base(&self) -> String {
        format!("https://{}", self.hostname)
    }

    pub async fn provision(&self, state: &Path) -> Result<Vec<String>> {
        if !state.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(state)?;
            }
            #[cfg(not(unix))]
            anyhow::bail!("managed ingress requires private Unix files");
        }
        private_directory(state)?;
        private_directory(
            self.api_token_file
                .parent()
                .context("credential directory missing")?,
        )?;
        let token = Zeroizing::new(super::read_private_file(&self.api_token_file, 4096)?);
        let api = CloudflareProvisioner::new(
            CloudflareApiToken::new(token.trim().to_owned())?,
            self.account_id.clone(),
            self.zone_id.clone(),
        )?;
        let directory = state.join("cloudflare");
        if !directory.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new().mode(0o700).create(&directory)?;
            }
            #[cfg(not(unix))]
            anyhow::bail!("managed ingress requires private Unix files");
        }
        private_directory(&directory)?;
        let checkpoint = directory.join("plan.json");
        let token_file = directory.join("connector-token");
        super::check_private_destination(&token_file)?;
        let mut plan: CloudflarePlan = if checkpoint.exists() {
            serde_json::from_str(&super::read_private_file(&checkpoint, 64 * 1024)?)?
        } else {
            let plan = api.inspect(&self.hostname, &self.upstream).await?;
            super::replace_private_file(&checkpoint, &serde_json::to_vec(&plan)?)?;
            plan
        };
        // A different hostname/origin must never reuse or overwrite an old checkpoint.
        ensure!(
            plan.hostname() == self.hostname && plan.upstream() == self.upstream,
            "managed ingress conflicts with saved checkpoint"
        );
        let provisioned = api
            .apply_with_checkpoint(&mut plan, |plan| {
                let encoded = serde_json::to_vec(plan)
                    .map_err(|_| rays_runtime::cloudflare::CloudflareError::Checkpoint)?;
                super::replace_private_file(&checkpoint, &encoded)
                    .map_err(|_| rays_runtime::cloudflare::CloudflareError::Checkpoint)
            })
            .await?;
        super::replace_private_file(
            &token_file,
            provisioned.connector_token.expose_secret().as_bytes(),
        )?;
        eprintln!(
            "Cloudflare DNS and ingress reconciled for {}",
            self.hostname
        );
        let tunnel = plan
            .tunnel_id()
            .context("missing provisioned tunnel identity")?;
        let mut accounts = Vec::new();
        if self.worker_bridge && self.worker_enabled {
            accounts.push((
                self.account_id.clone(),
                self.worker_api_token_file
                    .clone()
                    .unwrap_or_else(|| self.api_token_file.clone()),
                directory.join("worker-origin.json"),
            ));
        }
        for account in self.worker_accounts.iter().filter(|a| a.enabled) {
            accounts.push((
                account.account_id.clone(),
                account.api_token_file.clone(),
                directory.join(format!("worker-{}.json", account.account_id)),
            ));
        }
        let mut provisioning = tokio::task::JoinSet::new();
        for (index, (account, credential, checkpoint)) in accounts.into_iter().enumerate() {
            let tunnel = tunnel.to_owned();
            let origin = self.public_base();
            provisioning.spawn(async move {
                let provision = async {
                    private_directory(credential.parent().context("missing Worker credential directory")?)?;
                    let secret = Zeroizing::new(super::read_private_file(&credential, 4096)?);
                    CloudflareApiToken::new(secret.trim().to_owned())?;
                    let worker = worker_bridge::provision(&account, secret.trim(), &tunnel, &origin).await?;
                    super::replace_private_file(&checkpoint, &serde_json::to_vec(&serde_json::json!({"origin":worker}))?)?;
                    Ok::<_, anyhow::Error>(worker)
                };
                let worker = match tokio::time::timeout(Duration::from_secs(25), provision).await {
                    Ok(Ok(worker)) => Some(worker),
                    _ => {
                        eprintln!("Worker account {account} provisioning unavailable; checking its owned checkpoint");
                        cached_worker_origin(&checkpoint, &tunnel).ok().flatten()
                    }
                };
                (index, worker)
            });
        }
        // Deterministic publication order, independent of provider response times.
        let mut results = std::collections::BTreeMap::new();
        while let Some(result) = provisioning.join_next().await {
            if let Ok((index, worker)) = result {
                results.insert(index, worker);
            }
        }
        let workers = results.into_values().flatten().collect();
        Ok(workers)
    }

    pub async fn start_connector(&self, state: &Path) -> Result<CloudflaredConnector> {
        let mut connector = CloudflaredConnector::start_with_protocol(
            ConnectorOptions {
                binary_path: self.cloudflared_binary.clone(),
                token_file: state.join("cloudflare/connector-token"),
                metrics_port: None,
            },
            &self.protocol,
        )
        .await?;
        if let Err(error) = connector.wait_ready(Duration::from_secs(45)).await {
            connector.stop().await?;
            return Err(error.into());
        }
        eprintln!("Cloudflare connector verified ready ({})", self.protocol);
        Ok(connector)
    }
}

fn cached_worker_origin(checkpoint: &Path, tunnel: &str) -> Result<Option<String>> {
    ensure!(
        tunnel.len() == 36
            && tunnel
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-'),
        "invalid cached Worker ownership identity"
    );
    if !checkpoint.exists() {
        return Ok(None);
    }
    let value: serde_json::Value =
        serde_json::from_str(&super::read_private_file(checkpoint, 4096)?)?;
    let origin = value["origin"]
        .as_str()
        .context("invalid Worker checkpoint")?;
    let url = reqwest::Url::parse(origin)?;
    ensure!(
        url.scheme() == "https"
            && url.path() == "/"
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.host_str().is_some_and(|host| host
                .starts_with(&format!("rays-connect-{}.", &tunnel[..8]))
                && host.ends_with(".workers.dev")),
        "Worker checkpoint does not match owned tunnel"
    );
    Ok(Some(origin.to_owned()))
}

fn private_directory(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "Cloudflare directory must be a real private directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "Cloudflare directory must be mode 0700"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn write_config(dir: &Path, hostname: &str, protocol: &str) -> PathBuf {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join("config.json");
        let bytes = serde_json::to_vec(&serde_json::json!({
            "account_id": "a".repeat(32), "zone_id": "b".repeat(32),
            "hostname": hostname, "api_token_file": dir.join("token"),
            "cloudflared_binary": dir.join("cloudflared"), "protocol": protocol
        }))
        .unwrap();
        super::super::replace_private_file(&path, &bytes).unwrap();
        path
    }
    #[test]
    fn validates_origin_hostname_and_conflicting_public_base_before_provisioning() {
        let dir = tempfile::tempdir().unwrap();
        let listen = "127.0.0.1:18765".parse().unwrap();
        let path = write_config(dir.path(), "connect.example.net", "http2");
        assert_eq!(
            Config::load(&path, listen, None).unwrap().upstream,
            "http://127.0.0.1:18765"
        );
        assert!(Config::load(&path, listen, Some("http://127.0.0.1:18787")).is_err());
        assert!(Config::load(&path, "0.0.0.0:18765".parse().unwrap(), None).is_err());
        assert!(Config::load(&path, "127.0.0.1:0".parse().unwrap(), None).is_err());
        for hostname in [
            "connect.example.net/path",
            "connect.example.net:443",
            "user@connect.example.net",
            "connect.example.net?query",
        ] {
            let path = write_config(dir.path(), hostname, "http2");
            assert!(Config::load(&path, listen, None).is_err());
        }
        let path = write_config(dir.path(), "connect.example.net", "untrusted");
        assert!(Config::load(&path, listen, None).is_err());
    }
    #[test]
    fn additional_hosts_have_independent_owned_connectors_and_no_worker_dependency() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "connect.example.net", "http2");
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value["additional_hostnames"] = serde_json::json!(["backup.example.net"]);
        super::super::replace_private_file(&path, &serde_json::to_vec(&value).unwrap()).unwrap();
        let config = Config::load(&path, "127.0.0.1:8765".parse().unwrap(), None).unwrap();
        let instances = config.instances(dir.path());
        assert_eq!(instances.len(), 2);
        assert_ne!(instances[0].1, instances[1].1);
        assert_eq!(instances[1].0.public_base(), "https://backup.example.net");
        assert!(!instances[1].0.worker_bridge);
        for invalid in [
            serde_json::json!(["connect.example.net"]),
            serde_json::json!(["../unsafe"]),
            serde_json::json!(["backup.example.net", "backup.example.net"]),
        ] {
            value["additional_hostnames"] = invalid;
            super::super::replace_private_file(&path, &serde_json::to_vec(&value).unwrap())
                .unwrap();
            assert!(Config::load(&path, "127.0.0.1:8765".parse().unwrap(), None).is_err());
        }
    }
    #[test]
    fn additional_worker_accounts_are_bounded_and_use_separate_private_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "connect.example.net", "http2");
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value["worker_accounts"] = serde_json::json!([
            {"account_id":"c".repeat(32),"api_token_file":dir.path().join("worker-c")},
            {"account_id":"d".repeat(32),"api_token_file":dir.path().join("worker-d")}
        ]);
        super::super::replace_private_file(&path, &serde_json::to_vec(&value).unwrap()).unwrap();
        let config = Config::load(&path, "127.0.0.1:8765".parse().unwrap(), None).unwrap();
        assert_eq!(config.worker_accounts.len(), 2);
        for invalid in [
            serde_json::json!([{"account_id":"a".repeat(32),"api_token_file":dir.path().join("token")}]),
            serde_json::json!([{"account_id":"c".repeat(32),"api_token_file":"relative/token"}]),
            serde_json::json!([{"account_id":"c".repeat(32),"api_token_file":dir.path().join("c"),"password":"not-supported"}]),
        ] {
            value["worker_accounts"] = invalid;
            super::super::replace_private_file(&path, &serde_json::to_vec(&value).unwrap())
                .unwrap();
            assert!(Config::load(&path, "127.0.0.1:8765".parse().unwrap(), None).is_err());
        }
    }

    #[test]
    fn accepts_twenty_five_worker_accounts_but_rejects_twenty_six() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "connect.example.net", "http2");
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value["worker_bridge"] = serde_json::json!(true);
        value["worker_accounts"] = serde_json::json!((1..MAX_WORKER_ACCOUNTS)
            .map(|index| serde_json::json!({
                "account_id": format!("{index:032x}"),
                "api_token_file": dir.path().join(format!("worker-{index}"))
            }))
            .collect::<Vec<_>>());
        super::super::replace_private_file(&path, &serde_json::to_vec(&value).unwrap()).unwrap();
        let config = Config::load(&path, "127.0.0.1:8765".parse().unwrap(), None).unwrap();
        assert_eq!(
            config.worker_accounts.len() + usize::from(config.worker_bridge),
            25
        );
        value["worker_accounts"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "account_id": "f".repeat(32), "api_token_file": dir.path().join("overflow")
            }));
        super::super::replace_private_file(&path, &serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(Config::load(&path, "127.0.0.1:8765".parse().unwrap(), None).is_err());
    }
    #[test]
    fn cached_workers_require_private_owned_checkpoint_and_matching_tunnel() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("worker.json");
        let tunnel = "12345678-1234-1234-1234-123456789abc";
        super::super::replace_private_file(
            &path,
            br#"{"origin":"https://rays-connect-12345678.owner.workers.dev"}"#,
        )
        .unwrap();
        assert!(cached_worker_origin(&path, tunnel).unwrap().is_some());
        assert!(cached_worker_origin(&path, "87654321-1234-1234-1234-123456789abc").is_err());
        assert!(cached_worker_origin(&path, "bad").is_err());
        super::super::replace_private_file(
            &path,
            br#"{"origin":"https://rays-connect-12345678.owner.workers.dev.evil.test"}"#,
        )
        .unwrap();
        assert!(cached_worker_origin(&path, tunnel).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn refuses_shared_configuration_and_symlink_directory() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "connect.example.net", "http2");
        let listen = "127.0.0.1:18765".parse().unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Config::load(&path, listen, None).is_err());
        let alias = dir.path().join("alias");
        symlink(dir.path(), &alias).unwrap();
        assert!(Config::load(&alias.join("config.json"), listen, None).is_err());
    }
}
