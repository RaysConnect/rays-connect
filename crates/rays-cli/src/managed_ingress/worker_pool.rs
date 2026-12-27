//! Bounded, server-owned Worker health and cooldown publication.
//! Only signed origins change; existing carrier sessions are never forcibly closed.
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Health {
    origin: String,
    cooldown_until: u64,
    daily_quota: bool,
    #[serde(default)]
    checked_at: Option<u64>,
    #[serde(default)]
    healthy: bool,
}

pub struct WorkerPool {
    origins: Vec<String>,
    health: Vec<Health>,
    checkpoint: PathBuf,
    client: reqwest::Client,
}

fn utc_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn next_reset(now: u64) -> u64 {
    (now / 86_400 + 1) * 86_400 + 5
}

fn worker_origin(origin: &str) -> bool {
    reqwest::Url::parse(origin).is_ok_and(|url| {
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.port().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url
                .host_str()
                .is_some_and(|host| host.ends_with(".workers.dev"))
    })
}

impl Health {
    fn probe_due(&self, now: u64) -> bool {
        self.cooldown_until <= now
            && (!self.healthy
                || self
                    .checked_at
                    .is_none_or(|at| now.saturating_sub(at) >= 300))
    }
    fn observe(&mut self, status: u16, body: &str, retry_after: Option<u64>, now: u64) {
        self.checked_at = Some(now);
        let body = body.trim();
        self.healthy = status == 200 && body == "ok";
        if status == 200 && body == "ok" {
            self.cooldown_until = 0;
            self.daily_quota = false;
        } else if status >= 400
            && (body.contains("error code: 1027") || body.contains("Error 1027"))
        {
            self.cooldown_until = next_reset(now);
            self.daily_quota = true;
        } else {
            self.cooldown_until = now
                + if status == 429 {
                    retry_after.unwrap_or(60).clamp(30, 300)
                } else {
                    30
                };
            self.daily_quota = false;
        }
    }
}

impl WorkerPool {
    pub fn new(mut origins: Vec<String>, checkpoint: PathBuf) -> Result<Self> {
        let mut seen = HashSet::new();
        origins.retain(|origin| seen.insert(origin.clone()));
        // Each HTTPS origin expands into a WebSocket and polling endpoint.
        ensure!(
            origins.len() <= super::MAX_POOL_ORIGINS,
            "ingress pool exceeds managed origin bound"
        );
        let mut health: Vec<_> = origins
            .iter()
            .filter(|origin| worker_origin(origin))
            .map(|origin| Health {
                origin: origin.clone(),
                cooldown_until: 0,
                daily_quota: false,
                checked_at: None,
                healthy: false,
            })
            .collect();
        if checkpoint.exists() {
            let saved: Vec<Health> =
                serde_json::from_str(&crate::read_private_file(&checkpoint, 32 * 1024)?)?;
            ensure!(
                saved.len() <= super::MAX_POOL_ORIGINS,
                "invalid Worker health checkpoint"
            );
            let now = utc_now();
            for record in &mut health {
                if let Some(previous) = saved.iter().find(|saved| saved.origin == record.origin) {
                    record.cooldown_until = previous.cooldown_until.min(next_reset(now));
                    record.daily_quota = previous.daily_quota;
                    record.checked_at = previous.checked_at;
                    record.healthy = previous.healthy;
                }
            }
        }
        Ok(Self {
            origins,
            health,
            checkpoint,
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(5))
                .build()?,
        })
    }

    pub fn available_origins(&self) -> Vec<String> {
        self.available_at(utc_now())
    }
    fn available_at(&self, now: u64) -> Vec<String> {
        let mut available: Vec<String> = self
            .origins
            .iter()
            .filter(|origin| {
                self.health
                    .iter()
                    .find(|record| &record.origin == *origin)
                    .is_none_or(|record| record.cooldown_until <= now)
            })
            .cloned()
            .collect();
        // Preserve all fixed tunnel paths before filling the remaining policy
        // slots with Workers. Reserve Workers enter when earlier paths cool down.
        available.sort_by_key(|origin| worker_origin(origin));
        available.truncate(super::MAX_POLICY_ORIGINS);
        available
    }

    pub fn replace_origins(&mut self, mut origins: Vec<String>) -> Result<()> {
        let mut seen = HashSet::new();
        origins.retain(|origin| seen.insert(origin.clone()));
        ensure!(
            origins.len() <= super::MAX_POOL_ORIGINS,
            "ingress pool exceeds managed origin bound"
        );
        self.origins = origins;
        self.health
            .retain(|record| self.origins.contains(&record.origin));
        for origin in &self.origins {
            if worker_origin(origin) && !self.health.iter().any(|record| &record.origin == origin) {
                self.health.push(Health {
                    origin: origin.clone(),
                    cooldown_until: 0,
                    daily_quota: false,
                    checked_at: None,
                    healthy: false,
                });
            }
        }
        Ok(())
    }
    pub fn status(&self, origin: &str) -> (String, Option<u64>, Option<u64>) {
        let Some(record) = self.health.iter().find(|record| record.origin == origin) else {
            return ("checking".into(), None, None);
        };
        let cooldown = record.cooldown_until > utc_now();
        (
            if record.checked_at.is_none() {
                "checking"
            } else if !record.healthy && record.daily_quota {
                "quota_exhausted"
            } else if !record.healthy {
                "cooldown"
            } else {
                "active"
            }
            .into(),
            record.checked_at,
            cooldown.then_some(record.cooldown_until),
        )
    }
    pub async fn refresh(&mut self) -> Result<Vec<String>> {
        let mut probes = tokio::task::JoinSet::new();
        let now = utc_now();
        for (index, record) in self
            .health
            .iter()
            .enumerate()
            .filter(|(_, record)| record.probe_due(now))
        {
            let client = self.client.clone();
            let url = format!("{}/health", record.origin);
            probes.spawn(async move {
                let result = async {
                    let mut response = client.get(url).send().await?;
                    let status = response.status().as_u16();
                    let retry = response
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|header| header.to_str().ok())
                        .and_then(|value| value.parse().ok());
                    let mut body = Vec::new();
                    while let Some(chunk) = response.chunk().await? {
                        let remaining = 8192 - body.len();
                        body.extend_from_slice(&chunk[..remaining.min(chunk.len())]);
                        if body.len() == 8192 {
                            break;
                        }
                    }
                    Ok::<_, anyhow::Error>((
                        status,
                        String::from_utf8_lossy(&body).into_owned(),
                        retry,
                    ))
                }
                .await;
                (index, result)
            });
        }
        while let Some(result) = probes.join_next().await {
            if let Ok((index, result)) = result {
                let (status, body, retry) = result.unwrap_or((0, String::new(), None));
                self.health[index].observe(status, &body, retry, utc_now());
            }
        }
        // Persist cooldowns across service restarts. Never write any provider token.
        crate::replace_private_file(&self.checkpoint, &serde_json::to_vec(&self.health)?)?;
        Ok(self.available_origins())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn healthy_workers_use_five_minute_checks_but_failure_retries_remain_prompt() {
        let mut h = Health {
            origin: "https://test.workers.dev".into(),
            cooldown_until: 0,
            daily_quota: false,
            checked_at: None,
            healthy: false,
        };
        assert!(h.probe_due(1000));
        h.observe(200, "ok", None, 1000);
        assert!(!h.probe_due(1299));
        assert!(h.probe_due(1300));
        h.observe(503, "", None, 1300);
        assert!(!h.probe_due(1329));
        assert!(h.probe_due(1330));
        h.observe(429, "error code: 1027", None, 1330);
        assert!(!h.probe_due(86400));
        assert!(h.probe_due(86405));
    }
    #[test]
    fn retry_eligibility_is_not_reported_as_healthy() {
        let temp = tempfile::tempdir().unwrap();
        let origin = "https://rays-connect-example.owner.workers.dev";
        let mut pool =
            WorkerPool::new(vec![origin.into()], temp.path().join("health.json")).unwrap();
        pool.health[0].observe(500, "unavailable", None, 1);
        assert_eq!(pool.status(origin).0, "cooldown");
        pool.health[0].observe(200, "ok", None, utc_now());
        assert_eq!(pool.status(origin).0, "active");
    }
    #[test]
    fn daily_quota_reopens_after_utc_reset_but_rate_limits_retry_earlier() {
        let mut health = Health {
            origin: "https://one.example.workers.dev".into(),
            cooldown_until: 0,
            daily_quota: false,
            checked_at: None,
            healthy: false,
        };
        health.observe(429, "error code: 1027", None, 86_399);
        assert_eq!(health.cooldown_until, 86_405);
        assert!(health.daily_quota);
        health.observe(429, "rate limited", Some(99999), 100);
        assert_eq!(health.cooldown_until, 400);
        assert!(!health.daily_quota);
        health.observe(200, "ok", None, 401);
        assert_eq!(health.cooldown_until, 0);
        health.observe(200, "Error 1027", None, 500);
        assert!(
            !health.daily_quota,
            "an application response is not a quota signal"
        );
    }
    #[test]
    fn replacement_counts_unique_origins_and_preserves_pool_on_overflow() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let origins: Vec<String> = (0..super::super::MAX_POOL_ORIGINS)
            .map(|index| format!("https://origin-{index}.example.net"))
            .collect();
        let mut pool = WorkerPool::new(origins.clone(), dir.path().join("health.json"))?;
        let mut repeated = origins.clone();
        repeated.push(origins[0].clone());
        pool.replace_origins(repeated)?;
        assert_eq!(pool.origins, origins);

        let mut overflow = origins.clone();
        overflow.push("https://overflow.example.net".into());
        assert!(pool.replace_origins(overflow).is_err());
        assert_eq!(pool.origins, origins);
        Ok(())
    }
    #[test]
    fn reserve_workers_replace_cooled_paths_without_expanding_client_policy() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let checkpoint = dir.path().join("health.json");
        let mut origins: Vec<String> = (0..25)
            .map(|index| format!("https://worker-{index}.owner.workers.dev"))
            .collect();
        origins.push("https://tunnel.example.net".into());
        let mut pool = WorkerPool::new(origins.clone(), checkpoint.clone())?;
        let initial = pool.available_at(100);
        assert_eq!(initial.len(), super::super::MAX_POLICY_ORIGINS);
        assert_eq!(initial[0], "https://tunnel.example.net");
        assert!(initial.contains(&origins[6]));
        assert!(!initial.contains(&origins[7]));
        pool.health[0].observe(429, "error code: 1027", None, 100);
        let replacement = pool.available_at(100);
        assert_eq!(replacement.len(), super::super::MAX_POLICY_ORIGINS);
        assert!(!replacement.contains(&origins[0]));
        assert!(replacement.contains(&origins[7]));
        crate::replace_private_file(&checkpoint, &serde_json::to_vec(&pool.health)?)?;
        let restored = WorkerPool::new(origins, checkpoint)?;
        assert_eq!(restored.health.len(), 25);
        assert_eq!(restored.available_at(100), replacement);
        assert_eq!(restored.available_at(86_405), initial);
        Ok(())
    }
    #[test]
    fn untrusted_non_worker_origins_are_not_probed() {
        for origin in [
            "http://one.workers.dev",
            "https://workers.dev.evil.test",
            "https://one.workers.dev/secret",
            "https://user@one.workers.dev",
        ] {
            assert!(!worker_origin(origin));
        }
        assert!(worker_origin("https://one.owner.workers.dev"));
    }
    #[test]
    fn checkpoint_retains_account_cooldown_and_keeps_tunnel_available() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let checkpoint = dir.path().join("health.json");
        let origins = vec![
            "https://tunnel.example.net".into(),
            "https://one.owner.workers.dev".into(),
            "https://two.owner.workers.dev".into(),
        ];
        let mut pool = WorkerPool::new(origins.clone(), checkpoint.clone())?;
        pool.health[0].observe(429, "Error 1027", None, utc_now());
        crate::replace_private_file(&checkpoint, &serde_json::to_vec(&pool.health)?)?;
        let restored = WorkerPool::new(origins, checkpoint)?;
        assert_eq!(
            restored.available_origins(),
            vec![
                "https://tunnel.example.net",
                "https://two.owner.workers.dev"
            ]
        );
        assert_eq!(restored.available_at(next_reset(utc_now())).len(), 3);
        Ok(())
    }
}
