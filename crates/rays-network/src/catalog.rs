//! A validated collection of independent server profiles and authenticated probe selection.
use crate::profile::Profile;
use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, time::Duration};
use tokio::sync::Semaphore;

const MAX_CATALOG_BYTES: usize = 1024 * 1024;
const MAX_SERVERS: usize = 16;
const MAX_PARALLEL_PROBES: usize = 4;
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub version: u32,
    pub servers: Vec<ServerEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_server: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerEntry {
    pub id: String,
    pub profile: Profile,
}

pub struct ServerSelection {
    pub id: String,
    pub profile: Profile,
    pub latency: Duration,
}

impl std::fmt::Debug for Catalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Catalog")
            .field(
                "servers",
                &self
                    .servers
                    .iter()
                    .map(|entry| &entry.id)
                    .collect::<Vec<_>>(),
            )
            .field("manual_server", &self.manual_server)
            .finish()
    }
}

impl std::fmt::Debug for ServerEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerEntry")
            .field("id", &self.id)
            .field("profile", &"[REDACTED]")
            .finish()
    }
}

impl Catalog {
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() <= MAX_CATALOG_BYTES, "catalog too large");
        let catalog: Self = serde_json::from_str(text)?;
        catalog.validate()?;
        Ok(catalog)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "unsupported catalog version");
        ensure!(
            (1..=MAX_SERVERS).contains(&self.servers.len()),
            "catalog must contain 1..=16 servers"
        );
        let mut ids = HashSet::with_capacity(self.servers.len());
        for server in &self.servers {
            ensure!(
                !server.id.is_empty()
                    && server.id.len() <= 64
                    && server.id.trim() == server.id
                    && ids.insert(server.id.as_str()),
                "duplicate or invalid server id"
            );
            server
                .profile
                .validate()
                .with_context(|| format!("invalid profile for server {}", server.id))?;
        }
        if let Some(manual) = &self.manual_server {
            ensure!(ids.contains(manual.as_str()), "unknown manual server id");
        }
        Ok(())
    }

    /// Selects the lowest-latency server whose pinned Noise identity authenticates a real probe.
    /// Manual selection probes only the named profile and returns its failure without fallback.
    pub async fn choose_server(&self) -> Result<ServerSelection> {
        self.validate()?;
        if let Some(id) = &self.manual_server {
            let entry = self
                .servers
                .iter()
                .find(|entry| &entry.id == id)
                .ok_or_else(|| anyhow!("manual server is missing"))?;
            let (profile, latency) = probe(&entry.profile)
                .await
                .with_context(|| format!("manual server {id} probe failed"))?;
            return Ok(ServerSelection {
                id: entry.id.clone(),
                profile,
                latency,
            });
        }

        let permits = std::sync::Arc::new(Semaphore::new(MAX_PARALLEL_PROBES));
        let results = futures_util::future::join_all(self.servers.iter().map(|entry| {
            let permits = permits.clone();
            async move {
                let permit = permits
                    .acquire_owned()
                    .await
                    .map_err(|_| anyhow!("probe scheduler closed"))?;
                let result = probe(&entry.profile).await;
                drop(permit);
                result.map(|(profile, latency)| (entry, profile, latency))
            }
        }))
        .await;
        results
            .into_iter()
            .filter_map(Result::ok)
            .min_by_key(|(_, _, latency)| *latency)
            .map(|(entry, profile, latency)| ServerSelection {
                id: entry.id.clone(),
                profile,
                latency,
            })
            .ok_or_else(|| anyhow!("no catalog server passed authenticated probing"))
    }
}

async fn probe(profile: &Profile) -> Result<(Profile, Duration)> {
    tokio::time::timeout(PROBE_TIMEOUT, async {
        let refreshed = profile.refresh_policy().await?;
        refreshed.ensure_policy_current()?;
        let latency = crate::client::probe_profile(&refreshed).await?;
        Ok::<_, anyhow::Error>((refreshed, latency))
    })
    .await
    .map_err(|_| anyhow!("authenticated probe timed out"))?
}
