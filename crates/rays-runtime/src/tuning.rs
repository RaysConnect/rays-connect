//! Read-only Linux network diagnostics and narrowly scoped, reversible sysctl tuning.
//!
//! The writable key set is intentionally fixed. No tuning is applied unless the caller supplies
//! a reviewed plan and an explicit checkpoint path.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};
use thiserror::Error;

const PLAN_VERSION: u64 = 1;
const BACKLOG_FLOOR: u64 = 4096;
const MAX_TUNING_JSON: usize = 16 * 1024;

#[derive(Debug, Error)]
pub enum TuningError {
    #[error("Linux host tuning is supported only on Linux")]
    UnsupportedPlatform,
    #[error("applying host tuning requires effective root privileges")]
    RootRequired,
    #[error("invalid or unsupported tuning plan")]
    InvalidPlan,
    #[error("invalid or unsupported rollback checkpoint")]
    InvalidCheckpoint,
    #[error("tuning plan is stale; host values changed after diagnosis")]
    StalePlan,
    #[error("sysctl read or write failed")]
    Io(#[from] std::io::Error),
    #[error("checkpoint JSON is invalid")]
    Json(#[from] serde_json::Error),
    #[error("rollback left {0} setting(s) unchanged because their values no longer match")]
    RollbackConflict(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostics {
    pub tcp_mtu_probing: u64,
    pub somaxconn: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub key: String,
    pub observed: u64,
    pub value: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub version: u64,
    pub changes: Vec<Change>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CheckpointEntry {
    key: String,
    previous: u64,
    applied: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Checkpoint {
    version: u64,
    entries: Vec<CheckpointEntry>,
}

impl Diagnostics {
    /// Read only the two allowlisted TCP settings used by the tuning plan.
    pub fn read() -> Result<Self, TuningError> {
        ensure_linux()?;
        Self::read_at(Path::new("/proc/sys"))
    }

    fn read_at(root: &Path) -> Result<Self, TuningError> {
        Ok(Self {
            tcp_mtu_probing: read_setting(root, "net/ipv4/tcp_mtu_probing")?,
            somaxconn: read_setting(root, "net/core/somaxconn")?,
        })
    }
}

impl Plan {
    /// Create a conservative plan: enable blackhole-triggered TCP PLPMTUD only when disabled,
    /// and raise the listen backlog cap to 4096 only when currently lower.
    pub fn conservative(diagnostics: &Diagnostics) -> Self {
        let mut changes = Vec::new();
        if diagnostics.tcp_mtu_probing == 0 {
            changes.push(Change {
                key: "net/ipv4/tcp_mtu_probing".into(),
                observed: 0,
                value: 1,
            });
        }
        if diagnostics.somaxconn < BACKLOG_FLOOR {
            changes.push(Change {
                key: "net/core/somaxconn".into(),
                observed: diagnostics.somaxconn,
                value: BACKLOG_FLOOR,
            });
        }
        Self {
            version: PLAN_VERSION,
            changes,
        }
    }

    pub fn to_json(&self) -> Result<String, TuningError> {
        validate_plan(self)?;
        let changes: Vec<_> = self
            .changes
            .iter()
            .map(|change| {
                serde_json::json!({
                    "key": change.key,
                    "observed": change.observed,
                    "value": change.value
                })
            })
            .collect();
        Ok(serde_json::to_string_pretty(&serde_json::json!({
            "version": self.version,
            "changes": changes
        }))?)
    }

    pub fn from_json(input: &str) -> Result<Self, TuningError> {
        if input.len() > MAX_TUNING_JSON {
            return Err(TuningError::InvalidPlan);
        }
        let value: serde_json::Value = serde_json::from_str(input)?;
        exact_fields(&value, &["version", "changes"])?;
        let version = value["version"].as_u64().ok_or(TuningError::InvalidPlan)?;
        let rows = value["changes"]
            .as_array()
            .ok_or(TuningError::InvalidPlan)?;
        if rows.len() > 2 {
            return Err(TuningError::InvalidPlan);
        }
        let mut changes = Vec::with_capacity(rows.len());
        for row in rows {
            exact_fields(row, &["key", "observed", "value"])?;
            changes.push(Change {
                key: row["key"]
                    .as_str()
                    .ok_or(TuningError::InvalidPlan)?
                    .to_owned(),
                observed: row["observed"].as_u64().ok_or(TuningError::InvalidPlan)?,
                value: row["value"].as_u64().ok_or(TuningError::InvalidPlan)?,
            });
        }
        let plan = Self { version, changes };
        validate_plan(&plan)?;
        Ok(plan)
    }
}

/// Apply an explicit plan to Linux `/proc/sys`, requiring effective root. A mode-0600 rollback
/// checkpoint is published before any sysctl write. Existing checkpoints are never overwritten.
pub fn apply(plan: &Plan, checkpoint_path: &Path) -> Result<(), TuningError> {
    require_apply_privileges(cfg!(target_os = "linux"), effective_uid())?;
    apply_at(plan, checkpoint_path, Path::new("/proc/sys"))
}

/// Restore values from a previous checkpoint only if the live value still equals the value this
/// plan applied. This avoids overwriting operator changes made after the tuning run.
pub fn rollback(checkpoint_path: &Path) -> Result<(), TuningError> {
    require_apply_privileges(cfg!(target_os = "linux"), effective_uid())?;
    rollback_at(checkpoint_path, Path::new("/proc/sys"))
}

fn apply_at(plan: &Plan, checkpoint_path: &Path, root: &Path) -> Result<(), TuningError> {
    apply_at_with_write(plan, checkpoint_path, root, write_setting)
}

fn apply_at_with_write(
    plan: &Plan,
    checkpoint_path: &Path,
    root: &Path,
    mut write: impl FnMut(&Path, &str, u64) -> Result<(), TuningError>,
) -> Result<(), TuningError> {
    validate_plan(plan)?;
    for change in &plan.changes {
        if read_setting(root, &change.key)? != change.observed {
            return Err(TuningError::StalePlan);
        }
    }
    let checkpoint = Checkpoint {
        version: PLAN_VERSION,
        entries: plan
            .changes
            .iter()
            .map(|change| CheckpointEntry {
                key: change.key.clone(),
                previous: change.observed,
                applied: change.value,
            })
            .collect(),
    };
    publish_new(checkpoint_path, &checkpoint_json(&checkpoint)?)?;

    for change in &plan.changes {
        if let Err(write_error) = write(root, &change.key, change.value) {
            let rollback_result = rollback_at(checkpoint_path, root);
            return match rollback_result {
                Ok(()) => Err(write_error),
                Err(TuningError::RollbackConflict(conflicts)) => {
                    Err(TuningError::RollbackConflict(conflicts))
                }
                Err(error) => Err(error),
            };
        }
    }
    Ok(())
}

fn rollback_at(checkpoint_path: &Path, root: &Path) -> Result<(), TuningError> {
    let input = read_bounded_string(checkpoint_path, MAX_TUNING_JSON)
        .map_err(|_| TuningError::InvalidCheckpoint)?;
    let checkpoint = parse_checkpoint(&input)?;
    let mut conflicts = 0;
    for entry in checkpoint.entries.iter().rev() {
        let current = read_setting(root, &entry.key)?;
        if current == entry.applied {
            write_setting(root, &entry.key, entry.previous)?;
        } else if current != entry.previous {
            conflicts += 1;
        }
    }
    if conflicts == 0 {
        Ok(())
    } else {
        Err(TuningError::RollbackConflict(conflicts))
    }
}

fn validate_plan(plan: &Plan) -> Result<(), TuningError> {
    if plan.version != PLAN_VERSION || plan.changes.len() > 2 {
        return Err(TuningError::InvalidPlan);
    }
    let mut seen = std::collections::HashSet::new();
    for change in &plan.changes {
        if !seen.insert(change.key.as_str()) {
            return Err(TuningError::InvalidPlan);
        }
        match change.key.as_str() {
            "net/ipv4/tcp_mtu_probing" if change.observed == 0 && change.value == 1 => {}
            "net/core/somaxconn"
                if change.observed < BACKLOG_FLOOR && change.value == BACKLOG_FLOOR => {}
            _ => return Err(TuningError::InvalidPlan),
        }
    }
    Ok(())
}

fn checkpoint_json(checkpoint: &Checkpoint) -> Result<String, TuningError> {
    let entries: Vec<_> = checkpoint
        .entries
        .iter()
        .map(|entry| {
            serde_json::json!({
                "key": entry.key,
                "previous": entry.previous,
                "applied": entry.applied
            })
        })
        .collect();
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "version": checkpoint.version,
        "entries": entries
    }))?)
}

fn parse_checkpoint(input: &str) -> Result<Checkpoint, TuningError> {
    let value: serde_json::Value = serde_json::from_str(input)?;
    exact_fields(&value, &["version", "entries"])?;
    let version = value["version"]
        .as_u64()
        .ok_or(TuningError::InvalidCheckpoint)?;
    let rows = value["entries"]
        .as_array()
        .ok_or(TuningError::InvalidCheckpoint)?;
    if version != PLAN_VERSION || rows.len() > 2 {
        return Err(TuningError::InvalidCheckpoint);
    }
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        exact_fields(row, &["key", "previous", "applied"])?;
        entries.push(CheckpointEntry {
            key: row["key"]
                .as_str()
                .ok_or(TuningError::InvalidCheckpoint)?
                .into(),
            previous: row["previous"]
                .as_u64()
                .ok_or(TuningError::InvalidCheckpoint)?,
            applied: row["applied"]
                .as_u64()
                .ok_or(TuningError::InvalidCheckpoint)?,
        });
    }
    let plan = Plan {
        version,
        changes: entries
            .iter()
            .map(|entry| Change {
                key: entry.key.clone(),
                observed: entry.previous,
                value: entry.applied,
            })
            .collect(),
    };
    validate_plan(&plan).map_err(|_| TuningError::InvalidCheckpoint)?;
    Ok(Checkpoint { version, entries })
}

fn exact_fields(value: &serde_json::Value, expected: &[&str]) -> Result<(), TuningError> {
    let object = value.as_object().ok_or(TuningError::InvalidPlan)?;
    if object.len() != expected.len() || expected.iter().any(|key| !object.contains_key(*key)) {
        return Err(TuningError::InvalidPlan);
    }
    Ok(())
}

fn read_setting(root: &Path, key: &str) -> Result<u64, TuningError> {
    let path = setting_path(root, key)?;
    let value = fs::read_to_string(path)?;
    value.trim().parse().map_err(|_| TuningError::InvalidPlan)
}

fn read_bounded_string(path: &Path, limit: usize) -> Result<String, std::io::Error> {
    use std::io::Read;
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "tuning file exceeds size limit",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

fn write_setting(root: &Path, key: &str, value: u64) -> Result<(), TuningError> {
    let path = setting_path(root, key)?;
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.write_all(format!("{value}\n").as_bytes())?;
    file.flush()?;
    Ok(())
}

fn setting_path(root: &Path, key: &str) -> Result<PathBuf, TuningError> {
    let relative = match key {
        "net/ipv4/tcp_mtu_probing" => "net/ipv4/tcp_mtu_probing",
        "net/core/somaxconn" => "net/core/somaxconn",
        _ => return Err(TuningError::InvalidPlan),
    };
    Ok(root.join(relative))
}

fn publish_new(path: &Path, contents: &str) -> Result<(), TuningError> {
    let parent = normalized_parent(path);
    fs::create_dir_all(parent)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    if let Ok(directory) = fs::File::open(parent) {
        directory.sync_all()?;
    }
    Ok(())
}

fn normalized_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn ensure_linux() -> Result<(), TuningError> {
    if cfg!(target_os = "linux") {
        Ok(())
    } else {
        Err(TuningError::UnsupportedPlatform)
    }
}

fn require_apply_privileges(is_linux: bool, effective_uid: u32) -> Result<(), TuningError> {
    if !is_linux {
        return Err(TuningError::UnsupportedPlatform);
    }
    if effective_uid != 0 {
        return Err(TuningError::RootRequired);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and does not retain pointers.
    unsafe { libc::geteuid() }
}

#[cfg(not(target_os = "linux"))]
fn effective_uid() -> u32 {
    u32::MAX
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, fs};
    use tempfile::tempdir;

    fn fixture(root: &Path, mtu: &str, backlog: &str) {
        fs::create_dir_all(root.join("net/ipv4")).unwrap();
        fs::create_dir_all(root.join("net/core")).unwrap();
        fs::write(root.join("net/ipv4/tcp_mtu_probing"), mtu).unwrap();
        fs::write(root.join("net/core/somaxconn"), backlog).unwrap();
    }

    #[test]
    fn diagnostics_and_plan_preserve_values_above_the_safe_floor() {
        let dir = tempdir().unwrap();
        fixture(dir.path(), "0\n", "8192\n");
        let observed = Diagnostics::read_at(dir.path()).unwrap();
        assert_eq!(
            observed,
            Diagnostics {
                tcp_mtu_probing: 0,
                somaxconn: 8192
            }
        );
        let plan = Plan::conservative(&observed);
        assert_eq!(
            plan.changes,
            vec![Change {
                key: "net/ipv4/tcp_mtu_probing".into(),
                observed: 0,
                value: 1
            }]
        );
    }

    #[test]
    fn applies_only_explicit_allowlisted_changes_and_rolls_back_idempotently() {
        let dir = tempdir().unwrap();
        fixture(dir.path(), "0\n", "1024\n");
        let observed = Diagnostics::read_at(dir.path()).unwrap();
        let plan = Plan::conservative(&observed);
        let checkpoint = dir.path().join("checkpoint.json");
        apply_at(&plan, &checkpoint, dir.path()).unwrap();
        assert_eq!(
            read_setting(dir.path(), "net/ipv4/tcp_mtu_probing").unwrap(),
            1
        );
        assert_eq!(
            read_setting(dir.path(), "net/core/somaxconn").unwrap(),
            4096
        );
        rollback_at(&checkpoint, dir.path()).unwrap();
        rollback_at(&checkpoint, dir.path()).unwrap();
        assert_eq!(
            read_setting(dir.path(), "net/ipv4/tcp_mtu_probing").unwrap(),
            0
        );
        assert_eq!(
            read_setting(dir.path(), "net/core/somaxconn").unwrap(),
            1024
        );
    }

    #[test]
    fn stale_values_and_unknown_keys_are_rejected_without_writes() {
        let dir = tempdir().unwrap();
        fixture(dir.path(), "0\n", "1024\n");
        let plan = Plan::conservative(&Diagnostics::read_at(dir.path()).unwrap());
        fs::write(dir.path().join("net/ipv4/tcp_mtu_probing"), "2\n").unwrap();
        let checkpoint = dir.path().join("checkpoint.json");
        assert!(matches!(
            apply_at(&plan, &checkpoint, dir.path()),
            Err(TuningError::StalePlan)
        ));
        assert!(!checkpoint.exists());
        assert!(Plan::from_json(
            r#"{"version":1,"changes":[{"key":"net/ipv4/ip_forward","observed":0,"value":1}]}"#
        )
        .is_err());
        assert!(Plan::from_json(r#"{"version":1,"changes":[],"extra":true}"#).is_err());
        assert!(Plan::from_json(&" ".repeat(MAX_TUNING_JSON + 1)).is_err());
    }

    #[test]
    fn partial_apply_failure_rolls_back_prior_write() {
        let dir = tempdir().unwrap();
        fixture(dir.path(), "0\n", "1024\n");
        let plan = Plan::conservative(&Diagnostics::read_at(dir.path()).unwrap());
        let checkpoint = dir.path().join("checkpoint.json");
        let attempts = Cell::new(0);
        let error = apply_at_with_write(&plan, &checkpoint, dir.path(), |root, key, value| {
            if attempts.get() == 1 {
                return Err(TuningError::Io(std::io::Error::other(
                    "fixture write failure",
                )));
            }
            attempts.set(attempts.get() + 1);
            write_setting(root, key, value)
        });
        assert!(error.is_err());
        assert_eq!(
            read_setting(dir.path(), "net/ipv4/tcp_mtu_probing").unwrap(),
            0
        );
        assert_eq!(
            read_setting(dir.path(), "net/core/somaxconn").unwrap(),
            1024
        );
    }

    #[test]
    fn rollback_preserves_values_changed_by_an_operator() {
        let dir = tempdir().unwrap();
        fixture(dir.path(), "0\n", "1024\n");
        let plan = Plan::conservative(&Diagnostics::read_at(dir.path()).unwrap());
        let checkpoint = dir.path().join("checkpoint.json");
        apply_at(&plan, &checkpoint, dir.path()).unwrap();
        fs::write(dir.path().join("net/core/somaxconn"), "9000\n").unwrap();
        assert!(matches!(
            rollback_at(&checkpoint, dir.path()),
            Err(TuningError::RollbackConflict(1))
        ));
        assert_eq!(
            read_setting(dir.path(), "net/core/somaxconn").unwrap(),
            9000
        );
        assert_eq!(
            read_setting(dir.path(), "net/ipv4/tcp_mtu_probing").unwrap(),
            0
        );
    }

    #[test]
    fn checkpoint_parser_rejects_untrusted_paths() {
        let input =
            r#"{"version":1,"entries":[{"key":"../../etc/passwd","previous":0,"applied":1}]}"#;
        assert!(parse_checkpoint(input).is_err());
    }

    #[test]
    fn writes_require_linux_and_root() {
        assert!(matches!(
            require_apply_privileges(false, 0),
            Err(TuningError::UnsupportedPlatform)
        ));
        assert!(matches!(
            require_apply_privileges(true, 1000),
            Err(TuningError::RootRequired)
        ));
        assert!(require_apply_privileges(true, 0).is_ok());
    }
}
