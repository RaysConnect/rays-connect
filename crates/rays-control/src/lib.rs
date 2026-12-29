//! Small, self-contained control plane. All state-changing quota and lease operations
//! are serialized in SQLite transactions; observed traffic destinations are never stored.
pub mod cloudflare;
pub mod warp_routing;
pub mod worker_accounts;

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post, put},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{
    backup::Backup, params, Connection, OpenFlags, OptionalExtension, TransactionBehavior,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    path::Path as FsPath,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use thiserror::Error;

const MAX_BODY: usize = 16 * 1024;
const SESSION_SECS: i64 = 8 * 60 * 60;
const LOGIN_WINDOW_SECS: i64 = 60;
const LOGIN_ATTEMPTS_PER_WINDOW: u32 = 20;
const MAX_PENDING_ENROLLMENTS_PER_USER: i64 = 100;
const MAX_PENDING_ENROLLMENTS_TOTAL: i64 = 10_000;
const MAX_REGISTERED_DEVICES_PER_USER: i64 = 1_000;
const MAX_REGISTERED_DEVICES_TOTAL: i64 = 100_000;
const MAX_PENDING_ALLOWANCES_PER_DEVICE: i64 = 10_000;
const MAX_PENDING_ALLOWANCES_TOTAL: i64 = 100_000;
const MAX_USERS_TOTAL: i64 = 100_000;
const MAX_RETAINED_SETTLED_ALLOWANCES: i64 = 1_000_000;
const SETTLED_ALLOWANCE_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;
const MIN_RECONCILE_AGE_SECS: i64 = 5 * 60;

type DeviceQuotaRow = (
    String,
    i64,
    i64,
    bool,
    Option<i64>,
    Option<u32>,
    Option<i64>,
);
type DeviceActivationRow = (Option<i64>, Option<u32>, Option<i64>);
type LeaseAdmissionRow = (String, i64, Option<i64>, Option<u32>, Option<i64>);
type TotpClock = Arc<dyn Fn() -> i64 + Send + Sync>;

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("invalid configuration or data: {0}")]
    Invalid(String),
    #[error("password hashing failed")]
    Hash,
    #[error("filesystem operation failed")]
    Io(#[from] std::io::Error),
}
#[derive(Clone)]
pub struct ControlStore {
    db: Arc<Mutex<Connection>>,
    access_revision: Arc<AtomicU64>,
    warp: Arc<warp_routing::WarpState>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceAccessSnapshot {
    pub revision: u64,
    pub valid_until: Option<i64>,
}
impl ControlStore {
    pub fn access_revision(&self) -> u64 {
        self.access_revision.load(Ordering::Acquire)
    }
    /// Call while holding the transaction that changes device access state.
    pub fn invalidate_access_state(&self) {
        self.access_revision.fetch_add(1, Ordering::AcqRel);
    }
    /// Opens the control database and restricts its file mode to 0600 on Unix.
    ///
    /// Callers must place the database in a parent directory that is private to the
    /// service account (for example, mode 0700). The path checks protect against
    /// ordinary symlink and ownership mistakes, but are not race-proof if another
    /// account can modify the parent directory while this method is opening it.
    pub fn open(path: impl AsRef<FsPath>) -> Result<Self, ControlError> {
        let path = path.as_ref();
        if path == FsPath::new(":memory:") {
            return Self::init(Connection::open(path)?);
        }
        ensure_private_database_file(path)?;
        let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        c.busy_timeout(std::time::Duration::from_secs(5))?;
        Self::init(c)
    }
    pub fn open_in_memory() -> Result<Self, ControlError> {
        Self::init(Connection::open_in_memory()?)
    }

    /// Creates a consistent SQLite online backup at a new path. It includes committed WAL
    /// contents, refuses to overwrite an existing destination, and publishes the file only after
    /// the backup completes and passes SQLite's integrity check.
    pub fn backup_to(&self, destination: impl AsRef<FsPath>) -> Result<(), ControlError> {
        let destination = destination.as_ref();
        if destination.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "backup destination already exists",
            )
            .into());
        }
        let parent = backup_parent(destination);
        let name = destination
            .file_name()
            .ok_or_else(|| ControlError::Invalid("backup destination must be a file".into()))?
            .to_string_lossy();
        let temporary = parent.join(format!(".{name}.backup-{}.tmp", uuid::Uuid::new_v4()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        drop(options.open(&temporary)?);

        let result = self.write_backup_file(&temporary);
        if let Err(error) = result {
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
        match fs::hard_link(&temporary, destination) {
            Ok(()) => fs::remove_file(&temporary)?,
            Err(error) => {
                let _ = fs::remove_file(&temporary);
                return Err(error.into());
            }
        }
        #[cfg(unix)]
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    }

    fn write_backup_file(&self, path: &FsPath) -> Result<(), ControlError> {
        {
            let source = self.db.lock().unwrap();
            let mut destination = Connection::open(path)?;
            let backup = Backup::new(&source, &mut destination)?;
            backup.run_to_completion(128, std::time::Duration::from_millis(20), None)?;
        }
        let verified = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let integrity: String = verified.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if integrity != "ok" {
            return Err(ControlError::Invalid(
                "backup integrity check failed".into(),
            ));
        }
        drop(verified);
        // FlushFileBuffers requires a handle with write access on Windows.
        OpenOptions::new().write(true).open(path)?.sync_all()?;
        Ok(())
    }
    fn init(c: Connection) -> Result<Self, ControlError> {
        c.pragma_update(None, "foreign_keys", "ON")?;
        c.pragma_update(None, "journal_mode", "WAL")?;
        c.execute_batch("CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,name TEXT NOT NULL,quota_bytes INTEGER NOT NULL CHECK(quota_bytes>=0),quota_unlimited INTEGER NOT NULL DEFAULT 0 CHECK(quota_unlimited IN (0,1)),used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0),expires_at INTEGER,max_devices INTEGER NOT NULL CHECK(max_devices BETWEEN 1 AND 100),duration_seconds INTEGER,activated_at INTEGER);
        CREATE TABLE IF NOT EXISTS enrollments(token_hash BLOB PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires_at INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,public_key TEXT NOT NULL UNIQUE,token_hash BLOB,created_at INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS leases(lease_id TEXT PRIMARY KEY,device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,expires_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(token_hash BLOB PRIMARY KEY,expires_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS totp_state(id INTEGER PRIMARY KEY CHECK(id=1),last_step INTEGER NOT NULL,seed_hash BLOB);
        CREATE TABLE IF NOT EXISTS allowances(id TEXT PRIMARY KEY,device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,reserved_bytes INTEGER NOT NULL CHECK(reserved_bytes>0),actual_bytes INTEGER,created_at INTEGER NOT NULL,reconciled INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX IF NOT EXISTS allowances_pending ON allowances(device_id,actual_bytes);
        CREATE INDEX IF NOT EXISTS allowances_unsettled ON allowances(device_id) WHERE actual_bytes IS NULL;
        CREATE INDEX IF NOT EXISTS allowances_settled_retention ON allowances(created_at DESC,id DESC) WHERE actual_bytes IS NOT NULL;
        CREATE INDEX IF NOT EXISTS leases_expiry ON leases(expires_at);
        CREATE INDEX IF NOT EXISTS leases_device ON leases(device_id);
        CREATE INDEX IF NOT EXISTS devices_user ON devices(user_id);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,happened_at INTEGER NOT NULL,action TEXT NOT NULL,subject_id TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS policy_meta(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL);
        INSERT OR IGNORE INTO policy_meta(id,version) VALUES(1,0);")?;
        // Compact daily counters survive allowance retention; update in the same quota transaction.
        c.execute_batch("CREATE TABLE IF NOT EXISTS usage_tracking(id INTEGER PRIMARY KEY CHECK(id=1),started_at INTEGER NOT NULL);
        INSERT OR IGNORE INTO usage_tracking VALUES(1,unixepoch());
        CREATE TABLE IF NOT EXISTS user_daily_usage(user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,day INTEGER NOT NULL,bytes INTEGER NOT NULL CHECK(bytes>=0),PRIMARY KEY(user_id,day));
        CREATE TRIGGER IF NOT EXISTS users_daily_usage AFTER UPDATE OF used_bytes ON users WHEN NEW.used_bytes>OLD.used_bytes BEGIN
          INSERT INTO user_daily_usage(user_id,day,bytes) VALUES(NEW.id,CAST(unixepoch()/86400 AS INTEGER)*86400,NEW.used_bytes-OLD.used_bytes)
          ON CONFLICT(user_id,day) DO UPDATE SET bytes=bytes+excluded.bytes;
        END;")?;
        let has_reconciled_column: bool = {
            let mut statement = c.prepare("PRAGMA table_info(allowances)")?;
            let names = statement.query_map([], |r| r.get::<_, String>(1))?;
            names
                .collect::<Result<Vec<_>, _>>()?
                .iter()
                .any(|name| name == "reconciled")
        };
        if !has_reconciled_column {
            c.execute(
                "ALTER TABLE allowances ADD COLUMN reconciled INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        for (column, declaration) in [("duration_seconds", "INTEGER"), ("activated_at", "INTEGER")]
        {
            let has_column: bool = {
                let mut statement = c.prepare("PRAGMA table_info(users)")?;
                let names = statement.query_map([], |r| r.get::<_, String>(1))?;
                names
                    .collect::<Result<Vec<_>, _>>()?
                    .iter()
                    .any(|n| n == column)
            };
            if !has_column {
                c.execute(
                    &format!("ALTER TABLE users ADD COLUMN {column} {declaration}"),
                    [],
                )?;
            }
        }
        let has_quota_unlimited: bool = {
            let mut statement = c.prepare("PRAGMA table_info(users)")?;
            let names = statement.query_map([], |r| r.get::<_, String>(1))?;
            names
                .collect::<Result<Vec<_>, _>>()?
                .iter()
                .any(|name| name == "quota_unlimited")
        };
        if !has_quota_unlimited {
            c.execute("ALTER TABLE users ADD COLUMN quota_unlimited INTEGER NOT NULL DEFAULT 0 CHECK(quota_unlimited IN (0,1))", [])?;
        }
        let has_totp_seed_hash: bool = {
            let mut statement = c.prepare("PRAGMA table_info(totp_state)")?;
            let names = statement.query_map([], |r| r.get::<_, String>(1))?;
            names
                .collect::<Result<Vec<_>, _>>()?
                .iter()
                .any(|n| n == "seed_hash")
        };
        if !has_totp_seed_hash {
            c.execute("ALTER TABLE totp_state ADD COLUMN seed_hash BLOB", [])?;
        }
        c.execute(
            "INSERT OR IGNORE INTO totp_state(id,last_step,seed_hash) VALUES(1,-1,NULL)",
            [],
        )?;
        // Upgrade databases created by early development builds.
        let has_token_hash: bool = {
            let mut statement = c.prepare("PRAGMA table_info(devices)")?;
            let names = statement.query_map([], |r| r.get::<_, String>(1))?;
            names
                .collect::<Result<Vec<_>, _>>()?
                .iter()
                .any(|n| n == "token_hash")
        };
        if !has_token_hash {
            c.execute("ALTER TABLE devices ADD COLUMN token_hash BLOB", [])?;
        }
        let has_lease_id: bool = {
            let mut statement = c.prepare("PRAGMA table_info(leases)")?;
            let names = statement.query_map([], |r| r.get::<_, String>(1))?;
            names
                .collect::<Result<Vec<_>, _>>()?
                .iter()
                .any(|n| n == "lease_id")
        };
        if !has_lease_id {
            // Leases are transient session state; old one-per-device entries can safely expire.
            c.execute_batch("DROP TABLE leases; CREATE TABLE leases(lease_id TEXT PRIMARY KEY,device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,expires_at INTEGER NOT NULL);")?;
        }
        c.execute_batch("CREATE INDEX IF NOT EXISTS leases_expiry ON leases(expires_at); CREATE INDEX IF NOT EXISTS leases_device ON leases(device_id); CREATE INDEX IF NOT EXISTS devices_user ON devices(user_id); CREATE INDEX IF NOT EXISTS allowances_unsettled ON allowances(device_id) WHERE actual_bytes IS NULL; CREATE INDEX IF NOT EXISTS allowances_settled_retention ON allowances(created_at DESC,id DESC) WHERE actual_bytes IS NOT NULL;")?;
        // The migration count and trigger installation must be atomic with respect to other
        // SQLite connections writing settled allowances. Otherwise an insert between the
        // initial count and trigger creation could be omitted from the maintained total.
        c.execute_batch("BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS settled_allowance_count(id INTEGER PRIMARY KEY CHECK(id=1),row_count INTEGER NOT NULL CHECK(row_count>=0));
            INSERT OR IGNORE INTO settled_allowance_count(id,row_count) SELECT 1,count(*) FROM allowances WHERE actual_bytes IS NOT NULL;
            CREATE TRIGGER IF NOT EXISTS allowances_count_settled_insert AFTER INSERT ON allowances WHEN NEW.actual_bytes IS NOT NULL BEGIN UPDATE settled_allowance_count SET row_count=row_count+1 WHERE id=1; END;
            CREATE TRIGGER IF NOT EXISTS allowances_count_settled_update AFTER UPDATE OF actual_bytes ON allowances WHEN OLD.actual_bytes IS NULL AND NEW.actual_bytes IS NOT NULL BEGIN UPDATE settled_allowance_count SET row_count=row_count+1 WHERE id=1; END;
            CREATE TRIGGER IF NOT EXISTS allowances_count_unsettled_update AFTER UPDATE OF actual_bytes ON allowances WHEN OLD.actual_bytes IS NOT NULL AND NEW.actual_bytes IS NULL BEGIN UPDATE settled_allowance_count SET row_count=row_count-1 WHERE id=1; END;
            CREATE TRIGGER IF NOT EXISTS allowances_count_settled_delete AFTER DELETE ON allowances WHEN OLD.actual_bytes IS NOT NULL BEGIN UPDATE settled_allowance_count SET row_count=row_count-1 WHERE id=1; END;
            COMMIT;")?;
        let warp = warp_routing::initialize(&c)?;
        Ok(Self {
            db: Arc::new(Mutex::new(c)),
            access_revision: Arc::new(AtomicU64::new(1)),
            warp,
        })
    }
    pub fn create_user(
        &self,
        name: &str,
        quota_bytes: u64,
        expires_at: Option<i64>,
        max_devices: u32,
    ) -> Result<String, ControlError> {
        self.create_user_with_duration(name, quota_bytes, expires_at, max_devices, None)
    }
    pub fn create_user_with_duration(
        &self,
        name: &str,
        quota_bytes: u64,
        expires_at: Option<i64>,
        max_devices: u32,
        duration_seconds: Option<u32>,
    ) -> Result<String, ControlError> {
        self.create_user_with_quota_unlimited(
            name,
            quota_bytes,
            false,
            expires_at,
            max_devices,
            duration_seconds,
        )
    }
    pub fn create_user_with_quota_unlimited(
        &self,
        name: &str,
        quota_bytes: u64,
        quota_unlimited: bool,
        expires_at: Option<i64>,
        max_devices: u32,
        duration_seconds: Option<u32>,
    ) -> Result<String, ControlError> {
        validate_name(name)?;
        validate_duration(duration_seconds)?;
        if quota_bytes > i64::MAX as u64 || !(1..=100).contains(&max_devices) {
            return Err(ControlError::Invalid(
                "quota or device limit out of range".into(),
            ));
        }
        let id = uuid::Uuid::new_v4().to_string();
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count: i64 = tx.query_row("SELECT count(*) FROM users", [], |r| r.get(0))?;
        if count >= MAX_USERS_TOTAL {
            return Err(ControlError::Invalid("user limit reached".into()));
        }
        tx.execute("INSERT INTO users(id,name,quota_bytes,quota_unlimited,expires_at,max_devices,duration_seconds) VALUES(?,?,?,?,?,?,?)",params![id,name,quota_bytes as i64,quota_unlimited,expires_at,max_devices,duration_seconds])?;
        audit(&tx, "user_created", &id)?;
        tx.commit()?;
        Ok(id)
    }
    pub fn issue_enrollment(&self, user: &str, ttl_seconds: u32) -> Result<String, ControlError> {
        if ttl_seconds == 0 || ttl_seconds > 86400 {
            return Err(ControlError::Invalid(
                "enrollment lifetime must be 1..86400 seconds".into(),
            ));
        }
        let raw = random_token();
        let hash = hash_token(&raw);
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expiry: Option<(Option<i64>, Option<u32>, Option<i64>)> = tx
            .query_row(
                "SELECT expires_at,duration_seconds,activated_at FROM users WHERE id=?",
                [user],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if expiry.is_none_or(|e| user_expired(e.0, e.1, e.2, now())) {
            return Err(ControlError::Invalid("unknown or expired user".into()));
        }
        let ts = now();
        tx.execute(
            "DELETE FROM enrollments WHERE used=1 OR expires_at<=?",
            [ts],
        )?;
        let per_user: i64 = tx.query_row(
            "SELECT count(*) FROM enrollments WHERE user_id=? AND used=0",
            [user],
            |r| r.get(0),
        )?;
        let total: i64 =
            tx.query_row("SELECT count(*) FROM enrollments WHERE used=0", [], |r| {
                r.get(0)
            })?;
        if per_user >= MAX_PENDING_ENROLLMENTS_PER_USER || total >= MAX_PENDING_ENROLLMENTS_TOTAL {
            return Err(ControlError::Invalid("enrollment limit reached".into()));
        }
        tx.execute(
            "INSERT INTO enrollments(token_hash,user_id,expires_at) VALUES(?,?,?)",
            params![hash, user, ts + ttl_seconds as i64],
        )?;
        audit(&tx, "enrollment_issued", user)?;
        tx.commit()?;
        Ok(raw)
    }
    pub fn reserve_usage(&self, device: &str, bytes: u64) -> Result<u64, ControlError> {
        if bytes == 0 || bytes > i64::MAX as u64 {
            return Err(ControlError::Invalid(
                "reservation must be positive and bounded".into(),
            ));
        }
        let mut c = self.db.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ts = now();
        let row: Option<DeviceQuotaRow> = tx.query_row("SELECT u.id,u.quota_bytes,u.used_bytes,u.quota_unlimited,u.expires_at,u.duration_seconds,u.activated_at FROM devices d JOIN users u ON u.id=d.user_id WHERE d.id=? AND d.revoked=0",[device],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get::<_, i64>(3)? != 0,r.get(4)?,r.get(5)?,r.get(6)?))).optional()?;
        let (uid, quota, used, quota_unlimited, expiry, duration, activated) =
            row.ok_or_else(|| ControlError::Invalid("unknown or revoked device".into()))?;
        if user_expired(expiry, duration, activated, ts) {
            return Err(ControlError::Invalid("user expired".into()));
        }
        let pending:i64=tx.query_row("SELECT COALESCE(sum(reserved_bytes),0) FROM allowances WHERE actual_bytes IS NULL AND device_id IN (SELECT id FROM devices WHERE user_id=?)",[&uid],|r|r.get(0))?;
        let next = used
            .checked_add(bytes as i64)
            .ok_or_else(|| ControlError::Invalid("quota overflow".into()))?;
        let effective_quota = if quota_unlimited { i64::MAX } else { quota };
        if next
            .checked_add(pending)
            .is_none_or(|total| total > effective_quota)
        {
            return Err(ControlError::Invalid("quota exceeded".into()));
        }
        let starts_duration = duration.is_some() && activated.is_none();
        tx.execute("UPDATE users SET used_bytes=?,activated_at=CASE WHEN duration_seconds IS NOT NULL THEN COALESCE(activated_at,?) ELSE activated_at END WHERE id=?",params![next,ts,uid])?;
        if starts_duration {
            self.invalidate_access_state();
        }
        tx.commit()?;
        Ok(next as u64)
    }
    pub fn charge(&self, device_id: &str, bytes: u64) -> Result<u64, ControlError> {
        self.reserve_usage(device_id, bytes)
    }
    /// Starts an optional duration exactly when the transport is about to consume its first allowance.
    pub fn activate_device_usage(&self, device_id: &str) -> Result<(), ControlError> {
        self.activate_device_usage_snapshot(device_id).map(|_| ())
    }
    pub fn activate_device_usage_snapshot(
        &self,
        device_id: &str,
    ) -> Result<DeviceAccessSnapshot, ControlError> {
        let mut c = self.db.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ts = now();
        let row: Option<DeviceActivationRow> = tx.query_row("SELECT u.expires_at,u.duration_seconds,u.activated_at FROM devices d JOIN users u ON u.id=d.user_id WHERE d.id=? AND d.revoked=0",[device_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        let Some((expires, duration, activated)) = row else {
            return Err(ControlError::Invalid("unknown or revoked device".into()));
        };
        if user_expired(expires, duration, activated, ts) {
            return Err(ControlError::Invalid("user expired".into()));
        }
        if duration.is_some() && activated.is_none() {
            tx.execute("UPDATE users SET activated_at=? WHERE id IN (SELECT user_id FROM devices WHERE id=?) AND activated_at IS NULL",params![ts,device_id])?;
            self.invalidate_access_state();
        }
        tx.commit()?;
        let valid_until = match (
            expires,
            duration.zip(activated.or_else(|| duration.map(|_| ts))),
        ) {
            (Some(expiry), Some((seconds, start))) => {
                Some(expiry.min(start.saturating_add(seconds as i64)))
            }
            (Some(expiry), None) => Some(expiry),
            (None, Some((seconds, start))) => Some(start.saturating_add(seconds as i64)),
            (None, None) => None,
        };
        Ok(DeviceAccessSnapshot {
            revision: self.access_revision(),
            valid_until,
        })
    }
    /// Atomically holds quota for a bounded batch of future traffic. A repeated ID is idempotent.
    pub fn reserve_allowance(
        &self,
        device_id: &str,
        reservation_id: &str,
        requested: u64,
    ) -> Result<u64, ControlError> {
        validate_id(reservation_id)?;
        if requested == 0 || requested > i64::MAX as u64 {
            return Err(ControlError::Invalid(
                "allowance request must be positive and bounded".into(),
            ));
        }
        let mut c = self.db.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ts = now();
        tx.execute(
            "DELETE FROM allowances WHERE actual_bytes IS NOT NULL AND created_at<?",
            [ts - SETTLED_ALLOWANCE_RETENTION_SECS],
        )?;
        let settled_count: i64 = tx.query_row(
            "SELECT row_count FROM settled_allowance_count WHERE id=1",
            [],
            |r| r.get(0),
        )?;
        if settled_count > MAX_RETAINED_SETTLED_ALLOWANCES {
            tx.execute("DELETE FROM allowances WHERE id IN (SELECT id FROM allowances WHERE actual_bytes IS NOT NULL ORDER BY created_at DESC,id DESC LIMIT -1 OFFSET ?)",[MAX_RETAINED_SETTLED_ALLOWANCES])?;
        }
        let existing: Option<(String, i64, Option<i64>)> = tx
            .query_row(
                "SELECT device_id,reserved_bytes,actual_bytes FROM allowances WHERE id=?",
                [reservation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((d, n, actual)) = existing {
            if d != device_id {
                return Err(ControlError::Invalid(
                    "allowance ID already belongs to another device".into(),
                ));
            }
            if actual.is_some() {
                return Err(ControlError::Invalid("allowance is already settled".into()));
            }
            return Ok(n as u64);
        }
        let row: Option<DeviceQuotaRow> = tx.query_row("SELECT u.id,u.quota_bytes,u.used_bytes,u.quota_unlimited,u.expires_at,u.duration_seconds,u.activated_at FROM devices d JOIN users u ON u.id=d.user_id WHERE d.id=? AND d.revoked=0",[device_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get::<_, i64>(3)? != 0,r.get(4)?,r.get(5)?,r.get(6)?))).optional()?;
        let (uid, quota, used, quota_unlimited, expiry, duration, activated) =
            row.ok_or_else(|| ControlError::Invalid("unknown or revoked device".into()))?;
        if user_expired(
            expiry,
            duration,
            activated.or_else(|| duration.map(|_| ts)),
            ts,
        ) {
            return Err(ControlError::Invalid("user expired".into()));
        }
        let pending:i64=tx.query_row("SELECT COALESCE(sum(a.reserved_bytes),0) FROM allowances a JOIN devices d ON d.id=a.device_id WHERE d.user_id=? AND a.actual_bytes IS NULL",[&uid],|r|r.get(0))?;
        let available = if quota_unlimited {
            i64::MAX
                .checked_sub(used)
                .and_then(|n| n.checked_sub(pending))
                .unwrap_or(0)
                .max(0) as u64
        } else {
            quota
                .checked_sub(used)
                .and_then(|n| n.checked_sub(pending))
                .unwrap_or(0)
                .max(0) as u64
        };
        let granted = requested.min(available);
        if granted > 0 {
            let device_pending: i64 = tx.query_row(
                "SELECT count(*) FROM allowances WHERE device_id=? AND actual_bytes IS NULL",
                [device_id],
                |r| r.get(0),
            )?;
            let total_pending: i64 = tx.query_row(
                "SELECT count(*) FROM allowances INDEXED BY allowances_unsettled WHERE actual_bytes IS NULL",
                [],
                |r| r.get(0),
            )?;
            if device_pending >= MAX_PENDING_ALLOWANCES_PER_DEVICE
                || total_pending >= MAX_PENDING_ALLOWANCES_TOTAL
            {
                return Err(ControlError::Invalid(
                    "pending allowance limit reached".into(),
                ));
            }
            tx.execute("INSERT INTO allowances(id,device_id,reserved_bytes,actual_bytes,created_at) VALUES(?,?,?,NULL,?)",params![reservation_id,device_id,granted as i64,ts])?;
        }
        tx.commit()?;
        Ok(granted)
    }
    /// Commits actual use and returns unused reserved bytes to shared quota. Repeated equal settlements are idempotent.
    pub fn settle_allowance(&self, reservation_id: &str, actual: u64) -> Result<u64, ControlError> {
        validate_id(reservation_id)?;
        if actual > i64::MAX as u64 {
            return Err(ControlError::Invalid("settlement out of range".into()));
        }
        let mut c = self.db.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, i64, Option<i64>, bool)> = tx
            .query_row(
                "SELECT a.device_id,a.reserved_bytes,a.actual_bytes,a.reconciled FROM allowances a WHERE a.id=?",
                [reservation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? != 0)),
            )
            .optional()?;
        let (device, reserved, settled, reconciled) =
            row.ok_or_else(|| ControlError::Invalid("unknown allowance".into()))?;
        if actual > reserved as u64 {
            return Err(ControlError::Invalid(
                "actual usage exceeds allowance".into(),
            ));
        }
        if reconciled {
            let used: i64 = tx.query_row(
                "SELECT u.used_bytes FROM users u JOIN devices d ON d.user_id=u.id WHERE d.id=?",
                [device],
                |r| r.get(0),
            )?;
            return Ok(used as u64);
        }
        if let Some(previous) = settled {
            if previous != actual as i64 {
                return Err(ControlError::Invalid(
                    "allowance already settled differently".into(),
                ));
            }
            let used: i64 = tx.query_row(
                "SELECT u.used_bytes FROM users u JOIN devices d ON d.user_id=u.id WHERE d.id=?",
                [device],
                |r| r.get(0),
            )?;
            return Ok(used as u64);
        }
        let uid: String =
            tx.query_row("SELECT user_id FROM devices WHERE id=?", [&device], |r| {
                r.get(0)
            })?;
        let (used, duration, activated): (i64, Option<u32>, Option<i64>) = tx.query_row(
            "SELECT used_bytes,duration_seconds,activated_at FROM users WHERE id=?",
            [&uid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let next = used
            .checked_add(actual as i64)
            .ok_or_else(|| ControlError::Invalid("quota overflow".into()))?;
        let activation = if actual > 0 && duration.is_some() && activated.is_none() {
            Some(now())
        } else {
            activated
        };
        tx.execute(
            "UPDATE users SET used_bytes=?,activated_at=? WHERE id=?",
            params![next, activation, uid],
        )?;
        if activation != activated {
            self.invalidate_access_state();
        }
        tx.execute(
            "UPDATE allowances SET actual_bytes=? WHERE id=? AND actual_bytes IS NULL",
            params![actual as i64, reservation_id],
        )?;
        tx.commit()?;
        Ok(next as u64)
    }
    pub fn authenticate_tunnel(&self, token: &str) -> Result<String, ControlError> {
        let c = self.db.lock().unwrap();
        c.query_row("SELECT d.id FROM devices d JOIN users u ON u.id=d.user_id WHERE d.token_hash=? AND d.revoked=0 AND (u.expires_at IS NULL OR u.expires_at>?) AND (u.duration_seconds IS NULL OR u.activated_at IS NULL OR u.activated_at+u.duration_seconds>?)", params![hash_token(token), now(),now()], |r| r.get(0)).optional()?.ok_or_else(|| ControlError::Invalid("invalid tunnel credential".into()))
    }
    pub fn device_public_key(&self, device_id: &str) -> Result<String, ControlError> {
        let c = self.db.lock().unwrap();
        c.query_row("SELECT d.public_key FROM devices d JOIN users u ON u.id=d.user_id WHERE d.id=? AND d.revoked=0 AND (u.expires_at IS NULL OR u.expires_at>?) AND (u.duration_seconds IS NULL OR u.activated_at IS NULL OR u.activated_at+u.duration_seconds>?)", params![device_id,now(),now()], |r| r.get(0)).optional()?.ok_or_else(|| ControlError::Invalid("unknown, revoked, or expired device".into()))
    }
    /// Acquire or renew a concurrent-device slot. Leases expire automatically if a client disappears.
    pub fn acquire_device_lease(
        &self,
        device: &str,
        ttl_seconds: u32,
    ) -> Result<i64, ControlError> {
        self.acquire_lease(device, device, ttl_seconds)
    }
    pub fn acquire_lease(
        &self,
        device: &str,
        lease_id: &str,
        ttl_seconds: u32,
    ) -> Result<i64, ControlError> {
        if !(1..=180).contains(&ttl_seconds) {
            return Err(ControlError::Invalid(
                "lease lifetime must be 1..180 seconds".into(),
            ));
        }
        let mut c = self.db.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<LeaseAdmissionRow> = tx.query_row("SELECT u.id,u.max_devices,u.expires_at,u.duration_seconds,u.activated_at FROM devices d JOIN users u ON u.id=d.user_id WHERE d.id=? AND d.revoked=0",[device],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
        let (uid, max, expiry, duration, activated) =
            row.ok_or_else(|| ControlError::Invalid("unknown or revoked device".into()))?;
        let ts = now();
        if user_expired(expiry, duration, activated, ts) {
            return Err(ControlError::Invalid("user expired".into()));
        }
        tx.execute("DELETE FROM leases WHERE expires_at<=?", [ts])?;
        let count:i64=tx.query_row("SELECT count(DISTINCT l.device_id) FROM leases l JOIN devices d ON d.id=l.device_id WHERE d.user_id=? AND l.device_id<>?",params![uid,device],|r|r.get(0))?;
        if count >= max {
            return Err(ControlError::Invalid(
                "concurrent device limit reached".into(),
            ));
        }
        let mut end = ts + ttl_seconds as i64;
        if let Some(expires_at) = expiry {
            end = end.min(expires_at);
        }
        if let Some((duration, activated_at)) = duration.zip(activated) {
            end = end.min(activated_at.saturating_add(duration as i64));
        }
        tx.execute("INSERT INTO leases(lease_id,device_id,expires_at) VALUES(?,?,?) ON CONFLICT(lease_id) DO UPDATE SET device_id=excluded.device_id,expires_at=excluded.expires_at",params![lease_id,device,end])?;
        tx.commit()?;
        Ok(end)
    }
    pub fn release_device_lease(&self, device: &str) -> Result<(), ControlError> {
        self.db
            .lock()
            .unwrap()
            .execute("DELETE FROM leases WHERE device_id=?", [device])?;
        Ok(())
    }
    pub fn release_lease(&self, lease_id: &str) -> Result<(), ControlError> {
        self.db
            .lock()
            .unwrap()
            .execute("DELETE FROM leases WHERE lease_id=?", [lease_id])?;
        Ok(())
    }
    pub fn revoke_device(&self, device_id: &str) -> Result<(), ControlError> {
        let mut c = self.db.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute("UPDATE devices SET revoked=1 WHERE id=?", [device_id])? == 0 {
            return Err(ControlError::Invalid("unknown device".into()));
        }
        tx.execute("DELETE FROM leases WHERE device_id=?", [device_id])?;
        audit(&tx, "device_revoked", device_id)?;
        self.invalidate_access_state();
        tx.commit()?;
        Ok(())
    }
    pub fn list_users(&self) -> Result<Vec<User>, ControlError> {
        self.list_users_page(500, 0)
    }
    pub fn list_users_page(&self, limit: u32, offset: u32) -> Result<Vec<User>, ControlError> {
        validate_page(limit, offset, 500)?;
        let c = self.db.lock().unwrap();
        let mut q=c.prepare("SELECT id,name,quota_bytes,used_bytes,expires_at,max_devices,duration_seconds,activated_at,quota_unlimited FROM users ORDER BY name,id LIMIT ? OFFSET ?")?;
        let rows = q.query_map(params![limit, offset], |r| {
            Ok(User {
                id: r.get(0)?,
                name: r.get(1)?,
                quota_bytes: nonnegative_column(r, 2)?,
                used_bytes: nonnegative_column(r, 3)?,
                expires_at: r.get(4)?,
                max_devices: r.get::<_, i64>(5)? as u32,
                duration_seconds: r.get(6)?,
                activated_at: r.get(7)?,
                quota_unlimited: r.get::<_, i64>(8)? != 0,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
    pub fn update_user(
        &self,
        id: &str,
        name: &str,
        quota: u64,
        expires_at: Option<i64>,
        max_devices: u32,
    ) -> Result<(), ControlError> {
        let duration = self.user_duration(id)?;
        self.update_user_with_duration(id, name, quota, expires_at, max_devices, duration)
    }
    pub fn update_user_with_duration(
        &self,
        id: &str,
        name: &str,
        quota: u64,
        expires_at: Option<i64>,
        max_devices: u32,
        duration_seconds: Option<u32>,
    ) -> Result<(), ControlError> {
        self.update_user_with_quota_unlimited(
            id,
            name,
            quota,
            false,
            expires_at,
            max_devices,
            duration_seconds,
        )
    }
    #[allow(clippy::too_many_arguments)] // Preserve the public quota API.
    pub fn update_user_with_quota_unlimited(
        &self,
        id: &str,
        name: &str,
        quota: u64,
        quota_unlimited: bool,
        expires_at: Option<i64>,
        max_devices: u32,
        duration_seconds: Option<u32>,
    ) -> Result<(), ControlError> {
        validate_name(name)?;
        validate_duration(duration_seconds)?;
        if quota > i64::MAX as u64 || !(1..=100).contains(&max_devices) {
            return Err(ControlError::Invalid(
                "quota or device limit out of range".into(),
            ));
        }
        let mut c = self.db.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let accounting:Option<(i64,i64)>=tx.query_row("SELECT u.used_bytes,COALESCE((SELECT sum(a.reserved_bytes) FROM allowances a JOIN devices d ON d.id=a.device_id WHERE d.user_id=u.id AND a.actual_bytes IS NULL),0) FROM users u WHERE u.id=?",[id],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        let Some((used, pending)) = accounting else {
            return Err(ControlError::Invalid("unknown user".into()));
        };
        if !quota_unlimited && (quota as i64) < used.saturating_add(pending) {
            return Err(ControlError::Invalid(
                "quota cannot be lowered below used and pending bytes".into(),
            ));
        }
        let changed=tx.execute("UPDATE users SET name=?,quota_bytes=?,quota_unlimited=?,expires_at=?,max_devices=?,duration_seconds=?,activated_at=CASE WHEN duration_seconds IS ? THEN activated_at ELSE NULL END WHERE id=?",params![name,quota as i64,quota_unlimited,expires_at,max_devices,duration_seconds,duration_seconds,id])?;
        if changed == 0 {
            return Err(ControlError::Invalid("unknown user".into()));
        }
        audit(&tx, "user_updated", id)?;
        self.invalidate_access_state();
        tx.commit()?;
        Ok(())
    }
    pub fn user_duration(&self, id: &str) -> Result<Option<u32>, ControlError> {
        self.db
            .lock()
            .unwrap()
            .query_row("SELECT duration_seconds FROM users WHERE id=?", [id], |r| {
                r.get(0)
            })
            .optional()?
            .ok_or_else(|| ControlError::Invalid("unknown user".into()))
    }
    pub fn user_quota_unlimited(&self, id: &str) -> Result<bool, ControlError> {
        self.db
            .lock()
            .unwrap()
            .query_row("SELECT quota_unlimited FROM users WHERE id=?", [id], |r| {
                Ok(r.get::<_, i64>(0)? != 0)
            })
            .optional()?
            .ok_or_else(|| ControlError::Invalid("unknown user".into()))
    }
    pub fn delete_user(&self, id: &str) -> Result<(), ControlError> {
        let mut c = self.db.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute("DELETE FROM users WHERE id=?", [id])?;
        if n == 0 {
            return Err(ControlError::Invalid("unknown user".into()));
        }
        audit(&tx, "user_deleted", id)?;
        self.invalidate_access_state();
        tx.commit()?;
        Ok(())
    }
    pub fn list_devices(&self) -> Result<Vec<Device>, ControlError> {
        self.list_devices_page(1000, 0)
    }
    pub fn list_devices_page(&self, limit: u32, offset: u32) -> Result<Vec<Device>, ControlError> {
        validate_page(limit, offset, 1000)?;
        let c = self.db.lock().unwrap();
        let mut q=c.prepare("SELECT d.id,d.user_id,d.public_key,d.created_at,d.revoked,u.name FROM devices d JOIN users u ON u.id=d.user_id ORDER BY d.created_at DESC LIMIT ? OFFSET ?")?;
        let rows = q.query_map(params![limit, offset], |r| {
            Ok(Device {
                id: r.get(0)?,
                user_id: r.get(1)?,
                public_key: r.get(2)?,
                created_at: r.get(3)?,
                revoked: r.get::<_, i64>(4)? != 0,
                user_name: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
    pub fn usage_report(&self) -> Result<Vec<UsageReport>, ControlError> {
        self.usage_report_page(500, 0)
    }
    pub fn usage_report_page(
        &self,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<UsageReport>, ControlError> {
        validate_page(limit, offset, 500)?;
        let c = self.db.lock().unwrap();
        let mut q = c.prepare(
            "SELECT u.id,u.name,u.quota_bytes,u.used_bytes,u.quota_unlimited,
             COALESCE((SELECT sum(bytes) FROM user_daily_usage WHERE user_id=u.id AND day>=CAST(unixepoch()/86400 AS INTEGER)*86400),0),
             COALESCE((SELECT sum(bytes) FROM user_daily_usage WHERE user_id=u.id AND day>=unixepoch('now','start of month')),0),
             (SELECT started_at FROM usage_tracking WHERE id=1)
             FROM users u ORDER BY u.name,u.id LIMIT ? OFFSET ?",
        )?;
        let rows = q.query_map(params![limit, offset], |r| {
            Ok(UsageReport {
                user_id: r.get(0)?,
                name: r.get(1)?,
                quota_bytes: nonnegative_column(r, 2)?,
                used_bytes: nonnegative_column(r, 3)?,
                quota_unlimited: r.get::<_, i64>(4)? != 0,
                day_bytes: nonnegative_column(r, 5)?,
                month_bytes: nonnegative_column(r, 6)?,
                tracking_since: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
    /// Returns a bounded aggregate snapshot without exposing user, device, or endpoint details.
    pub fn system_stats(&self) -> Result<SystemStats, ControlError> {
        let mut c = self.db.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let ts = now();
        let stats = tx.query_row(
            "SELECT
                (SELECT count(*) FROM users),
                (SELECT count(*) FROM devices),
                (SELECT count(*) FROM devices d JOIN users u ON u.id=d.user_id
                    WHERE d.revoked=0 AND (u.expires_at IS NULL OR u.expires_at>?)
                    AND (u.duration_seconds IS NULL OR u.activated_at IS NULL
                         OR u.activated_at+u.duration_seconds>?)),
                (SELECT count(*) FROM devices WHERE revoked<>0),
                (SELECT COALESCE(sum(used_bytes),0) FROM users),
                (SELECT COALESCE(sum(reserved_bytes),0) FROM allowances WHERE actual_bytes IS NULL),
                (SELECT count(DISTINCT l.device_id) FROM leases l
                    JOIN devices d ON d.id=l.device_id JOIN users u ON u.id=d.user_id
                    WHERE l.expires_at>? AND d.revoked=0
                    AND (u.expires_at IS NULL OR u.expires_at>?)
                    AND (u.duration_seconds IS NULL OR u.activated_at IS NULL
                         OR u.activated_at+u.duration_seconds>?)),
                (SELECT count(*) FROM allowances INDEXED BY allowances_unsettled WHERE actual_bytes IS NULL),
                (SELECT version FROM policy_meta WHERE id=1)",
            params![ts, ts, ts, ts, ts],
            |r| {
                Ok(SystemStats {
                    total_users: nonnegative_column(r, 0)?,
                    total_devices: nonnegative_column(r, 1)?,
                    active_devices: nonnegative_column(r, 2)?,
                    revoked_devices: nonnegative_column(r, 3)?,
                    consumed_quota_bytes: nonnegative_column(r, 4)?,
                    reserved_quota_bytes: nonnegative_column(r, 5)?,
                    active_leased_devices: nonnegative_column(r, 6)?,
                    pending_allowances: nonnegative_column(r, 7)?,
                    policy_version: nonnegative_column(r, 8)?,
                })
            },
        )?;
        tx.commit()?;
        Ok(stats)
    }
    pub fn audit_report(&self) -> Result<Vec<AuditEvent>, ControlError> {
        self.audit_report_page(1000, None)
    }
    pub fn audit_report_page(
        &self,
        limit: u32,
        before_id: Option<i64>,
    ) -> Result<Vec<AuditEvent>, ControlError> {
        validate_page(limit, 0, 1000)?;
        if before_id.is_some_and(|id| id <= 0) {
            return Err(ControlError::Invalid(
                "audit cursor must be positive".into(),
            ));
        }
        let c = self.db.lock().unwrap();
        let mut q = c.prepare("SELECT id,happened_at,action,subject_id FROM audit WHERE (? IS NULL OR id<?) ORDER BY id DESC LIMIT ?")?;
        let rows = q.query_map(params![before_id, before_id, limit], |r| {
            Ok(AuditEvent {
                id: r.get(0)?,
                happened_at: r.get(1)?,
                action: r.get(2)?,
                subject_id: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
    pub fn allowance_status(&self, id: &str) -> Result<Option<AllowanceStatus>, ControlError> {
        let c = self.db.lock().unwrap();
        c.query_row(
            "SELECT reserved_bytes,actual_bytes,reconciled FROM allowances WHERE id=?",
            [id],
            |r| {
                Ok(AllowanceStatus {
                    reserved_bytes: nonnegative_column(r, 0)?,
                    actual_bytes: r.get::<_, Option<i64>>(1)?.map(|v| v as u64),
                    reconciled: r.get::<_, i64>(2)? != 0,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }
    pub fn pending_allowances(
        &self,
        device_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<PendingAllowance>, ControlError> {
        self.pending_allowances_page(device_id, limit, 0)
    }
    pub fn pending_allowances_page(
        &self,
        device_id: Option<&str>,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<PendingAllowance>, ControlError> {
        if limit == 0 || limit > 500 || offset > 1_000_000 {
            return Err(ControlError::Invalid(
                "pending allowance page must use limit 1..500 and offset <= 1000000".into(),
            ));
        }
        let c = self.db.lock().unwrap();
        let mut q=c.prepare("SELECT id,device_id,reserved_bytes,created_at FROM allowances WHERE actual_bytes IS NULL AND (? IS NULL OR device_id=?) ORDER BY created_at,id LIMIT ? OFFSET ?")?;
        let rows = q.query_map(params![device_id, device_id, limit, offset], |r| {
            Ok(PendingAllowance {
                id: r.get(0)?,
                device_id: r.get(1)?,
                reserved_bytes: nonnegative_column(r, 2)?,
                created_at: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Conservatively closes an old unresolved hold. This is allowed only after its device is
    /// revoked and always charges the entire reservation; no unverified remainder is refunded.
    pub fn reconcile_pending_allowance(
        &self,
        reservation_id: &str,
        confirm_reserved_bytes: u64,
    ) -> Result<AllowanceReconciliation, ControlError> {
        validate_id(reservation_id)?;
        let mut c = self.db.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ts = now();
        let row: Option<(String, i64, Option<i64>, bool, i64, bool)> = tx
            .query_row(
                "SELECT a.device_id,a.reserved_bytes,a.actual_bytes,a.reconciled,a.created_at,d.revoked FROM allowances a JOIN devices d ON d.id=a.device_id WHERE a.id=?",
                [reservation_id],
                |r| Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get::<_, i64>(3)? != 0,
                    r.get(4)?,
                    r.get::<_, i64>(5)? != 0,
                )),
            )
            .optional()?;
        let Some((device_id, reserved, actual, reconciled, created_at, revoked)) = row else {
            return Err(ControlError::Invalid("unknown allowance".into()));
        };
        if confirm_reserved_bytes != reserved as u64 {
            return Err(ControlError::Invalid(
                "confirmation must equal the full reserved byte count".into(),
            ));
        }
        let used: i64 = tx.query_row(
            "SELECT u.used_bytes FROM users u JOIN devices d ON d.user_id=u.id WHERE d.id=?",
            [&device_id],
            |r| r.get(0),
        )?;
        if reconciled {
            tx.commit()?;
            return Ok(AllowanceReconciliation {
                charged_bytes: reserved as u64,
                used_bytes: used as u64,
                already_reconciled: true,
            });
        }
        if actual.is_some() {
            return Err(ControlError::Invalid("allowance is already settled".into()));
        }
        if !revoked || created_at > ts - MIN_RECONCILE_AGE_SECS {
            return Err(ControlError::Invalid(
                "allowance must be at least five minutes old and its device revoked".into(),
            ));
        }
        let next = used
            .checked_add(reserved)
            .ok_or_else(|| ControlError::Invalid("quota overflow".into()))?;
        tx.execute(
            "UPDATE users SET used_bytes=? WHERE id=(SELECT user_id FROM devices WHERE id=?)",
            params![next, device_id],
        )?;
        tx.execute(
            "UPDATE allowances SET actual_bytes=reserved_bytes,reconciled=1 WHERE id=? AND actual_bytes IS NULL",
            [reservation_id],
        )?;
        audit(&tx, "allowance_reconciled_full_charge", reservation_id)?;
        tx.commit()?;
        Ok(AllowanceReconciliation {
            charged_bytes: reserved as u64,
            used_bytes: next as u64,
            already_reconciled: false,
        })
    }
}

fn ensure_private_database_file(path: &FsPath) -> Result<(), ControlError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(file) => drop(file),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }

    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(ControlError::Invalid(
            "database path must be a regular non-symlink file".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // Do not chmod a database owned by a different account, even when running as root.
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err(ControlError::Invalid(
                "database file must be owned by the current account".into(),
            ));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(path, permissions)?;
        }
    }
    Ok(())
}

fn backup_parent(path: &FsPath) -> &FsPath {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| FsPath::new("."))
}
#[derive(Serialize)]
pub struct User {
    pub id: String,
    pub name: String,
    pub quota_bytes: u64,
    pub quota_unlimited: bool,
    pub used_bytes: u64,
    pub expires_at: Option<i64>,
    pub max_devices: u32,
    pub duration_seconds: Option<u32>,
    pub activated_at: Option<i64>,
}
#[derive(Serialize)]
pub struct Device {
    pub id: String,
    pub user_id: String,
    pub public_key: String,
    pub created_at: i64,
    pub revoked: bool,
    pub user_name: String,
}
#[derive(Serialize)]
pub struct UsageReport {
    pub day_bytes: u64,
    pub month_bytes: u64,
    pub tracking_since: i64,
    pub user_id: String,
    pub name: String,
    pub quota_bytes: u64,
    pub quota_unlimited: bool,
    pub used_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemStats {
    pub total_users: u64,
    pub total_devices: u64,
    pub active_devices: u64,
    pub revoked_devices: u64,
    pub consumed_quota_bytes: u64,
    pub reserved_quota_bytes: u64,
    pub active_leased_devices: u64,
    pub pending_allowances: u64,
    pub policy_version: u64,
}
#[derive(Serialize)]
pub struct AuditEvent {
    pub id: i64,
    pub happened_at: i64,
    pub action: String,
    pub subject_id: String,
}
#[derive(Serialize, Deserialize)]
pub struct AllowanceStatus {
    pub reserved_bytes: u64,
    pub actual_bytes: Option<u64>,
    pub reconciled: bool,
}
#[derive(Serialize, Deserialize)]
pub struct AllowanceReconciliation {
    pub charged_bytes: u64,
    pub used_bytes: u64,
    pub already_reconciled: bool,
}
#[derive(Serialize, Deserialize)]
pub struct PendingAllowance {
    pub id: String,
    pub device_id: String,
    pub reserved_bytes: u64,
    pub created_at: i64,
}
#[derive(Clone)]
pub struct ApiState {
    pub store: ControlStore,
    password_hash: String,
    login_window: Arc<Mutex<(i64, u32)>>,
    login_slots: Arc<tokio::sync::Semaphore>,
    policy: Option<Arc<std::sync::RwLock<PolicyConfig>>>,
    worker_accounts: Arc<std::sync::RwLock<Option<worker_accounts::WorkerAccountSender>>>,
    totp_seed: Option<Arc<Vec<u8>>>,
    totp_clock: TotpClock,
}
/// Field order matches rays-network's Endpoint in signed policy JSON.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectPolicyEndpoint {
    pub id: String,
    pub url: String,
    pub transport: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_der: Option<String>,
}

#[derive(Clone)]
struct PolicyConfig {
    direct_endpoints: Vec<DirectPolicyEndpoint>,
    key: SigningKey,
    endpoints: Vec<String>,
    version: u64,
    server_identity: Option<String>,
    transports: Vec<String>,
}
#[derive(Serialize, Deserialize)]
pub struct ClientPolicy {
    pub version: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub endpoints: Vec<String>,
    pub server_identity: Option<String>,
    pub transports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_endpoints: Vec<DirectPolicyEndpoint>,
}
impl ApiState {
    pub fn set_worker_accounts(&self, sender: worker_accounts::WorkerAccountSender) {
        *self.worker_accounts.write().unwrap() = Some(sender);
    }

    /// Returns the configured policy signing key in URL-safe Base64 without padding for
    /// out-of-band client pinning. This is absent until a policy key is configured.
    pub fn policy_public_key(&self) -> Option<String> {
        self.policy.as_ref().map(|policy| {
            URL_SAFE_NO_PAD.encode(policy.read().unwrap().key.verifying_key().to_bytes())
        })
    }

    pub fn new(store: ControlStore, admin_password: &str) -> Result<Self, ControlError> {
        if admin_password.len() < 12 {
            return Err(ControlError::Invalid(
                "admin password must be at least 12 bytes".into(),
            ));
        }
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(admin_password.as_bytes(), &salt)
            .map_err(|_| ControlError::Hash)?
            .to_string();
        Ok(Self {
            store,
            password_hash: hash,
            login_window: Arc::new(Mutex::new((now(), 0))),
            login_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            policy: None,
            worker_accounts: Arc::new(std::sync::RwLock::new(None)),
            totp_seed: None,
            totp_clock: Arc::new(now),
        })
    }
    pub fn with_totp_seed(mut self, seed_base32: &str) -> Result<Self, ControlError> {
        let normalized = seed_base32.trim_end_matches('=').to_ascii_uppercase();
        let secret = BASE32_NOPAD
            .decode(normalized.as_bytes())
            .map_err(|_| ControlError::Invalid("TOTP seed must be valid base32".into()))?;
        if !(16..=64).contains(&secret.len()) {
            return Err(ControlError::Invalid(
                "TOTP seed must decode to 16..64 bytes".into(),
            ));
        }
        let seed_hash = Sha256::digest(&secret).to_vec();
        let mut db = self.store.db.lock().unwrap();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous: Option<Vec<u8>> =
            tx.query_row("SELECT seed_hash FROM totp_state WHERE id=1", [], |r| {
                r.get(0)
            })?;
        if previous.as_deref() != Some(seed_hash.as_slice()) {
            tx.execute(
                "UPDATE totp_state SET seed_hash=?,last_step=-1 WHERE id=1",
                [seed_hash],
            )?;
        }
        tx.commit()?;
        drop(db);
        self.totp_seed = Some(Arc::new(secret));
        Ok(self)
    }
    pub fn with_policy_signing_key(
        mut self,
        key: [u8; 32],
        endpoints: Vec<String>,
    ) -> Result<Self, ControlError> {
        if endpoints.is_empty()
            || endpoints.len() > 16
            || endpoints.iter().any(|e| !valid_endpoint(e))
        {
            return Err(ControlError::Invalid(
                "policy requires 1..16 HTTPS (or loopback HTTP) endpoints".into(),
            ));
        }
        let version: u64 = self.store.db.lock().unwrap().query_row(
            "UPDATE policy_meta SET version=version+1 WHERE id=1 RETURNING version",
            [],
            |row| nonnegative_column(row, 0),
        )?;
        self.policy = Some(Arc::new(std::sync::RwLock::new(PolicyConfig {
            direct_endpoints: Vec::new(),
            key: SigningKey::from_bytes(&key),
            endpoints,
            version,
            server_identity: None,
            transports: Vec::new(),
        })));
        Ok(self)
    }
    /// Atomically publish a new signed ingress set without restarting active tunnels.
    /// Only trusted server-side provisioning calls this; no public mutation endpoint exists.
    pub fn update_policy_endpoints(&self, endpoints: Vec<String>) -> Result<bool, ControlError> {
        if endpoints.is_empty()
            || endpoints.len() > 16
            || endpoints.iter().any(|endpoint| !valid_endpoint(endpoint))
            || endpoints
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != endpoints.len()
        {
            return Err(ControlError::Invalid(
                "invalid policy endpoint update".into(),
            ));
        }
        let config = self
            .policy
            .as_ref()
            .ok_or_else(|| ControlError::Invalid("policy signing unavailable".into()))?;
        let mut config = config.write().unwrap();
        if config.endpoints == endpoints {
            return Ok(false);
        }
        let version = self.store.db.lock().unwrap().query_row(
            "UPDATE policy_meta SET version=version+1 WHERE id=1 RETURNING version",
            [],
            |row| nonnegative_column(row, 0),
        )?;
        config.endpoints = endpoints;
        config.version = version;
        Ok(true)
    }

    pub fn set_direct_policy_endpoints(
        &self,
        endpoints: Vec<DirectPolicyEndpoint>,
    ) -> Result<(), ControlError> {
        let config = self.policy.as_ref().ok_or_else(|| {
            ControlError::Invalid("direct advertisement requires a policy origin".into())
        })?;
        let mut config = config.write().unwrap();
        if config.direct_endpoints != endpoints {
            config.version = self.store.db.lock().unwrap().query_row(
                "UPDATE policy_meta SET version=version+1 WHERE id=1 RETURNING version",
                [],
                |row| nonnegative_column(row, 0),
            )?;
            config.direct_endpoints = endpoints;
        }
        Ok(())
    }

    pub fn with_policy_identity(
        mut self,
        server_identity: String,
        transports: Vec<String>,
    ) -> Result<Self, ControlError> {
        if server_identity.is_empty()
            || server_identity.len() > 256
            || server_identity.chars().any(char::is_control)
            || transports.is_empty()
            || transports.len() > 32
            || transports.iter().any(|t| {
                t.is_empty()
                    || t.len() > 64
                    || !t
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
            })
        {
            return Err(ControlError::Invalid(
                "invalid policy identity or transport catalog".into(),
            ));
        }
        let Some(existing) = self.policy.take() else {
            return Err(ControlError::Invalid(
                "configure policy signing before policy identity".into(),
            ));
        };
        let existing = existing.read().unwrap();
        self.policy = Some(Arc::new(std::sync::RwLock::new(PolicyConfig {
            direct_endpoints: existing.direct_endpoints.clone(),
            key: existing.key.clone(),
            endpoints: existing.endpoints.clone(),
            version: existing.version,
            server_identity: Some(server_identity),
            transports,
        })));
        Ok(self)
    }
}
pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/api/v1/login", post(login))
        .route("/api/v1/enroll", post(enroll))
        .route("/api/v1/users", get(users).post(create_user))
        .route("/api/v1/users/{id}", put(update_user).delete(delete_user))
        .route("/api/v1/users/{id}/enrollment", post(issue_enrollment))
        .route("/api/v1/devices", get(devices))
        .route("/api/v1/usage", get(report))
        .route("/api/v1/stats", get(stats))
        .route(
            "/api/v1/routing/warp",
            get(warp_routing::get_config).put(warp_routing::put_config),
        )
        .route("/api/v1/audit", get(audit_events))
        .route("/api/v1/allowances", get(pending_allowance_report))
        .route(
            "/api/v1/allowances/{id}/reconcile",
            post(reconcile_allowance),
        )
        .route("/api/v1/devices/{id}/revoke", post(revoke))
        .route("/api/v1/devices/{id}/usage", post(usage))
        .route("/api/v1/policy", get(signed_policy))
        .route(
            "/api/v1/cloudflare/accounts",
            get(worker_accounts_list).post(worker_accounts_upsert),
        )
        .route(
            "/api/v1/cloudflare/accounts/{id}",
            axum::routing::delete(worker_accounts_remove),
        )
        .route(
            "/api/v1/cloudflare/accounts/{id}/enabled",
            axum::routing::put(worker_accounts_set_enabled),
        )
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .with_state(Arc::new(state))
}

async fn worker_accounts_dispatch(
    s: Arc<ApiState>,
    h: HeaderMap,
    operation: worker_accounts::WorkerAccountOperation,
) -> axum::response::Response {
    if !authorized(&s, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let sender = s.worker_accounts.read().unwrap().clone();
    let Some(sender) = sender else {
        return (StatusCode::NOT_IMPLEMENTED, Json(serde_json::json!({"error":"Worker management is unavailable on this server. Update its service and enable managed Cloudflare ingress."}))).into_response();
    };
    let (reply, receiver) = tokio::sync::oneshot::channel();
    if sender
        .try_send(worker_accounts::WorkerAccountCommand { operation, reply })
        .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    match tokio::time::timeout(std::time::Duration::from_secs(40), receiver).await {
        Ok(Ok(Ok(status))) => Json(status).into_response(),
        Ok(Ok(Err(error))) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":error})),
        )
            .into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
async fn worker_accounts_list(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
) -> axum::response::Response {
    worker_accounts_dispatch(s, h, worker_accounts::WorkerAccountOperation::List).await
}
async fn worker_accounts_upsert(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Json(input): Json<worker_accounts::WorkerAccountInput>,
) -> axum::response::Response {
    worker_accounts_dispatch(s, h, worker_accounts::WorkerAccountOperation::Upsert(input)).await
}
async fn worker_accounts_set_enabled(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
    Json(input): Json<worker_accounts::WorkerAccountEnabledInput>,
) -> axum::response::Response {
    worker_accounts_dispatch(
        s,
        h,
        worker_accounts::WorkerAccountOperation::SetEnabled {
            id,
            enabled: input.enabled,
        },
    )
    .await
}
async fn worker_accounts_remove(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> axum::response::Response {
    worker_accounts_dispatch(s, h, worker_accounts::WorkerAccountOperation::Remove(id)).await
}

#[derive(Deserialize)]
struct Login {
    password: String,
    totp_code: Option<String>,
}
async fn login(State(s): State<Arc<ApiState>>, Json(v): Json<Login>) -> impl IntoResponse {
    {
        let mut window = s.login_window.lock().unwrap();
        let ts = now();
        if ts - window.0 >= LOGIN_WINDOW_SECS {
            *window = (ts, 0);
        }
        if window.1 >= LOGIN_ATTEMPTS_PER_WINDOW {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        window.1 += 1;
    }
    let Ok(permit) = s.login_slots.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let password = v.password;
    let totp_code = v.totp_code;
    let password_hash = s.password_hash.clone();
    let totp_seed = s.totp_seed.clone();
    let totp_clock = s.totp_clock.clone();
    let (valid, totp_step) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let password_valid = PasswordHash::new(&password_hash).ok().is_some_and(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        });
        let step = match (totp_seed, totp_code) {
            (Some(seed), Some(code)) => totp_matching_step(&seed, &code, totp_clock()),
            (Some(_), None) => None,
            (None, _) => Some(-1),
        };
        (password_valid, step)
    })
    .await
    .unwrap_or((false, None));
    if !valid || totp_step.is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error":"unauthorized"})),
        )
            .into_response();
    }
    let token = random_token();
    let h = hash_token(&token);
    let result = (|| -> Result<(), rusqlite::Error> {
        let mut db = s.store.db.lock().unwrap();
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(step) = totp_step.filter(|step| *step >= 0) {
            let advanced = tx.execute(
                "UPDATE totp_state SET last_step=? WHERE id=1 AND last_step<?",
                params![step, step],
            )?;
            if advanced == 0 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
        }
        tx.execute("DELETE FROM sessions WHERE expires_at<=?", [now()])?;
        tx.execute(
            "INSERT INTO sessions(token_hash,expires_at) VALUES(?,?)",
            params![h, now() + SESSION_SECS],
        )?;
        tx.commit()
    })();
    if matches!(result, Err(rusqlite::Error::QueryReturnedNoRows)) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error":"unauthorized"})),
        )
            .into_response();
    }
    if result.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({"token":token,"expires_in":SESSION_SECS})),
    )
        .into_response()
}
fn authorized(s: &ApiState, h: &HeaderMap) -> bool {
    let Some(v) = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    s.store
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE token_hash=? AND expires_at>?)",
            params![hash_token(v), now()],
            |r| r.get(0),
        )
        .unwrap_or(false)
}
async fn users(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Query(page): Query<PageQuery>,
) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error":"unauthorized"})),
        )
            .into_response();
    }
    match s
        .store
        .list_users_page(page.limit.unwrap_or(500), page.offset.unwrap_or(0))
    {
        Ok(v) => Json(v).into_response(),
        Err(ControlError::Invalid(_)) => StatusCode::BAD_REQUEST.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
#[derive(Deserialize)]
struct NewUser {
    name: String,
    quota_bytes: u64,
    #[serde(default)]
    quota_unlimited: Option<bool>,
    expires_at: Option<i64>,
    max_devices: u32,
    #[serde(
        default,
        alias = "time_duration_seconds",
        deserialize_with = "deserialize_optional_duration"
    )]
    duration_seconds: Option<Option<u32>>,
}
#[derive(Deserialize, Default)]
struct PageQuery {
    limit: Option<u32>,
    offset: Option<u32>,
}
#[derive(Deserialize, Default)]
struct AuditQuery {
    limit: Option<u32>,
    before_id: Option<i64>,
}
fn deserialize_optional_duration<'de, D>(deserializer: D) -> Result<Option<Option<u32>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<u32>::deserialize(deserializer).map(Some)
}
async fn create_user(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Json(v): Json<NewUser>,
) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match s.store.create_user_with_quota_unlimited(
        &v.name,
        v.quota_bytes,
        v.quota_unlimited.unwrap_or(false),
        v.expires_at,
        v.max_devices,
        v.duration_seconds.flatten(),
    ) {
        Ok(id) => (StatusCode::CREATED, Json(serde_json::json!({"id":id}))).into_response(),
        Err(ControlError::Invalid(message)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":message})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error":"internal server error"})),
        )
            .into_response(),
    }
}
async fn update_user(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(v): Json<NewUser>,
) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let duration = match v.duration_seconds {
        Some(value) => value,
        None => match s.store.user_duration(&id) {
            Ok(value) => value,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        },
    };
    let quota_unlimited = match v.quota_unlimited {
        Some(value) => value,
        None => match s.store.user_quota_unlimited(&id) {
            Ok(value) => value,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        },
    };
    match s.store.update_user_with_quota_unlimited(
        &id,
        &v.name,
        v.quota_bytes,
        quota_unlimited,
        v.expires_at,
        v.max_devices,
        duration,
    ) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(ControlError::Invalid(message)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": message})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "internal server error"})),
        )
            .into_response(),
    }
}
async fn delete_user(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return StatusCode::UNAUTHORIZED;
    }
    match s.store.delete_user(&id) {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(_) => StatusCode::NOT_FOUND,
    }
}
async fn devices(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Query(page): Query<PageQuery>,
) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match s
        .store
        .list_devices_page(page.limit.unwrap_or(1000), page.offset.unwrap_or(0))
    {
        Ok(v) => Json(v).into_response(),
        Err(ControlError::Invalid(_)) => StatusCode::BAD_REQUEST.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
async fn report(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Query(page): Query<PageQuery>,
) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match s
        .store
        .usage_report_page(page.limit.unwrap_or(500), page.offset.unwrap_or(0))
    {
        Ok(v) => Json(v).into_response(),
        Err(ControlError::Invalid(_)) => StatusCode::BAD_REQUEST.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
async fn stats(State(s): State<Arc<ApiState>>, h: HeaderMap) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error":"unauthorized"})),
        )
            .into_response();
    }
    match s.store.system_stats() {
        Ok(value) => Json(value).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
async fn audit_events(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Query(page): Query<AuditQuery>,
) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match s
        .store
        .audit_report_page(page.limit.unwrap_or(1000), page.before_id)
    {
        Ok(v) => Json(v).into_response(),
        Err(ControlError::Invalid(_)) => StatusCode::BAD_REQUEST.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
#[derive(Deserialize, Default)]
struct AllowancePageQuery {
    device_id: Option<String>,
    limit: Option<u32>,
    offset: Option<u32>,
}
async fn pending_allowance_report(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Query(page): Query<AllowancePageQuery>,
) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match s.store.pending_allowances_page(
        page.device_id.as_deref(),
        page.limit.unwrap_or(100),
        page.offset.unwrap_or(0),
    ) {
        Ok(value) => Json(value).into_response(),
        Err(ControlError::Invalid(_)) => StatusCode::BAD_REQUEST.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
#[derive(Deserialize)]
struct ReconcileAllowance {
    confirm_reserved_bytes: u64,
}
async fn reconcile_allowance(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(v): Json<ReconcileAllowance>,
) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match s
        .store
        .reconcile_pending_allowance(&id, v.confirm_reserved_bytes)
    {
        Ok(value) => Json(value).into_response(),
        Err(ControlError::Invalid(message)) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error":message})),
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
async fn signed_policy(State(s): State<Arc<ApiState>>, h: HeaderMap) -> impl IntoResponse {
    let Some(token) = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if s.store.authenticate_tunnel(token).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(config) = &s.policy else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let config = config.read().unwrap();
    let issued_at = now();
    let policy = ClientPolicy {
        version: config.version,
        issued_at,
        expires_at: issued_at + 300,
        endpoints: config.endpoints.clone(),
        server_identity: config.server_identity.clone(),
        transports: config.transports.clone(),
        direct_endpoints: if h
            .get("x-rays-direct-policy")
            .is_some_and(|value| value == "1")
        {
            let h2 = h.get("x-rays-h2-connect").is_some_and(|value| value == "1");
            config
                .direct_endpoints
                .iter()
                .filter(|endpoint| h2 || endpoint.transport != "http2_connect")
                .cloned()
                .collect()
        } else {
            Vec::new()
        },
    };
    let Ok(canonical) = serde_json::to_vec(&policy) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let signature = config.key.sign(&canonical);
    (
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(serde_json::json!({
            "policy": policy,
            "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
            "public_key": URL_SAFE_NO_PAD.encode(config.key.verifying_key().to_bytes()),
        })),
    )
        .into_response()
}
#[derive(Deserialize)]
struct NewEnrollment {
    ttl_seconds: u32,
}
async fn issue_enrollment(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(v): Json<NewEnrollment>,
) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match s.store.issue_enrollment(&id, v.ttl_seconds) {
        Ok(token) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"token":token})),
        )
            .into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}
#[derive(Deserialize)]
struct Enroll {
    token: String,
    public_key: String,
}
async fn enroll(State(s): State<Arc<ApiState>>, Json(v): Json<Enroll>) -> impl IntoResponse {
    if v.token.len() < 32 || !valid_public_key(&v.public_key) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut c = s.store.db.lock().unwrap();
    let tx = match c.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(t) => t,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let row: Option<(String, i64)> = tx
        .query_row(
            "SELECT user_id,expires_at FROM enrollments WHERE token_hash=? AND used=0",
            [hash_token(&v.token)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((uid, exp)) = row else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if exp <= now() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let user_expiry: Option<(Option<i64>, Option<u32>, Option<i64>)> = tx
        .query_row(
            "SELECT expires_at,duration_seconds,activated_at FROM users WHERE id=?",
            [&uid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .ok()
        .flatten();
    if user_expiry.is_none_or(|e| user_expired(e.0, e.1, e.2, now())) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let device_count: i64 = tx
        .query_row(
            "SELECT count(*) FROM devices WHERE user_id=?",
            [&uid],
            |r| r.get(0),
        )
        .unwrap_or(MAX_REGISTERED_DEVICES_TOTAL);
    let device_total: i64 = tx
        .query_row("SELECT count(*) FROM devices", [], |r| r.get(0))
        .unwrap_or(MAX_REGISTERED_DEVICES_TOTAL);
    if device_count >= MAX_REGISTERED_DEVICES_PER_USER
        || device_total >= MAX_REGISTERED_DEVICES_TOTAL
    {
        return StatusCode::CONFLICT.into_response();
    }
    let id = uuid::Uuid::new_v4().to_string();
    let tunnel_token = random_token();
    let public_key = v.public_key.to_ascii_lowercase();
    if tx
        .execute(
            "INSERT INTO devices(id,user_id,public_key,token_hash,created_at) VALUES(?,?,?,?,?)",
            params![id, uid, public_key, hash_token(&tunnel_token), now()],
        )
        .is_err()
    {
        return StatusCode::CONFLICT.into_response();
    }
    if tx
        .execute(
            "UPDATE enrollments SET used=1 WHERE token_hash=?",
            [hash_token(&v.token)],
        )
        .is_err()
        || audit(&tx, "device_enrolled", &id).is_err()
        || tx.commit().is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    drop(c); // Never acquire policy while retaining the database lock.
    let policy_version = s
        .policy
        .as_ref()
        .map(|p| p.read().unwrap().version)
        .unwrap_or(0);
    (
        StatusCode::CREATED,
        Json(serde_json::json!({"device_id":id,"tunnel_token":tunnel_token,"policy_version":policy_version})),
    )
        .into_response()
}
fn valid_public_key(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn valid_endpoint(s: &str) -> bool {
    if s.len() > 2048
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
        || s.contains('?')
        || s.contains('#')
    {
        return false;
    }
    let Some((scheme, rest)) = s.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "https" | "http") {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let (host, port) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return false;
        };
        let raw = &authority[1..end];
        if raw.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        let suffix = &authority[end + 1..];
        let port = if suffix.is_empty() {
            None
        } else if let Some(p) = suffix.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        };
        (format!("[{raw}]"), port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => {
                if p.contains(':') {
                    return false;
                }
                (h, Some(p))
            }
            None => (authority, None),
        };
        if host.is_empty() {
            return false;
        }
        let valid_host = host.parse::<std::net::IpAddr>().is_ok()
            || host.len() <= 253
                && host.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
        if !valid_host {
            return false;
        }
        (host.to_ascii_lowercase(), port)
    };
    if port.is_some_and(|p| p.parse::<u16>().map_or(true, |v| v == 0)) {
        return false;
    }
    if scheme == "https" {
        return true;
    }
    matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]")
}
async fn revoke(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return StatusCode::UNAUTHORIZED;
    }
    match s.store.revoke_device(&id) {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(ControlError::Invalid(message)) if message == "unknown device" => StatusCode::NOT_FOUND,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}
#[derive(Deserialize)]
struct Usage {
    bytes: u64,
}
async fn usage(
    State(s): State<Arc<ApiState>>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(v): Json<Usage>,
) -> impl IntoResponse {
    if !authorized(&s, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match s.store.reserve_usage(&id, v.bytes) {
        Ok(total) => (
            StatusCode::OK,
            Json(serde_json::json!({"used_bytes":total})),
        )
            .into_response(),
        Err(ControlError::Invalid(message)) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error":message})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error":"internal server error"})),
        )
            .into_response(),
    }
}
// SQLite INTEGER is signed. Reject corrupt counters instead of interpreting
// a negative quota or policy version as a very large unsigned value.
fn nonnegative_column(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let n: i64 = row.get(index)?;
    u64::try_from(n).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, n))
}

fn validate_name(n: &str) -> Result<(), ControlError> {
    if n.trim().is_empty() || n.len() > 120 || n.chars().any(char::is_control) {
        Err(ControlError::Invalid(
            "name must be 1..120 printable bytes".into(),
        ))
    } else {
        Ok(())
    }
}
fn validate_id(id: &str) -> Result<(), ControlError> {
    if id.is_empty() || id.len() > 128 || id.chars().any(char::is_control) {
        Err(ControlError::Invalid(
            "identifier must be 1..128 printable bytes".into(),
        ))
    } else {
        Ok(())
    }
}
fn validate_page(limit: u32, offset: u32, max_limit: u32) -> Result<(), ControlError> {
    if limit == 0 || limit > max_limit || offset > 100_000 {
        Err(ControlError::Invalid(
            "pagination limit or offset out of range".into(),
        ))
    } else {
        Ok(())
    }
}
fn validate_duration(d: Option<u32>) -> Result<(), ControlError> {
    if d.is_some_and(|v| !(1..=315_576_000).contains(&v)) {
        Err(ControlError::Invalid(
            "duration must be 1 second to 10 years".into(),
        ))
    } else {
        Ok(())
    }
}
fn user_expired(
    expires_at: Option<i64>,
    duration: Option<u32>,
    activated_at: Option<i64>,
    at: i64,
) -> bool {
    expires_at.is_some_and(|e| e <= at)
        || duration
            .zip(activated_at)
            .is_some_and(|(d, start)| start.saturating_add(d as i64) <= at)
}
fn audit(db: &rusqlite::Connection, action: &str, subject_id: &str) -> Result<(), rusqlite::Error> {
    db.execute(
        "INSERT INTO audit(happened_at,action,subject_id) VALUES(?,?,?)",
        params![now(), action, subject_id],
    )?;
    db.execute(
        "DELETE FROM audit WHERE id <= (SELECT COALESCE(MAX(id),0)-10000 FROM audit)",
        [],
    )?;
    Ok(())
}
fn totp_code(secret: &[u8], unix_seconds: i64) -> Option<String> {
    let counter = (unix_seconds / 30).max(0) as u64;
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).ok()?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset] & 0x7f)) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    Some(format!("{:06}", binary % 1_000_000))
}
fn totp_matching_step(secret: &[u8], code: &str, unix_seconds: i64) -> Option<i64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = unix_seconds / 30;
    for step in [current - 1, current, current + 1] {
        if step < 0 {
            continue;
        }
        if let Some(expected) = totp_code(secret, step * 30) {
            if expected.as_bytes().ct_eq(code.as_bytes()).unwrap_u8() == 1 {
                return Some(step);
            }
        }
    }
    None
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn random_token() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}
fn hash_token(t: &str) -> Vec<u8> {
    Sha256::digest(t.as_bytes()).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    const FIXED_TOTP_TIME: i64 = 1_700_000_000;

    #[test]
    fn signed_sqlite_counters_do_not_wrap_around() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let read = |value: i64| db.query_row("SELECT ?", [value], |row| nonnegative_column(row, 0));
        assert_eq!(read(i64::MAX).unwrap(), i64::MAX as u64);
        assert_eq!(read(0).unwrap(), 0);
        assert!(matches!(
            read(-1),
            Err(rusqlite::Error::IntegralValueOutOfRange(0, -1))
        ));
    }

    fn with_test_totp_time(mut state: ApiState, at: i64) -> ApiState {
        state.totp_clock = Arc::new(move || at);
        state
    }

    async fn request(app: Router, req: Request<Body>) -> axum::response::Response {
        app.oneshot(req).await.unwrap()
    }
    fn req(method: &str, uri: &str, body: &str, bearer: Option<&str>) -> Request<Body> {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(token) = bearer {
            b = b.header("authorization", format!("Bearer {token}"));
        }
        b.body(Body::from(body.to_owned())).unwrap()
    }
    fn device(s: &ControlStore, uid: &str, id: &str) {
        s.db.lock()
            .unwrap()
            .execute(
                "INSERT INTO devices(id,user_id,public_key,token_hash,created_at) VALUES(?,?,?,?,?)",
                params![id, uid, format!("key-{id}"), hash_token(&format!("secret-{id}")), now()],
            )
            .unwrap();
    }
    #[test]
    fn calendar_usage_is_durable_idempotent_and_separate_from_lifetime() {
        let s = ControlStore::open_in_memory().unwrap();
        let u = s.create_user("period usage", 10000, None, 3).unwrap();
        device(&s, &u, "period-device");
        s.reserve_usage("period-device", 10).unwrap();
        s.reserve_allowance("period-device", "period-allowance", 100)
            .unwrap();
        assert_eq!(s.usage_report().unwrap()[0].day_bytes, 10);
        s.settle_allowance("period-allowance", 40).unwrap();
        s.settle_allowance("period-allowance", 40).unwrap();
        let r = s.usage_report().unwrap().remove(0);
        assert_eq!((r.used_bytes, r.day_bytes, r.month_bytes), (50, 50, 50));
        assert!(r.tracking_since > 0);
        // Old counters and retained allowance cleanup cannot inflate or erase calendar usage.
        {
            let c = s.db.lock().unwrap();
            c.execute("DELETE FROM allowances WHERE actual_bytes IS NOT NULL", [])
                .unwrap();
            c.execute(
                "UPDATE user_daily_usage SET day=unixepoch('now','start of month','-1 day')",
                [],
            )
            .unwrap();
        }
        let r = s.usage_report().unwrap().remove(0);
        assert_eq!((r.used_bytes, r.day_bytes, r.month_bytes), (50, 0, 0));
        s.reserve_usage("period-device", 20).unwrap();
        let r = s.usage_report().unwrap().remove(0);
        assert_eq!((r.used_bytes, r.day_bytes, r.month_bytes), (70, 20, 20));
        s.delete_user(&u).unwrap();
        assert_eq!(
            s.db.lock()
                .unwrap()
                .query_row("SELECT count(*) FROM user_daily_usage", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn quota_reservations_are_atomic() {
        let s = ControlStore::open_in_memory().unwrap();
        let u = s.create_user("quota", 100, None, 3).unwrap();
        device(&s, &u, "d1");
        let mut joins = vec![];
        for _ in 0..12 {
            let s = s.clone();
            joins.push(std::thread::spawn(move || {
                s.reserve_usage("d1", 10).is_ok()
            }));
        }
        let ok = joins
            .into_iter()
            .map(|j| j.join().unwrap())
            .filter(|x| *x)
            .count();
        assert_eq!(ok, 10);
        assert_eq!(s.list_users().unwrap()[0].used_bytes, 100);
    }
    #[test]
    fn unlimited_quota_accounts_usage_and_keeps_expiry_and_revocation_checks() {
        let s = ControlStore::open_in_memory().unwrap();
        let unlimited = s
            .create_user_with_quota_unlimited("unlimited", 0, true, None, 2, None)
            .unwrap();
        device(&s, &unlimited, "unlimited-a");
        assert_eq!(
            s.reserve_allowance("unlimited-a", "large", 4096).unwrap(),
            4096
        );
        assert_eq!(s.settle_allowance("large", 3000).unwrap(), 3000);
        assert_eq!(s.charge("unlimited-a", 1000).unwrap(), 4000);
        let user = s
            .list_users()
            .unwrap()
            .into_iter()
            .find(|u| u.id == unlimited)
            .unwrap();
        assert!(user.quota_unlimited);
        assert_eq!(user.quota_bytes, 0);
        assert_eq!(user.used_bytes, 4000);
        let report = s
            .usage_report()
            .unwrap()
            .into_iter()
            .find(|u| u.user_id == unlimited)
            .unwrap();
        assert!(report.quota_unlimited);
        assert_eq!(report.used_bytes, 4000);

        let finite = s.create_user("zero means zero", 0, None, 1).unwrap();
        device(&s, &finite, "finite-zero");
        assert!(s.charge("finite-zero", 1).is_err());

        let expiring = s
            .create_user_with_quota_unlimited("expires", 0, true, Some(now() - 1), 1, None)
            .unwrap();
        device(&s, &expiring, "unlimited-expired");
        assert!(s.charge("unlimited-expired", 1).is_err());

        s.revoke_device("unlimited-a").unwrap();
        assert!(s.charge("unlimited-a", 1).is_err());
        assert_eq!(
            s.list_users()
                .unwrap()
                .into_iter()
                .find(|u| u.id == unlimited)
                .unwrap()
                .used_bytes,
            4000
        );
    }
    #[test]
    fn legacy_users_migrate_to_finite_quota() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let db = Connection::open(file.path()).unwrap();
        db.execute_batch("CREATE TABLE users(id TEXT PRIMARY KEY,name TEXT NOT NULL,quota_bytes INTEGER NOT NULL CHECK(quota_bytes>=0),used_bytes INTEGER NOT NULL DEFAULT 0 CHECK(used_bytes>=0),expires_at INTEGER,max_devices INTEGER NOT NULL CHECK(max_devices BETWEEN 1 AND 100),duration_seconds INTEGER,activated_at INTEGER);
            INSERT INTO users(id,name,quota_bytes,used_bytes,max_devices) VALUES('legacy-user','legacy',123,45,1);")
            .unwrap();
        drop(db);
        let store = ControlStore::open(file.path()).unwrap();
        let migrated = &store.list_users().unwrap()[0];
        assert!(!migrated.quota_unlimited);
        assert_eq!(migrated.quota_bytes, 123);
        assert_eq!(migrated.used_bytes, 45);
    }
    #[test]
    fn device_limit_is_enforced_under_race() {
        let s = ControlStore::open_in_memory().unwrap();
        let u = s.create_user("lease", 1000, None, 1).unwrap();
        device(&s, &u, "a");
        device(&s, &u, "b");
        let a = s.clone();
        let b = s.clone();
        let ja = std::thread::spawn(move || a.acquire_device_lease("a", 60).is_ok());
        let jb = std::thread::spawn(move || b.acquire_device_lease("b", 60).is_ok());
        assert_ne!(ja.join().unwrap(), jb.join().unwrap());
    }
    #[test]
    fn lease_expiry_never_outlives_user_but_unactivated_duration_does_not_start_early() {
        let store = ControlStore::open_in_memory().unwrap();
        let absolute_expiry = now() + 30;
        let absolute_user = store
            .create_user("lease-expiry", 1000, Some(absolute_expiry), 1)
            .unwrap();
        device(&store, &absolute_user, "lease-expiry-device");
        let lease_end = store
            .acquire_lease("lease-expiry-device", "absolute-expiry-lease", 180)
            .unwrap();
        assert!(lease_end <= absolute_expiry);

        let duration_user = store
            .create_user_with_duration("lease-duration", 1000, None, 1, Some(60))
            .unwrap();
        device(&store, &duration_user, "lease-duration-device");
        // A duration starts on first traffic, so lease admission must not start it early.
        let lease_end = store
            .acquire_lease("lease-duration-device", "unactivated-duration-lease", 180)
            .unwrap();
        assert!(lease_end > now() + 60);

        store
            .activate_device_usage("lease-duration-device")
            .unwrap();
        let started = now();
        let lease_end = store
            .acquire_lease("lease-duration-device", "activated-duration-lease", 180)
            .unwrap();
        assert!(lease_end <= started + 60);
    }
    #[test]
    fn file_store_survives_reopen() {
        let f = tempfile::NamedTempFile::new().unwrap();
        let id = {
            let s = ControlStore::open(f.path()).unwrap();
            s.create_user("restart", 42, None, 1).unwrap()
        };
        let s = ControlStore::open(f.path()).unwrap();
        assert_eq!(s.list_users().unwrap()[0].id, id);
    }
    #[test]
    fn access_snapshots_invalidate_on_activation_update_and_revoke() {
        let store = ControlStore::open_in_memory().unwrap();
        let user = store
            .create_user_with_duration("snapshot", 100, Some(now() + 3600), 2, Some(60))
            .unwrap();
        device(&store, &user, "snapshot-device");
        let before = store.access_revision();
        let snapshot = store
            .activate_device_usage_snapshot("snapshot-device")
            .unwrap();
        assert!(snapshot.valid_until.is_some());
        assert!(snapshot.revision > before);
        assert_eq!(store.access_revision(), snapshot.revision);
        // Rechecking already activated access is read/validation only.
        let repeated = store
            .activate_device_usage_snapshot("snapshot-device")
            .unwrap();
        assert_eq!(repeated.revision, snapshot.revision);
        let expiry = now() + 3600;
        let update_started = now();
        store
            .update_user_with_duration(&user, "snapshot", 100, Some(expiry), 2, Some(120))
            .unwrap();
        assert!(store.access_revision() > repeated.revision);
        let updated = store
            .activate_device_usage_snapshot("snapshot-device")
            .unwrap();
        assert!(updated
            .valid_until
            .is_some_and(|end| end > update_started && end <= update_started + 120));
        store.revoke_device("snapshot-device").unwrap();
        assert!(store.access_revision() > updated.revision);
        assert!(store
            .activate_device_usage_snapshot("snapshot-device")
            .is_err());
    }
    #[test]
    fn runtime_and_retention_indexes_exist_and_avoid_retention_sort() {
        let store = ControlStore::open_in_memory().unwrap();
        let c = store.db.lock().unwrap();
        for table_and_index in [
            ("leases", "leases_expiry"),
            ("leases", "leases_device"),
            ("devices", "devices_user"),
            ("allowances", "allowances_settled_retention"),
            ("allowances", "allowances_unsettled"),
        ] {
            let exists: bool = c
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND tbl_name=? AND name=?)",
                    params![table_and_index.0, table_and_index.1],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(exists, "missing index {}", table_and_index.1);
        }
        let mut statement = c
            .prepare("EXPLAIN QUERY PLAN SELECT id FROM allowances WHERE actual_bytes IS NOT NULL ORDER BY created_at DESC,id DESC LIMIT -1 OFFSET 1000000")
            .unwrap();
        let plan = statement
            .query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .join(" | ");
        assert!(
            plan.contains("allowances_settled_retention"),
            "unexpected retention plan: {plan}"
        );
        assert!(
            !plan.contains("TEMP B-TREE"),
            "retention query still sorts: {plan}"
        );
        let pending_plan = c
            .prepare(
                "EXPLAIN QUERY PLAN SELECT count(*) FROM allowances INDEXED BY allowances_unsettled WHERE actual_bytes IS NULL",
            )
            .unwrap()
            .query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .join(" | ");
        assert!(
            pending_plan.contains("allowances_unsettled"),
            "unexpected global pending allowance plan: {pending_plan}"
        );
    }
    #[test]
    fn settled_allowance_counter_tracks_mutations_cascade_and_legacy_migration() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let store = ControlStore::open(file.path()).unwrap();
        let user = store
            .create_user("retention-counter", 1000, None, 1)
            .unwrap();
        device(&store, &user, "retention-counter-device");
        let count = |store: &ControlStore| {
            store
                .db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT row_count FROM settled_allowance_count WHERE id=1",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
        };

        // A settled INSERT increments the counter; a pending reservation does not, while
        // settling it exercises the NULL -> value trigger used by the normal API path.
        store.db.lock().unwrap().execute(
            "INSERT INTO allowances(id,device_id,reserved_bytes,actual_bytes,created_at) VALUES('settled-insert','retention-counter-device',10,7,?)",
            [now()],
        ).unwrap();
        assert_eq!(count(&store), 1);
        store
            .reserve_allowance("retention-counter-device", "settle-through-api", 10)
            .unwrap();
        assert_eq!(count(&store), 1);
        store.settle_allowance("settle-through-api", 7).unwrap();
        assert_eq!(count(&store), 2);
        store
            .db
            .lock()
            .unwrap()
            .execute(
                "UPDATE allowances SET actual_bytes=NULL WHERE id='settle-through-api'",
                [],
            )
            .unwrap();
        assert_eq!(count(&store), 1);
        store
            .db
            .lock()
            .unwrap()
            .execute(
                "UPDATE allowances SET actual_bytes=7 WHERE id='settle-through-api'",
                [],
            )
            .unwrap();
        assert_eq!(count(&store), 2);

        // ON DELETE CASCADE fires the settled-row decrement trigger.
        store.delete_user(&user).unwrap();
        assert_eq!(count(&store), 0);

        // Simulate an older database without the counter: migration must initialize it from
        // existing rows before installing triggers.
        let user = store.create_user("legacy-counter", 1000, None, 1).unwrap();
        device(&store, &user, "legacy-counter-device");
        store.db.lock().unwrap().execute(
            "INSERT INTO allowances(id,device_id,reserved_bytes,actual_bytes,created_at) VALUES('legacy-settled','legacy-counter-device',10,7,?)",
            [now()],
        ).unwrap();
        store.db.lock().unwrap().execute_batch(
            "DROP TRIGGER allowances_count_settled_insert; DROP TRIGGER allowances_count_settled_update; DROP TRIGGER allowances_count_unsettled_update; DROP TRIGGER allowances_count_settled_delete; DROP TABLE settled_allowance_count;",
        ).unwrap();
        drop(store);
        let reopened = ControlStore::open(file.path()).unwrap();
        assert_eq!(count(&reopened), 1);
    }
    #[test]
    fn revocation_revision_is_shared_by_store_clones_and_durable_on_reopen() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let store = ControlStore::open(file.path()).unwrap();
        let clone = store.clone();
        let user = store.create_user("revoke restart", 10, None, 1).unwrap();
        device(&store, &user, "revoke-restart-device");
        let revision = clone.access_revision();
        store.revoke_device("revoke-restart-device").unwrap();
        assert!(clone.access_revision() > revision);
        drop(clone);
        drop(store);
        let reopened = ControlStore::open(file.path()).unwrap();
        assert!(reopened
            .authenticate_tunnel("secret-revoke-restart-device")
            .is_err());
    }
    #[test]
    fn backup_parent_uses_current_directory_for_bare_filenames() {
        assert_eq!(
            backup_parent(FsPath::new("backup.sqlite")),
            FsPath::new(".")
        );
        assert_eq!(
            backup_parent(FsPath::new("state/backup.sqlite")),
            FsPath::new("state")
        );
    }
    #[cfg(unix)]
    #[test]
    fn file_database_is_created_private_and_existing_mode_is_restricted() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("control.sqlite");
        drop(ControlStore::open(&database).unwrap());
        assert_eq!(
            std::fs::metadata(&database).unwrap().permissions().mode() & 0o777,
            0o600
        );

        std::fs::set_permissions(&database, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(ControlStore::open(&database).unwrap());
        assert_eq!(
            std::fs::metadata(&database).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let alias = directory.path().join("control-alias.sqlite");
        symlink(&database, &alias).unwrap();
        assert!(ControlStore::open(&alias).is_err());
    }
    #[tokio::test]
    async fn online_backup_restores_wal_accounting_credentials_policy_and_totp_replay() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("control.sqlite");
        let backup = directory.path().join("control-backup.sqlite");
        let password = "backup-test-password";
        let tunnel_token = "secret-backup-device";
        let seed = vec![0x27; 20];
        let base32_seed = BASE32_NOPAD.encode(&seed);
        let admin_token;
        let user_id;

        {
            let store = ControlStore::open(&database).unwrap();
            user_id = store.create_user("backup user", 1000, None, 1).unwrap();
            device(&store, &user_id, "backup-device");
            store
                .reserve_allowance("backup-device", "settled-before-backup", 300)
                .unwrap();
            store
                .settle_allowance("settled-before-backup", 123)
                .unwrap();
            store
                .reserve_allowance("backup-device", "pending-before-backup", 80)
                .unwrap();

            let state = ApiState::new(store.clone(), password)
                .unwrap()
                .with_totp_seed(&base32_seed)
                .unwrap()
                .with_policy_signing_key([0x61; 32], vec!["https://edge.example.test".into()])
                .unwrap()
                .with_policy_identity(
                    "server-key-for-backup-test".into(),
                    vec!["websocket".into()],
                )
                .unwrap();
            assert!(state.policy_public_key().is_some());
            let app = router(with_test_totp_time(state, FIXED_TOTP_TIME));
            let code = totp_code(&seed, FIXED_TOTP_TIME).unwrap();
            let login_body = serde_json::json!({"password":password,"totp_code":code}).to_string();
            let login = request(app.clone(), req("POST", "/api/v1/login", &login_body, None)).await;
            assert_eq!(login.status(), StatusCode::OK);
            let value: serde_json::Value =
                serde_json::from_slice(&login.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            admin_token = value["token"].as_str().unwrap().to_owned();
            assert_eq!(
                request(app.clone(), req("POST", "/api/v1/login", &login_body, None),)
                    .await
                    .status(),
                StatusCode::UNAUTHORIZED
            );

            let wal = std::path::PathBuf::from(format!("{}-wal", database.display()));
            assert!(wal.exists(), "test must back up committed WAL content");
            store.backup_to(&backup).unwrap();
            assert!(store.backup_to(&database).is_err());
            assert!(store.backup_to(&backup).is_err());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            drop(app);
        }

        // No source connection remains open while the restored database is opened.
        let restored = ControlStore::open(&backup).unwrap();
        assert_eq!(
            restored.authenticate_tunnel(tunnel_token).unwrap(),
            "backup-device"
        );
        assert_eq!(restored.usage_report().unwrap()[0].used_bytes, 123);
        assert_eq!(
            restored
                .pending_allowances(Some("backup-device"), 10)
                .unwrap()[0]
                .id,
            "pending-before-backup"
        );
        let policy_version: i64 = restored
            .db
            .lock()
            .unwrap()
            .query_row("SELECT version FROM policy_meta WHERE id=1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(policy_version, 1);
        assert_eq!(restored.list_users().unwrap()[0].id, user_id);

        let restored_state = ApiState::new(restored, password)
            .unwrap()
            .with_totp_seed(&base32_seed)
            .unwrap();
        let restored_app = router(with_test_totp_time(restored_state, FIXED_TOTP_TIME));
        assert_eq!(
            request(
                restored_app.clone(),
                req("GET", "/api/v1/users", "", Some(&admin_token)),
            )
            .await
            .status(),
            StatusCode::OK,
            "admin session survives the database snapshot"
        );
        let repeated_code = totp_code(&seed, FIXED_TOTP_TIME).unwrap();
        let body = serde_json::json!({"password":password,"totp_code":repeated_code}).to_string();
        assert_eq!(
            request(restored_app, req("POST", "/api/v1/login", &body, None),)
                .await
                .status(),
            StatusCode::UNAUTHORIZED,
            "TOTP replay state survives backup and restore"
        );
    }
    #[test]
    fn tunnel_credentials_are_revocable_and_same_device_can_renew() {
        let s = ControlStore::open_in_memory().unwrap();
        let u = s.create_user("token", 100, None, 1).unwrap();
        device(&s, &u, "t1");
        assert_eq!(s.authenticate_tunnel("secret-t1").unwrap(), "t1");
        assert!(s.acquire_lease("t1", "session-a", 60).is_ok());
        assert!(s.acquire_lease("t1", "session-b", 60).is_ok());
        s.db.lock()
            .unwrap()
            .execute("UPDATE devices SET revoked=1 WHERE id='t1'", [])
            .unwrap();
        assert!(s.authenticate_tunnel("secret-t1").is_err());
    }
    #[tokio::test]
    async fn warp_routing_api_requires_admin_and_rejects_stale_or_invalid_updates() {
        let store = ControlStore::open_in_memory().unwrap();
        let token = "warp-admin-test-session";
        store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO sessions(token_hash,expires_at) VALUES(?,?)",
                params![hash_token(token), now() + 60],
            )
            .unwrap();
        let app = router(ApiState::new(store.clone(), "warp-admin-test-password").unwrap());
        let valid = r#"{"revision":0,"enabled":true,"rules":["flow.google.com"]}"#;
        for method in ["GET", "PUT"] {
            assert_eq!(
                request(
                    app.clone(),
                    req(method, "/api/v1/routing/warp", valid, None)
                )
                .await
                .status(),
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            request(
                app.clone(),
                req(
                    "PUT",
                    "/api/v1/routing/warp",
                    r#"{"revision":0,"enabled":true,"rules":["https://flow.google.com"]}"#,
                    Some(token)
                )
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        assert!(!store.warp_blocks_udp());
        assert_eq!(
            request(
                app.clone(),
                req("PUT", "/api/v1/routing/warp", valid, Some(token))
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            request(
                app.clone(),
                req("PUT", "/api/v1/routing/warp", valid, Some(token))
            )
            .await
            .status(),
            StatusCode::CONFLICT
        );
        let response = request(app, req("GET", "/api/v1/routing/warp", "", Some(token))).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(body["config"]["rules"][0], "flow.google.com");
        assert_eq!(body["config"]["revision"], 1);
        assert!(body["proxy_ready"].is_boolean());
    }
    #[tokio::test]
    async fn worker_account_api_is_authenticated_bounded_and_write_only() {
        use crate::worker_accounts::*;
        let store = ControlStore::open_in_memory().unwrap();
        let state = ApiState::new(store.clone(), "worker-admin-test-password").unwrap();
        let token = "test-worker-session";
        store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO sessions(token_hash,expires_at) VALUES(?,?)",
                params![hash_token(token), now() + 60],
            )
            .unwrap();
        let app = router(state.clone());
        for (method, path, body) in [
            ("GET", "/api/v1/cloudflare/accounts", ""),
            ("DELETE", "/api/v1/cloudflare/accounts/abc", ""),
            (
                "PUT",
                "/api/v1/cloudflare/accounts/abc/enabled",
                r#"{"enabled":false}"#,
            ),
            (
                "POST",
                "/api/v1/cloudflare/accounts",
                r#"{"account_id":"abc","label":"test","api_token":"private-test-token","daily_limit":100000}"#,
            ),
        ] {
            assert_eq!(
                request(app.clone(), req(method, path, body, None))
                    .await
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            request(
                app.clone(),
                req("GET", "/api/v1/cloudflare/accounts", "", Some(token))
            )
            .await
            .status(),
            StatusCode::NOT_IMPLEMENTED
        );
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        state.set_worker_accounts(sender.clone());
        let actor = tokio::spawn(async move {
            let command = receiver.recv().await.unwrap();
            let WorkerAccountOperation::Upsert(input) = command.operation else {
                panic!("wrong operation")
            };
            assert_eq!(input.api_token, "private-test-token");
            let _ = command.reply.send(Ok(WorkerAccountsStatus {
                accounts: vec![],
                max_accounts: 7,
                server_time: 86400,
            }));
            let command = receiver.recv().await.unwrap();
            let WorkerAccountOperation::SetEnabled { id, enabled } = command.operation else {
                panic!("wrong operation")
            };
            assert_eq!(id, "abc");
            assert!(!enabled);
            let _ = command.reply.send(Ok(WorkerAccountsStatus {
                accounts: vec![],
                max_accounts: 7,
                server_time: 86400,
            }));
        });
        let response=request(app.clone(),req("POST","/api/v1/cloudflare/accounts",r#"{"account_id":"abc","label":"test","api_token":"private-test-token","daily_limit":100000}"#,Some(token))).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert!(!String::from_utf8_lossy(&bytes).contains("private-test-token"));
        let response = request(
            app.clone(),
            req(
                "PUT",
                "/api/v1/cloudflare/accounts/abc/enabled",
                r#"{"enabled":false}"#,
                Some(token),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            request(
                app.clone(),
                req(
                    "PUT",
                    "/api/v1/cloudflare/accounts/abc/enabled",
                    r#"{}"#,
                    Some(token)
                )
            )
            .await
            .status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        actor.await.unwrap();
        assert_eq!(
            request(
                app,
                req("GET", "/api/v1/cloudflare/accounts", "", Some(token))
            )
            .await
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    #[tokio::test]
    async fn admin_http_auth_login_strength_and_rate_limit() {
        let store = ControlStore::open_in_memory().unwrap();
        assert!(ApiState::new(store.clone(), "short").is_err());
        let state = ApiState::new(store, "a-strong-test-password").unwrap();
        let app = router(state.clone());
        assert_eq!(
            request(app.clone(), req("GET", "/api/v1/users", "", None))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request(app.clone(), req("GET", "/api/v1/audit", "", None))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request(
                app.clone(),
                req("GET", "/api/v1/users", "", Some("arbitrarytoken"))
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request(
                app.clone(),
                req(
                    "POST",
                    "/api/v1/login",
                    r#"{"password":"incorrect-password"}"#,
                    None
                )
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        let response = request(
            app.clone(),
            req(
                "POST",
                "/api/v1/login",
                r#"{"password":"a-strong-test-password"}"#,
                None,
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let token = value["token"].as_str().unwrap();
        assert_eq!(
            request(app.clone(), req("GET", "/api/v1/users", "", Some(token)))
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            request(
                app.clone(),
                req("GET", "/api/v1/users?limit=501", "", Some(token))
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        *state.login_window.lock().unwrap() = (now(), LOGIN_ATTEMPTS_PER_WINDOW);
        assert_eq!(
            request(
                app,
                req("POST", "/api/v1/login", r#"{"password":"x"}"#, None)
            )
            .await
            .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    #[tokio::test]
    async fn user_api_preserves_omitted_unlimited_flag_and_allows_explicit_finite_update() {
        let store = ControlStore::open_in_memory().unwrap();
        let state = ApiState::new(store.clone(), "a-strong-test-password").unwrap();
        let app = router(state);
        let login = request(
            app.clone(),
            req(
                "POST",
                "/api/v1/login",
                r#"{"password":"a-strong-test-password"}"#,
                None,
            ),
        )
        .await;
        let login_body = login.into_body().collect().await.unwrap().to_bytes();
        let token = serde_json::from_slice::<serde_json::Value>(&login_body).unwrap()["token"]
            .as_str()
            .unwrap()
            .to_owned();

        let created = request(
            app.clone(),
            req(
                "POST",
                "/api/v1/users",
                r#"{"name":"unlimited-api","quota_bytes":0,"quota_unlimited":true,"max_devices":1}"#,
                Some(&token),
            ),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let created_body = created.into_body().collect().await.unwrap().to_bytes();
        let user_id = serde_json::from_slice::<serde_json::Value>(&created_body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        device(&store, &user_id, "unlimited-api-device");
        store.charge("unlimited-api-device", 10).unwrap();

        store
            .reserve_allowance("unlimited-api-device", "edit-pending", 100)
            .unwrap();
        let device_limit_update = request(
            app.clone(),
            req("PUT", &format!("/api/v1/users/{user_id}"),
                r#"{"name":"unlimited-api","quota_bytes":0,"quota_unlimited":true,"duration_seconds":null,"expires_at":null,"max_devices":3}"#,
                Some(&token)),
        ).await;
        assert_eq!(device_limit_update.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            store
                .list_users()
                .unwrap()
                .iter()
                .find(|u| u.id == user_id)
                .unwrap()
                .max_devices,
            3
        );
        assert!(store.user_quota_unlimited(&user_id).unwrap());

        let omitted_update = request(
            app.clone(),
            req(
                "PUT",
                &format!("/api/v1/users/{user_id}"),
                r#"{"name":"unlimited-api","quota_bytes":0,"max_devices":1}"#,
                Some(&token),
            ),
        )
        .await;
        assert_eq!(omitted_update.status(), StatusCode::NO_CONTENT);
        assert!(store.user_quota_unlimited(&user_id).unwrap());

        let explicit_finite_update = request(
            app,
            req(
                "PUT",
                &format!("/api/v1/users/{user_id}"),
                r#"{"name":"unlimited-api","quota_bytes":0,"quota_unlimited":false,"max_devices":1}"#,
                Some(&token),
            ),
        )
        .await;
        assert_eq!(explicit_finite_update.status(), StatusCode::BAD_REQUEST);
        assert!(store.user_quota_unlimited(&user_id).unwrap());
    }

    #[tokio::test]
    async fn system_stats_are_authenticated_aggregates_and_follow_transitions() {
        let store = ControlStore::open_in_memory().unwrap();
        let user = store.create_user("stats user", 500, None, 2).unwrap();
        device(&store, &user, "stats-device-a");
        device(&store, &user, "stats-device-b");
        let expired_user = store
            .create_user("expired stats user", 50, Some(now() - 1), 1)
            .unwrap();
        device(&store, &expired_user, "stats-expired-device");
        store.charge("stats-device-b", 15).unwrap();
        store
            .reserve_allowance("stats-device-a", "stats-hold", 70)
            .unwrap();
        store
            .acquire_lease("stats-device-a", "stats-lease", 60)
            .unwrap();

        let state = ApiState::new(store.clone(), "a-strong-test-password")
            .unwrap()
            .with_policy_signing_key([0x71; 32], vec!["https://edge.example.test".into()])
            .unwrap()
            .with_policy_identity("server-key-for-stats-test".into(), vec!["websocket".into()])
            .unwrap();
        let app = router(state);
        assert_eq!(
            request(app.clone(), req("GET", "/api/v1/stats", "", None))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let login = request(
            app.clone(),
            req(
                "POST",
                "/api/v1/login",
                r#"{"password":"a-strong-test-password"}"#,
                None,
            ),
        )
        .await;
        assert_eq!(login.status(), StatusCode::OK);
        let login_body = login.into_body().collect().await.unwrap().to_bytes();
        let login_json: serde_json::Value = serde_json::from_slice(&login_body).unwrap();
        let token = login_json["token"].as_str().unwrap();

        let response = request(app.clone(), req("GET", "/api/v1/stats", "", Some(token))).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let stats: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(stats["total_users"], 2);
        assert_eq!(stats["total_devices"], 3);
        assert_eq!(stats["active_devices"], 2);
        assert_eq!(stats["revoked_devices"], 0);
        assert_eq!(stats["consumed_quota_bytes"], 15);
        assert_eq!(stats["reserved_quota_bytes"], 70);
        assert_eq!(stats["active_leased_devices"], 1);
        assert_eq!(stats["pending_allowances"], 1);
        assert_eq!(stats["policy_version"], 1);
        assert!(stats.get("public_key").is_none());
        assert!(stats.get("endpoint").is_none());
        assert!(stats.get("name").is_none());

        store.settle_allowance("stats-hold", 42).unwrap();
        store.release_lease("stats-lease").unwrap();
        let response = request(app.clone(), req("GET", "/api/v1/stats", "", Some(token))).await;
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let stats: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(stats["consumed_quota_bytes"], 57);
        assert_eq!(stats["reserved_quota_bytes"], 0);
        assert_eq!(stats["pending_allowances"], 0);
        assert_eq!(stats["active_leased_devices"], 0);

        store
            .acquire_lease("stats-device-a", "stats-lease-revoke", 60)
            .unwrap();
        assert_eq!(
            request(
                app.clone(),
                req(
                    "POST",
                    "/api/v1/devices/stats-device-a/revoke",
                    "",
                    Some(token),
                ),
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        let response = request(app, req("GET", "/api/v1/stats", "", Some(token))).await;
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let stats: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(stats["active_devices"], 1);
        assert_eq!(stats["revoked_devices"], 1);
        assert_eq!(stats["active_leased_devices"], 0);
    }

    #[test]
    fn system_stats_include_all_concurrent_quota_holds() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().to_path_buf();
        let store = ControlStore::open(&path).unwrap();
        let user = store.create_user("stats race", 1000, None, 1).unwrap();
        device(&store, &user, "stats-race-device");
        drop(store);

        let threads: Vec<_> = (0..16)
            .map(|index| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let store = ControlStore::open(path).unwrap();
                    store
                        .reserve_allowance("stats-race-device", &format!("stats-race-{index}"), 100)
                        .unwrap()
                })
            })
            .collect();
        let grants: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        let stats = ControlStore::open(path).unwrap().system_stats().unwrap();
        assert_eq!(grants.iter().sum::<u64>(), 1000);
        assert_eq!(stats.consumed_quota_bytes, 0);
        assert_eq!(stats.reserved_quota_bytes, 1000);
        assert_eq!(stats.pending_allowances, 10);
    }
    #[tokio::test]
    async fn live_policy_updates_are_signed_atomic_and_durable() {
        let store = ControlStore::open_in_memory().unwrap();
        let user = store.create_user("policy update", 100, None, 1).unwrap();
        device(&store, &user, "policy-updater-device");
        let state = ApiState::new(store.clone(), "policy-update-password")
            .unwrap()
            .with_policy_signing_key([7; 32], vec!["https://old.example.net".into()])
            .unwrap();
        let pinned = state.policy_public_key().unwrap();
        let app = router(state.clone());
        let version = store.system_stats().unwrap().policy_version;
        let origins = vec![
            "https://tunnel.example.net".into(),
            "https://healthy.owner.workers.dev".into(),
        ];
        assert!(state.update_policy_endpoints(origins.clone()).unwrap());
        assert!(!state.update_policy_endpoints(origins.clone()).unwrap());
        for invalid in [
            vec![],
            vec!["http://evil.test".into()],
            vec![origins[0].clone(), origins[0].clone()],
        ] {
            assert!(state.update_policy_endpoints(invalid).is_err());
        }
        assert_eq!(store.system_stats().unwrap().policy_version, version + 1);
        let response = request(
            app,
            req(
                "GET",
                "/api/v1/policy",
                "",
                Some("secret-policy-updater-device"),
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let value: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(value["public_key"], pinned);
        let policy: ClientPolicy = serde_json::from_value(value["policy"].clone()).unwrap();
        assert_eq!(policy.version, version + 1);
        assert_eq!(policy.endpoints, origins);
        let signature = ed25519_dalek::Signature::from_slice(
            &URL_SAFE_NO_PAD
                .decode(value["signature"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        SigningKey::from_bytes(&[7; 32])
            .verifying_key()
            .verify_strict(&serde_json::to_vec(&policy).unwrap(), &signature)
            .unwrap();
        let restarted = ApiState::new(store.clone(), "policy-update-password")
            .unwrap()
            .with_policy_signing_key([7; 32], policy.endpoints)
            .unwrap();
        assert_eq!(restarted.policy_public_key().unwrap(), pinned);
        assert_eq!(store.system_stats().unwrap().policy_version, version + 2);
    }

    #[tokio::test]
    async fn enrollment_is_one_use_and_policy_signature_detects_tampering() {
        let store = ControlStore::open_in_memory().unwrap();
        let user = store.create_user("enrolled", 100, None, 1).unwrap();
        let code = store.issue_enrollment(&user, 300).unwrap();
        let state = ApiState::new(store.clone(), "a-strong-test-password")
            .unwrap()
            .with_policy_signing_key([7u8; 32], vec!["https://edge.example.test".into()])
            .unwrap()
            .with_policy_identity(
                "server-static-public-key".into(),
                vec!["tcp".into(), "udp".into()],
            )
            .unwrap();
        let pinned_policy_key = state.policy_public_key().unwrap();
        let app = router(state);
        let malformed = serde_json::json!({"token":code,"public_key":"garbage"}).to_string();
        assert_eq!(
            request(app.clone(), req("POST", "/api/v1/enroll", &malformed, None))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let code = store.issue_enrollment(&user, 300).unwrap();
        let public_key = "a1".repeat(32);
        let body = serde_json::json!({"token":code,"public_key":public_key}).to_string();
        let response = request(app.clone(), req("POST", "/api/v1/enroll", &body, None)).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let value: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let device = value["device_id"].as_str().unwrap();
        let tunnel = value["tunnel_token"].as_str().unwrap();
        assert_eq!(store.device_public_key(device).unwrap(), public_key);
        let reused = serde_json::json!({"token":code,"public_key":public_key}).to_string();
        assert_eq!(
            request(app.clone(), req("POST", "/api/v1/enroll", &reused, None))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let response = request(app, req("GET", "/api/v1/policy", "", Some(tunnel))).await;
        assert_eq!(response.status(), StatusCode::OK);
        let value: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let policy: ClientPolicy = serde_json::from_value(value["policy"].clone()).unwrap();
        assert_eq!(
            policy.server_identity.as_deref(),
            Some("server-static-public-key")
        );
        assert_eq!(policy.transports, vec!["tcp", "udp"]);
        let canonical = serde_json::to_vec(&policy).unwrap();
        let pk: [u8; 32] = URL_SAFE_NO_PAD
            .decode(value["public_key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(value["public_key"], pinned_policy_key);
        let sig: [u8; 64] = URL_SAFE_NO_PAD
            .decode(value["signature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&pk).unwrap();
        let signature = ed25519_dalek::Signature::from_bytes(&sig);
        verifying.verify_strict(&canonical, &signature).unwrap();
        let mut tampered = policy;
        tampered.version += 1;
        assert!(verifying
            .verify_strict(&serde_json::to_vec(&tampered).unwrap(), &signature)
            .is_err());
    }
    #[tokio::test]
    async fn expired_users_cannot_enroll_or_authenticate() {
        let store = ControlStore::open_in_memory().unwrap();
        let user = store
            .create_user("expired", 100, Some(now() - 1), 1)
            .unwrap();
        assert!(store.issue_enrollment(&user, 60).is_err());
        let enrollment = random_token();
        store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO enrollments(token_hash,user_id,expires_at) VALUES(?,?,?)",
                params![hash_token(&enrollment), user, now() + 60],
            )
            .unwrap();
        let app = router(ApiState::new(store.clone(), "a-strong-test-password").unwrap());
        let body = serde_json::json!({"token":enrollment,"public_key":"ab".repeat(32)}).to_string();
        assert_eq!(
            request(app, req("POST", "/api/v1/enroll", &body, None))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    #[test]
    fn allowance_reservations_are_shared_atomic_and_settle_once() {
        let s = ControlStore::open_in_memory().unwrap();
        let u = s.create_user("allow", 100, None, 4).unwrap();
        device(&s, &u, "a1");
        device(&s, &u, "a2");
        let mut threads = vec![];
        for i in 0..10 {
            let s = s.clone();
            threads.push(std::thread::spawn(move || {
                let id = format!("r-{i}");
                let amount = s
                    .reserve_allowance(if i % 2 == 0 { "a1" } else { "a2" }, &id, 20)
                    .unwrap();
                (id, amount)
            }));
        }
        let grants: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(grants.iter().map(|(_, n)| n).sum::<u64>(), 100);
        let (id, _) = grants.iter().find(|(_, n)| *n > 0).unwrap();
        let device = grants
            .iter()
            .position(|(candidate, _)| candidate == id)
            .unwrap();
        let target_device = if device % 2 == 0 { "a1" } else { "a2" };
        let original = grants
            .iter()
            .find(|(candidate, _)| candidate == id)
            .unwrap()
            .1;
        assert_eq!(
            s.reserve_allowance(target_device, id, 99).unwrap(),
            original
        );
        assert_eq!(s.settle_allowance(id, 7).unwrap(), 7);
        assert_eq!(s.settle_allowance(id, 7).unwrap(), 7);
        assert!(s.reserve_allowance(target_device, id, 99).is_err());
        assert!(s.settle_allowance(id, 8).is_err());
        assert_eq!(s.list_users().unwrap()[0].used_bytes, 7);
        assert_eq!(s.reserve_allowance("a1", "new", 100).unwrap(), 13);
    }
    #[test]
    fn pending_allowances_survive_restart_and_block_direct_charge() {
        let f = tempfile::NamedTempFile::new().unwrap();
        let (id, device_id) = {
            let s = ControlStore::open(f.path()).unwrap();
            let u = s.create_user("durable", 100, None, 1).unwrap();
            device(&s, &u, "d1");
            let rid = "pending-restart";
            assert_eq!(s.reserve_allowance("d1", rid, 80).unwrap(), 80);
            (rid.to_string(), "d1".to_string())
        };
        let s = ControlStore::open(f.path()).unwrap();
        assert!(s.charge(&device_id, 21).is_err());
        assert_eq!(s.allowance_status(&id).unwrap().unwrap().reserved_bytes, 80);
        assert_eq!(
            s.pending_allowances(Some(&device_id), 100).unwrap()[0].id,
            id
        );
        assert_eq!(s.settle_allowance(&id, 50).unwrap(), 50);
        assert!(s.charge(&device_id, 51).is_err());
        assert_eq!(s.charge(&device_id, 50).unwrap(), 100);
    }
    #[tokio::test]
    async fn admin_reconciliation_requires_revocation_and_charges_full_hold() {
        let store = ControlStore::open_in_memory().unwrap();
        let user = store.create_user("reconcile", 100, None, 1).unwrap();
        device(&store, &user, "d-reconcile");
        let reservation = "crash-held-credit";
        assert_eq!(
            store
                .reserve_allowance("d-reconcile", reservation, 80)
                .unwrap(),
            80
        );
        store
            .db
            .lock()
            .unwrap()
            .execute(
                "UPDATE allowances SET created_at=? WHERE id=?",
                params![now() - MIN_RECONCILE_AGE_SECS - 1, reservation],
            )
            .unwrap();
        assert!(store.reconcile_pending_allowance(reservation, 80).is_err());

        let state = ApiState::new(store.clone(), "a-strong-test-password").unwrap();
        let app = router(state);
        assert_eq!(
            request(app.clone(), req("GET", "/api/v1/allowances", "", None))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let listing = request(
            app.clone(),
            req(
                "POST",
                "/api/v1/login",
                r#"{"password":"a-strong-test-password"}"#,
                None,
            ),
        )
        .await;
        let login: serde_json::Value =
            serde_json::from_slice(&listing.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let token = login["token"].as_str().unwrap();
        let listed = request(
            app.clone(),
            req("GET", "/api/v1/allowances?limit=10", "", Some(token)),
        )
        .await;
        assert_eq!(listed.status(), StatusCode::OK);
        let rows: Vec<PendingAllowance> =
            serde_json::from_slice(&listed.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, reservation);

        let reconcile_path = format!("/api/v1/allowances/{reservation}/reconcile");
        let mismatched_confirmation = r#"{"confirm_reserved_bytes":79}"#;
        assert_eq!(
            request(
                app.clone(),
                req(
                    "POST",
                    &reconcile_path,
                    mismatched_confirmation,
                    Some(token),
                ),
            )
            .await
            .status(),
            StatusCode::CONFLICT
        );
        let confirmation = r#"{"confirm_reserved_bytes":80}"#;
        assert_eq!(
            request(
                app.clone(),
                req("POST", &reconcile_path, confirmation, Some(token)),
            )
            .await
            .status(),
            StatusCode::CONFLICT
        );

        assert_eq!(
            request(
                app.clone(),
                req(
                    "POST",
                    "/api/v1/devices/d-reconcile/revoke",
                    "{}",
                    Some(token),
                ),
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        let reconciled = request(
            app.clone(),
            req("POST", &reconcile_path, confirmation, Some(token)),
        )
        .await;
        assert_eq!(reconciled.status(), StatusCode::OK);
        let result: AllowanceReconciliation =
            serde_json::from_slice(&reconciled.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(result.charged_bytes, 80);
        assert_eq!(result.used_bytes, 80);
        assert!(!result.already_reconciled);

        let again = store.reconcile_pending_allowance(reservation, 80).unwrap();
        assert!(again.already_reconciled);
        assert_eq!(store.settle_allowance(reservation, 20).unwrap(), 80);
        let status = store.allowance_status(reservation).unwrap().unwrap();
        assert_eq!(status.actual_bytes, Some(80));
        assert!(status.reconciled);
        assert_eq!(store.usage_report().unwrap()[0].used_bytes, 80);
    }
    #[test]
    fn independent_connections_cannot_overreserve_shared_quota() {
        let f = tempfile::NamedTempFile::new().unwrap();
        let path = f.path().to_path_buf();
        {
            let s = ControlStore::open(&path).unwrap();
            let user = s.create_user("multi-exit", 100, None, 4).unwrap();
            device(&s, &user, "multi-device");
        }
        let mut threads = vec![];
        for i in 0..12 {
            let path = path.clone();
            threads.push(std::thread::spawn(move || {
                let store = ControlStore::open(path).unwrap();
                store
                    .reserve_allowance("multi-device", &format!("exit-{i}"), 20)
                    .unwrap()
            }));
        }
        let grants: Vec<u64> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(grants.iter().sum::<u64>(), 100);
        let store = ControlStore::open(&path).unwrap();
        assert_eq!(store.usage_report().unwrap()[0].used_bytes, 0);
    }
    #[test]
    fn duration_starts_on_first_traffic_and_expires() {
        let s = ControlStore::open_in_memory().unwrap();
        let u = s
            .create_user_with_duration("timed", 100, None, 1, Some(30))
            .unwrap();
        device(&s, &u, "timed-device");
        let users = s.list_users().unwrap();
        assert_eq!(users[0].activated_at, None);
        assert_eq!(
            s.reserve_allowance("timed-device", "first", 10).unwrap(),
            10
        );
        assert_eq!(s.list_users().unwrap()[0].activated_at, None);
        s.activate_device_usage("timed-device").unwrap();
        assert!(s.list_users().unwrap()[0].activated_at.is_some());
        s.settle_allowance("first", 1).unwrap();
        assert!(s.list_users().unwrap()[0].activated_at.is_some());
        s.db.lock()
            .unwrap()
            .execute(
                "UPDATE users SET activated_at=? WHERE id=?",
                params![now() - 31, u],
            )
            .unwrap();
        assert!(s.charge("timed-device", 1).is_err());
    }
    #[test]
    fn totp_matches_rfc6238_six_digit_vectors() {
        let seed = b"12345678901234567890";
        assert_eq!(totp_code(seed, 59).as_deref(), Some("287082"));
        assert_eq!(totp_code(seed, 1_111_111_109).as_deref(), Some("081804"));
        assert_eq!(totp_matching_step(seed, "287082", 59), Some(1));
        assert_eq!(totp_matching_step(seed, "287083", 59), None);
    }
    #[test]
    fn policy_endpoint_validation_blocks_ambiguous_origins() {
        assert!(valid_endpoint("https://connect.example.test:443/api"));
        assert!(valid_endpoint("http://[::1]:8080"));
        assert!(!valid_endpoint("http://localhost.evil.test"));
        assert!(!valid_endpoint("https://user:pass@example.test"));
        assert!(!valid_endpoint("https://example.test:99999"));
        assert!(!valid_endpoint("https://bad..example.test"));
    }
    #[test]
    fn optional_duration_deserialization_distinguishes_omitted_from_null() {
        let base = serde_json::json!({"name":"u","quota_bytes":10,"max_devices":1});
        let omitted: NewUser = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(omitted.duration_seconds, None);
        assert_eq!(omitted.quota_unlimited, None);
        let explicit_true: NewUser = serde_json::from_value(serde_json::json!({
            "name":"u", "quota_bytes":10, "max_devices":1, "quota_unlimited":true
        }))
        .unwrap();
        assert_eq!(explicit_true.quota_unlimited, Some(true));
        let mut explicit = base;
        explicit["duration_seconds"] = serde_json::Value::Null;
        let explicit: NewUser = serde_json::from_value(explicit).unwrap();
        assert_eq!(explicit.duration_seconds, Some(None));
    }
    #[test]
    fn audit_is_atomic_bounded_and_contains_no_secrets() {
        let s = ControlStore::open_in_memory().unwrap();
        let id = s.create_user("audited", 100, None, 1).unwrap();
        let _token = s.issue_enrollment(&id, 60).unwrap();
        s.update_user(&id, "renamed", 100, None, 1).unwrap();
        let events = s.audit_report().unwrap();
        let actions: Vec<_> = events.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(
            actions,
            vec!["user_updated", "enrollment_issued", "user_created"]
        );
        assert!(events.iter().all(|e| e.subject_id == id));
        s.delete_user(&id).unwrap();
        assert_eq!(s.audit_report().unwrap()[0].action, "user_deleted");
    }
    #[test]
    fn audit_retention_is_capped_at_ten_thousand() {
        let s = ControlStore::open_in_memory().unwrap();
        let c = s.db.lock().unwrap();
        c.execute_batch("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<10001) INSERT INTO audit(happened_at,action,subject_id) SELECT 1,'seed','subject' FROM n;").unwrap();
        audit(&c, "bounded_check", "user-1").unwrap();
        let count: i64 = c
            .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 10_000);
    }
    #[test]
    fn user_and_audit_pages_are_bounded_and_walkable() {
        let s = ControlStore::open_in_memory().unwrap();
        let a = s.create_user("page-a", 10, None, 1).unwrap();
        s.create_user("page-b", 10, None, 1).unwrap();
        assert_eq!(s.list_users_page(1, 0).unwrap().len(), 1);
        assert_eq!(s.list_users_page(1, 1).unwrap().len(), 1);
        assert!(s.list_users_page(501, 0).is_err());
        let newest = s.audit_report_page(1, None).unwrap()[0].id;
        let older = s.audit_report_page(10, Some(newest)).unwrap();
        assert!(!older.is_empty());
        assert!(older.iter().all(|e| e.id < newest));
        assert!(s.audit_report_page(1, Some(-1)).is_err());
        assert!(s
            .audit_report()
            .unwrap()
            .iter()
            .any(|event| event.subject_id == a));
    }
    #[tokio::test]
    async fn configured_totp_is_required_and_replay_is_rejected() {
        let store = ControlStore::open_in_memory().unwrap();
        let state = with_test_totp_time(
            ApiState::new(store, "a-strong-test-password")
                .unwrap()
                .with_totp_seed("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
                .unwrap(),
            FIXED_TOTP_TIME,
        );
        let app = router(state);
        assert_eq!(
            request(
                app.clone(),
                req(
                    "POST",
                    "/api/v1/login",
                    r#"{"password":"a-strong-test-password"}"#,
                    None
                )
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        let secret = BASE32_NOPAD
            .decode(b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
            .unwrap();
        let code = totp_code(&secret, FIXED_TOTP_TIME).unwrap();
        let body =
            serde_json::json!({"password":"a-strong-test-password","totp_code":code}).to_string();
        assert_eq!(
            request(app.clone(), req("POST", "/api/v1/login", &body, None))
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            request(app, req("POST", "/api/v1/login", &body, None))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    #[tokio::test]
    async fn totp_replay_state_survives_store_restart() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().to_path_buf();
        let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let first = with_test_totp_time(
            ApiState::new(ControlStore::open(&path).unwrap(), "a-strong-test-password")
                .unwrap()
                .with_totp_seed(seed)
                .unwrap(),
            FIXED_TOTP_TIME,
        );
        let code = totp_code(
            &BASE32_NOPAD.decode(seed.as_bytes()).unwrap(),
            FIXED_TOTP_TIME,
        )
        .unwrap();
        let body =
            serde_json::json!({"password":"a-strong-test-password","totp_code":code}).to_string();
        assert_eq!(
            request(router(first), req("POST", "/api/v1/login", &body, None))
                .await
                .status(),
            StatusCode::OK
        );
        let second = with_test_totp_time(
            ApiState::new(ControlStore::open(&path).unwrap(), "a-strong-test-password")
                .unwrap()
                .with_totp_seed(seed)
                .unwrap(),
            FIXED_TOTP_TIME,
        );
        assert_eq!(
            request(router(second), req("POST", "/api/v1/login", &body, None))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn totp_matching_accepts_only_one_adjacent_step() {
        let secret = BASE32_NOPAD
            .decode(b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
            .unwrap();
        let current = 56_666_666_i64;
        let current_time = current * 30;
        for offset in [-1, 0, 1] {
            let step = current + offset;
            let code = totp_code(&secret, step * 30).unwrap();
            assert_eq!(
                totp_matching_step(&secret, &code, current_time),
                Some(step),
                "counter offset {offset} should be accepted"
            );
        }
        for offset in [-2, 2] {
            let code = totp_code(&secret, (current + offset) * 30).unwrap();
            assert_eq!(
                totp_matching_step(&secret, &code, current_time),
                None,
                "counter offset {offset} should be rejected"
            );
        }
    }
}
