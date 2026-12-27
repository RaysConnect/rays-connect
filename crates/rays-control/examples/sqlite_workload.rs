//! Durable SQLite control-plane workload benchmark.
//!
//! This creates 50 real control-plane users, enrolls one device per user via the
//! public enrollment router, and concurrently exercises authentication, lease
//! acquire/release, and quota allowance reserve/settle operations.
//!
//! Example:
//! cargo run --release -p rays-control --example sqlite_workload -- \
//!   --state-dir /tmp/rays-control-bench-1 --iterations 200

use anyhow::{bail, ensure, Context, Result};
use axum::{body::Body, http::Request};
use http_body_util::BodyExt;
use rand::{rngs::OsRng, RngCore};
use rays_control::{router, ApiState, ControlStore};
use rusqlite::Connection;
use serde::Deserialize;
use std::{
    env,
    fs::{self, OpenOptions},
    path::PathBuf,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::task::JoinSet;
use tower::ServiceExt;

const USERS: usize = 50;
const QUOTA_BYTES: u64 = 10 * 1024 * 1024 * 1024;
const RESERVATION_BYTES: u64 = 4096;
const SETTLED_BYTES: u64 = 3072;

struct Device {
    id: String,
    token: String,
    user_index: usize,
}

#[derive(Deserialize)]
struct EnrollmentResponse {
    device_id: String,
    tunnel_token: String,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<()> {
    let (state_dir, iterations, seed_settled, retention_index) = arguments()?;
    ensure!(
        iterations > 0 && iterations <= 100_000,
        "iterations must be 1..100000"
    );
    prepare_private_directory(&state_dir)?;
    let database = state_dir.join("control.sqlite3");
    let store = ControlStore::open(&database)?;
    set_retention_index(&database, retention_index)?;
    let (journal_mode, synchronous) = sqlite_settings(&database)?;
    ensure!(
        journal_mode.eq_ignore_ascii_case("wal"),
        "benchmark requires WAL mode, got {journal_mode}"
    );
    ensure!(
        synchronous == 2,
        "benchmark requires SQLite synchronous=FULL (2), got {synchronous}"
    );
    println!("database={} journal_mode={} synchronous={} (FULL) users={} concurrent_workers={} iterations_per_user={}",
        database.display(), journal_mode, synchronous, USERS, USERS, iterations);
    let api = router(ApiState::new(
        store.clone(),
        "benchmark-only-password-please-ignore",
    )?);
    let mut devices = Vec::with_capacity(USERS);
    for user_index in 0..USERS {
        let user_id = store.create_user(
            &format!("sqlite-bench-user-{user_index:02}"),
            QUOTA_BYTES,
            None,
            1,
        )?;
        let enrollment = store.issue_enrollment(&user_id, 3600)?;
        let mut key = [0_u8; 32];
        OsRng.fill_bytes(&mut key);
        let body = serde_json::json!({
            "token": enrollment,
            "public_key": hex::encode(key),
        });
        let response = api
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/enroll")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))?,
            )
            .await?;
        ensure!(
            response.status() == axum::http::StatusCode::CREATED,
            "device enrollment failed: {}",
            response.status()
        );
        let response_body = response.into_body().collect().await?.to_bytes();
        let enrolled: EnrollmentResponse = serde_json::from_slice(&response_body)?;
        ensure!(
            store.authenticate_tunnel(&enrolled.tunnel_token)? == enrolled.device_id,
            "new enrollment did not authenticate"
        );
        devices.push(Device {
            id: enrolled.device_id,
            token: enrolled.tunnel_token,
            user_index,
        });
    }
    println!("setup=50_users_and_50_devices_enrolled_via_router");
    if seed_settled > 0 {
        seed_settled_history(&database, &devices, seed_settled)?;
        println!("setup_seeded_settled_allowances={seed_settled} (bulk setup excluded from latency samples)");
    }
    print_retention_query_plans(&database)?;

    let mut samples = run_workload(store.clone(), devices, iterations).await?;
    for (name, values) in [
        ("auth_tunnel", &mut samples.auth),
        ("device_public_key", &mut samples.public_key),
        ("lease_acquire", &mut samples.lease_acquire),
        ("lease_release", &mut samples.lease_release),
        ("allowance_reserve", &mut samples.reserve),
        ("allowance_settle", &mut samples.settle),
    ] {
        print_percentiles(name, values);
    }
    let (allowances, settled_allowances) = allowance_counts(&database)?;
    println!("retained_state: users={} devices={} active_leased_devices={} allowances={} settled_allowances={} measured_settlement_pairs={}",
        store.list_users()?.len(), store.list_devices()?.len(), store.system_stats()?.active_leased_devices,
        allowances, settled_allowances, samples.settle.len());
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(state_dir.join("BENCHMARK_COMPLETE"))?;
    Ok(())
}

#[derive(Default)]
struct Samples {
    auth: Vec<u64>,
    public_key: Vec<u64>,
    lease_acquire: Vec<u64>,
    lease_release: Vec<u64>,
    reserve: Vec<u64>,
    settle: Vec<u64>,
}

async fn run_workload(
    store: ControlStore,
    devices: Vec<Device>,
    iterations: usize,
) -> Result<Samples> {
    let store = Arc::new(store);
    let mut workers = JoinSet::new();
    for device in devices {
        let store = store.clone();
        workers.spawn_blocking(move || -> Result<Samples> {
            let mut samples = Samples::default();
            let lease_id = format!("bench-lease-{:02}", device.user_index);
            for iteration in 0..iterations {
                let start = Instant::now();
                let authenticated = store.authenticate_tunnel(&device.token)?;
                ensure!(
                    authenticated == device.id,
                    "authentication returned wrong device"
                );
                samples.auth.push(elapsed_micros(start));

                let start = Instant::now();
                let public_key = store.device_public_key(&device.id)?;
                ensure!(public_key.len() == 64, "invalid enrolled device key");
                samples.public_key.push(elapsed_micros(start));

                let lease = format!("{lease_id}-{iteration:08}");
                let start = Instant::now();
                store.acquire_lease(&device.id, &lease, 120)?;
                samples.lease_acquire.push(elapsed_micros(start));
                let start = Instant::now();
                store.release_lease(&lease)?;
                samples.lease_release.push(elapsed_micros(start));

                let reservation = format!("bench-{:02}-{iteration:08}", device.user_index);
                let start = Instant::now();
                let reserved =
                    store.reserve_allowance(&device.id, &reservation, RESERVATION_BYTES)?;
                ensure!(
                    reserved == RESERVATION_BYTES,
                    "quota reservation was unexpectedly partial"
                );
                samples.reserve.push(elapsed_micros(start));
                let start = Instant::now();
                ensure!(
                    store.settle_allowance(&reservation, SETTLED_BYTES)? > 0,
                    "settled usage did not update the user quota"
                );
                samples.settle.push(elapsed_micros(start));
            }
            Ok(samples)
        });
    }
    let mut merged = Samples::default();
    while let Some(result) = workers.join_next().await {
        let samples = result??;
        merged.auth.extend(samples.auth);
        merged.public_key.extend(samples.public_key);
        merged.lease_acquire.extend(samples.lease_acquire);
        merged.lease_release.extend(samples.lease_release);
        merged.reserve.extend(samples.reserve);
        merged.settle.extend(samples.settle);
    }
    Ok(merged)
}

fn elapsed_micros(start: Instant) -> u64 {
    start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64
}

fn print_percentiles(name: &str, values: &mut [u64]) {
    values.sort_unstable();
    let percentile = |p: usize| values[((values.len() * p).div_ceil(100)).saturating_sub(1)];
    println!(
        "{name}: n={} p50={}us p95={}us p99={}us",
        values.len(),
        percentile(50),
        percentile(95),
        percentile(99)
    );
}

fn sqlite_settings(path: &PathBuf) -> Result<(String, i64)> {
    let db = Connection::open(path)?;
    let journal_mode = db.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    let synchronous = db.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
    Ok((journal_mode, synchronous))
}

fn allowance_counts(path: &PathBuf) -> Result<(i64, i64)> {
    let db = Connection::open(path)?;
    Ok(db.query_row(
        "SELECT count(*),sum(actual_bytes IS NOT NULL) FROM allowances",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

fn set_retention_index(path: &PathBuf, enabled: bool) -> Result<()> {
    let db = Connection::open(path)?;
    if enabled {
        db.execute_batch("CREATE INDEX IF NOT EXISTS allowances_settled_retention ON allowances(created_at DESC,id DESC) WHERE actual_bytes IS NOT NULL;")?;
    } else {
        db.execute_batch("DROP INDEX IF EXISTS allowances_settled_retention;")?;
    }
    println!(
        "settled_retention_index={}",
        if enabled {
            "enabled"
        } else {
            "disabled (A/B baseline)"
        }
    );
    Ok(())
}

fn seed_settled_history(path: &PathBuf, devices: &[Device], count: usize) -> Result<()> {
    let mut db = Connection::open(path)?;
    let tx = db.transaction()?;
    let created_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
    {
        let mut insert = tx.prepare(
            "INSERT INTO allowances(id,device_id,reserved_bytes,actual_bytes,created_at) VALUES(?,?,4096,3072,?)",
        )?;
        for index in 0..count {
            let id = format!("seeded-history-{index:08}");
            insert.execute(rusqlite::params![
                id,
                devices[index % devices.len()].id,
                created_at
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn print_retention_query_plans(path: &PathBuf) -> Result<()> {
    let db = Connection::open(path)?;
    for (label, sql) in [
        ("settled_retention_prune", "EXPLAIN QUERY PLAN SELECT id FROM allowances WHERE actual_bytes IS NOT NULL ORDER BY created_at DESC,id DESC LIMIT -1 OFFSET 1000000"),
        ("pending_allowance_sum_by_user", "EXPLAIN QUERY PLAN SELECT COALESCE(sum(a.reserved_bytes),0) FROM allowances a JOIN devices d ON d.id=a.device_id WHERE d.user_id='none' AND a.actual_bytes IS NULL"),
    ] {
        let mut statement = db.prepare(sql)?;
        let plan = statement.query_map([], |row| row.get::<_, String>(3))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        println!("query_plan {label}: {}", plan.join(" | "));
    }
    Ok(())
}

fn prepare_private_directory(path: &PathBuf) -> Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    ensure!(
        fs::read_dir(path)?.next().is_none(),
        "state directory must be empty to avoid mixing runs"
    );
    Ok(())
}

fn arguments() -> Result<(PathBuf, usize, usize, bool)> {
    let mut state_dir = None;
    let mut iterations = 200_usize;
    let mut seed_settled = 0_usize;
    let mut retention_index = true;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--state-dir" => state_dir = args.next().map(PathBuf::from),
            "--iterations" => {
                iterations = args.next().context("missing --iterations value")?.parse()?
            }
            "--seed-settled" => {
                seed_settled = args
                    .next()
                    .context("missing --seed-settled value")?
                    .parse()?
            }
            "--no-retention-index" => retention_index = false,
            "--help" | "-h" => {
                println!("Usage: sqlite_workload --state-dir PATH [--iterations N] [--seed-settled N] [--no-retention-index]\nCreates a private fresh DB and measures 50 concurrent full-durability users. Seed rows are setup-only; --no-retention-index is for A/B comparison.");
                std::process::exit(0);
            }
            _ => bail!("unknown argument: {arg}"),
        }
    }
    Ok((
        state_dir.context("required: --state-dir PATH")?,
        iterations,
        seed_settled,
        retention_index,
    ))
}
