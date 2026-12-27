# Authenticated transport capacity harness

`examples/capacity.rs` runs the real Rays profile, Noise device authentication,
carrier, SOCKS, target-connect, and flow paths. It does not use a test-only data
plane. Run it on Linux with server and client in separate processes (separate
Docker containers are preferred for the 50,000-flow run).

Build a Linux binary that matches the Docker CPU architecture. On Apple Silicon, use `cargo zigbuild --release -p rays-network --example capacity --target aarch64-unknown-linux-gnu`; for Intel hosts, substitute `x86_64-unknown-linux-gnu` and `--platform linux/amd64`. The benchmark uses pinned TLS (`capacity.local`) rather than an insecure private-network WebSocket. On a private benchmark network, create a credentials file in the Linux container; it contains server/device private keys and
bearer tokens, so keep it private. Bind the echo target in a separate container so its sockets and RSS do not contaminate server measurements. The benchmark access adapter validates tokens/device keys and tracks live lease IDs idempotently, but does not implement production storage, billing, quotas, or service-control overhead; report results as transport-engine capacity only:

```sh
mkdir -p target/qa/capacity
docker run --rm --platform linux/arm64 \
  -v "$PWD/target/aarch64-unknown-linux-gnu/release/examples:/bench:ro" \
  -v "$PWD/target/qa/capacity:/out" debian:bookworm-slim \
  /bench/capacity prepare --out /out/credentials.json --clients 50
chmod 600 target/qa/capacity/credentials.json
docker network create --subnet 172.30.0.0/24 rays-capacity 2>/dev/null || true
docker run --rm -d --platform linux/arm64 --name capacity-target --network rays-capacity --ip 172.30.0.3 --cpus=1 --memory=512m \
  --ulimit nofile=200000:200000 \
  -v "$PWD/target/aarch64-unknown-linux-gnu/release/examples:/bench:ro" \
  debian:bookworm-slim /bench/capacity target --bind 0.0.0.0:19090 --ports 16
docker run --rm -d --platform linux/arm64 --name capacity-server --network rays-capacity --ip 172.30.0.2 --cpus=2 --memory=1g --memory-swap=1g \
  --ulimit nofile=200000:200000 \
  -v "$PWD/target/aarch64-unknown-linux-gnu/release/examples:/bench:ro" \
  -v "$PWD/target/qa/capacity/credentials.json:/run/capacity.json:ro" debian:bookworm-slim \
  /bench/capacity server --config /run/capacity.json --bind 0.0.0.0:40443 --max-carriers 256 --max-flows 60000
docker logs -f capacity-server
# In another terminal, after server_ready appears:
docker run --rm --platform linux/arm64 --network rays-capacity --add-host capacity.local:172.30.0.2 --cpus=2 --memory=3g --memory-swap=3g --ulimit nofile=200000:200000 \
  -v "$PWD/target/aarch64-unknown-linux-gnu/release/examples:/bench:ro" \
  -v "$PWD/target/qa/capacity/credentials.json:/run/capacity.json:ro" debian:bookworm-slim \
  /bench/capacity client --config /run/capacity.json \
  --server 172.30.0.2:40443 --target 172.30.0.3:19090 --target-ports 16 \
  --clients 50 --flows 1000 --slow-readers 250 --inflight 1000 --hold-secs 60
# After collecting logs:
docker rm -f capacity-server capacity-target
docker network rm rays-capacity
```
For smoke runs, use `--clients 1 --flows 10 --hold-secs 2`. The client reports
startup/setup latency percentiles, established and failed flows, deterministic
4 KiB echo correctness, process RSS and FD count, plus the same idle metrics
while all successful streams remain open. After the idle hold, it sends and verifies a second deterministic 4 KiB challenge across every surviving stream, reporting late-data failures. A configurable prefix of flows delays
reading the echo for two seconds to exercise slow readers. Client flows are
spread over 16 target ports to expand tuple space and prevent source-port
exhaustion from masquerading as engine capacity. The target is a separate
process/container. The Rays server and client emit one-second RSS, FD, cgroup memory and swap current/limit,
and CPU quota metrics; server samples also report unique live lease IDs. Save
container logs under `target/qa/capacity` for peak sampling. This local Docker host has 4 CPUs and 6 GiB total memory; the suggested 2-CPU
server, 1-CPU target, and 2-CPU client run concurrently on that host. Its server
cgroup is capped at 1 GiB, target at 512 MiB, and client at 3 GiB; swap is disabled in each capped container. Docker and
the host kernel must permit at least 50,000 client sockets plus carrier/target
overhead (raise `nofile` and ephemeral-port limits before the run). Results are invalid if a container OOM-kills or hits an OS FD limit; record those limits with the logs.

The harness deliberately holds all flows open. It does not infer capacity from
short-lived sequential connections. At 50 x 1,000 the application may expose
client admission limits or kernel resource limits as failures; it reports these
rather than retrying and obscuring the outcome. The credentials file is set to
mode 0600 on Unix and must not be published or committed. The example Docker
commands assume the repository and `/tmp/capacity.json` are in Docker Desktop
shared paths; for a remote Linux Docker host, copy the binary and credentials
there securely first.

## Full runtime service qualification

For realistic quotas, use the runtime-backed server rather than the engine-only
`capacity server` adapter above. Build both Linux executables:

```sh
cargo zigbuild --release -p rays-network --example capacity --target aarch64-unknown-linux-gnu
cargo zigbuild --release -p rays-runtime --example capacity_server --target aarch64-unknown-linux-gnu
```

The runtime server creates a fresh private `ControlStore`, enrolls the devices,
and uses the regular runtime `AccessControl` with 10 GiB per-device quotas,
lease accounting, and a 60,000-flow server limit. It exposes native TLS only on
loopback and uses a separate bounded relay listener for the Docker network.
Generate a new private state directory and credentials file for every ramp
stage (1k, 10k, 50k); never reuse the state DB or enrollment tokens across runs.
For example, replace `STAGE` and client `--flows` with `1k/20`, `10k/200`, and
`50k/1000` respectively:

```sh
mkdir -m 700 -p target/qa/capacity-private/runtime-STAGE
docker run --rm -d --platform linux/arm64 --name capacity-target --network rays-capacity --ip 172.30.0.3 \
  --cpus=1 --memory=1g --memory-swap=1g --ulimit nofile=200000:200000 \
  -v "$PWD/target/aarch64-unknown-linux-gnu/release/examples:/bench:ro" \
  debian:bookworm-slim /bench/capacity target --bind 0.0.0.0:19090 --ports 16
docker run -d --platform linux/arm64 --name capacity-runtime --network rays-capacity --ip 172.30.0.2 \
  --cpus=2 --memory=1g --memory-swap=1g --ulimit nofile=200000:200000 \
  -v "$PWD/target/aarch64-unknown-linux-gnu/release/examples:/bench:ro" \
  -v "$PWD/target/aarch64-unknown-linux-gnu/release/examples:/runtime:ro" \
  -v "$PWD/target/qa/capacity-private/runtime-STAGE:/secure" debian:bookworm-slim \
  /runtime/capacity_server --state-dir /secure/state --creds-out /secure/creds.json \
  --clients 50 --origin-bind 127.0.0.1:40444 --relay-bind 0.0.0.0:40443
docker logs -f capacity-runtime
# In another terminal, after capacity_runtime_ready appears:
docker run --name capacity-client-STAGE --platform linux/arm64 --network rays-capacity \
  --add-host capacity.local:172.30.0.2 --cpus=2 --memory=3g --memory-swap=3g \
  --ulimit nofile=200000:200000 \
  -v "$PWD/target/aarch64-unknown-linux-gnu/release/examples:/bench:ro" \
  -v "$PWD/target/qa/capacity-private/runtime-STAGE/creds.json:/run/capacity.json:ro" \
  debian:bookworm-slim /bench/capacity client --config /run/capacity.json \
  --server 172.30.0.2:40443 --target 172.30.0.3:19090 --target-ports 16 \
  --clients 50 --flows FLOWS --slow-readers 250 --inflight 1000 --hold-secs 60
# Save docker logs and container inspect limits, then remove that stage's containers before the next.
```

The benchmark client requires the server container's pinned certificate via the
private credentials file; the Docker host mapping `capacity.local` resolves its
TLS endpoint to the relay. The runtime example’s admin password is ephemeral and
not emitted in logs. The runtime-backed results include its production quota
and lease machinery, while external billing/control-plane services remain out
of scope. Keep all stage credentials, state databases, and raw logs private.

## SQLite control-store workload

`crates/rays-control/examples/sqlite_workload.rs` benchmarks the production
`ControlStore` with SQLite WAL and `synchronous=FULL`. It creates 50 users,
enrolls one device per user through the actual enrollment router, then runs 50
concurrent workers through tunnel authentication, device-key lookup, lease
acquire/release, and quota reserve/settle. Each latency percentile is reported
separately. A seeded settled-history phase is setup-only and excluded from the
timed samples. The benchmark requires a new empty private state directory for
each run and never prints credentials.

For a 100,000-row retention history and ten measured operations per user:

```sh
cargo run --release -p rays-control --example sqlite_workload -- \
  --state-dir /tmp/rays-control-sqlite-100k --seed-settled 100000 --iterations 10
```

The final local run verified WAL mode and FULL synchronous mode, seeded 100,000
settled allowances, and measured 500 samples per operation with 50 concurrent
workers. Results were:

| Operation | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| Tunnel authentication | 9 µs | 59,020 µs | 110,167 µs |
| Device public key | 6 µs | 8 µs | 15 µs |
| Lease acquire | 50 µs | 61 µs | 120 µs |
| Lease release | 37 µs | 44 µs | 53 µs |
| Allowance reserve | 60 µs | 78 µs | 181 µs |
| Allowance settle | 63 µs | 89 µs | 111 µs |

These measurements include waiting for the `ControlStore` connection mutex and
SQLite durable work; tail values therefore reflect serialized service load as
well as individual SQL cost. The settled-retention query plan uses the partial
ordered retention index, while the global pending-allowance count uses its
unsettled-only partial index. The settled-row count is maintained by SQLite
triggers, so the per-reservation retention-cap guard is constant-time below the
one-million-row cap. Age-based cleanup and the exact retention cap remain
unchanged. This single-host microbenchmark does not predict production latency
on a different storage device or under the network capacity harness.

The initial 100k-row workload, before these query fixes, measured allowance
reserve at 48,179/305,991/3,850,487 µs (p50/p95/p99). Adding only the ordered
retention index yielded 4,429/4,853/7,609 µs. Adding the maintained count yielded
2,107/2,381/2,727 µs. The remaining full scan was the global pending count:
the final unsettled-only index produced the 60/78/181 µs result above. These
are separate local runs with contention, not an end-to-end VPN speedup.

## Embedded database alternatives, reviewed 2026-10-13

Keep SQLite for the deployed control store for this release. The measured
delay came from repeated history scans, which are now removed. No alternative
engine has been benchmarked with an equivalent Rays schema, transaction logic,
crash recovery, and durable synchronization; published KV rankings cannot
establish that a migration would reduce this server's connection latency.

| Engine | Potential benefit | Cost for this service |
| --- | --- | --- |
| SQLite WAL | Existing atomic quota/account/lease transactions and migration/backup tooling; small embedded footprint | One writer; query/index design and application queueing still matter |
| RocksDB | Native embedded LSM engine with write batching and transactional variants | C++ core behind Rust bindings; explicit caches/memtables/compaction budgets; relational constraints, indexes, and quota transactions need redesign |
| redb | Pure Rust, transactional copy-on-write B+tree; strongest next prototype for the all-Rust goal | Application-managed indexes and schema migration; measure durable write amplification and reader retention |
| LMDB / Rust bindings | Memory-mapped reads and nonblocking readers | C core, one writer, map sizing and reader lifetime management; rebuilding relational invariants |
| Fjall | Pure Rust LSM, atomic keyspace operations and optional serializable transactions | Background compaction and memory buffers; durable writes require the appropriate explicit persistence mode |

SQLite WAL allows readers alongside a writer, but does not provide concurrent
writers. FULL durability is retained here: switching to NORMAL merely to win a
benchmark changes power-loss guarantees. See [SQLite WAL](https://www.sqlite.org/wal.html)
and [synchronous settings](https://www.sqlite.org/pragma.html#pragma_synchronous).

RocksDB memory includes block caches, indexes/filters, memtables, and pinned
blocks; limiting just the block cache is insufficient on this VPS.
Transactional quota decisions require its transaction API or equivalent
application serialization, and synchronous WAL writes are needed for an
equivalent durable comparison. See [RocksDB memory usage](https://github.com/facebook/rocksdb/wiki/Memory-usage-in-RocksDB),
[transactions](https://github.com/facebook/rocksdb/wiki/Transactions), and
[WAL/group commit](https://github.com/facebook/rocksdb/wiki/WAL-Performance).

The [redb project](https://github.com/cberner/redb) documents ACID transactions
and its pure Rust design. [LMDB's API documentation](https://github.com/openldap/openldap/blob/master/libraries/liblmdb/lmdb.h)
describes serialized writers and reader concurrency.
[Fjall's durability documentation](https://github.com/fjall-rs/fjall#durability)
explains that its default flush reaches OS buffers, with explicit persistence
needed for a disk barrier. Future engine comparisons must use equivalent
durability, 50-device quota contention, 100k–1M history, bounded caches, and
crash/restart tests, then compare end-to-end tunnel latency and server RSS.
