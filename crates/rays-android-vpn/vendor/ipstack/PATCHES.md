# Local patches

This is the Apache-2.0 `ipstack` 1.0.1 crate from crates.io, vendored so the Android VPN bridge can backport a targeted TCP stream shutdown fix. The original source and license are preserved in this directory.

- Upstream crate: <https://crates.io/crates/ipstack/1.0.1>
- Upstream repository: <https://github.com/narrowlink/ipstack>
- Upstream 1.0.1 source revision: `a343ea8c696e761acce8dbcd6687c862ecd8aacd`
- Backported change: <https://github.com/narrowlink/ipstack/commit/0f95edc89f23c6700e858eeb5120dd7f6dd1a1c7>
- Change: `IpStackTcpStream::drop` sends its bounded exit notification without blocking and aborts the per-stream task rather than synchronously joining it from another Tokio task's destructor. It also emits the existing best-effort TCP FIN before aborting.

The upstream commit is titled “Close a dropped TCP session without blocking on its task.” The patch prevents Tokio runtime shutdown from deadlocking while a task-owned TCP stream is being dropped. No other upstream `1.0.2-dev` production changes are included.

Local packaging/test changes add a standalone Cargo workspace boundary, omit upstream examples and their unrelated development dependencies from the vendored package manifest, and omit the upstream Criterion benchmark harness from the local test build. A local regression test in `src/stream/tcp.rs` verifies runtime shutdown with an active TCP stream completes promptly. These changes do not affect the crate's production dependencies or runtime API.
