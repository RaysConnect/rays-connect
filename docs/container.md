# Isolated Linux container package

The release container runs the new Rust origin plus public web assets. It does not use the experimental ICMP container entrypoint or require raw-socket privileges.

Build the Linux x86_64 CLI release (`cargo build --release -p rays-cli --target x86_64-unknown-linux-gnu` on a Linux builder, or `cargo zigbuild` with the same flags on this configured macOS workspace). Build the frontend with `npm ci && npm run build` in `apps/rays`. Then run `scripts/package-container.sh`. The script creates a temporary build context containing only that binary and web assets, builds `rays-connect:local`, and removes the context. `RAYS_CONTAINER_TAG` changes the local image tag.

The Debian base is pinned to the digest exercised in this workspace. Updating it requires rebuilding and rerunning qualification. Container packaging consumes existing artifacts; it does not prove they came from a trusted or reproducible builder. Build from the committed source and lockfiles in the release pipeline.

The image runs as UID/GID 10001, uses a private `/var/lib/rays` state directory and loopback port 8765, and serves assets from `/opt/rays/web`. Supply `RAYS_ADMIN_PASSWORD` through a protected runtime environment file, with optional `RAYS_ADMIN_TOTP_SEED` and `RAYS_PUBLIC_BASE`. Runtime secrets are not image build arguments or image layers. Docker-engine administrators can inspect container environments; that is an operator trust boundary.

Persist `/var/lib/rays` on a volume. Run with a read-only root filesystem, no capabilities, `no-new-privileges`, and appropriate measured resource limits. The local smoke test used 256 MiB and a 128-PID cap; this is a qualification fixture rather than a throughput budget. A Cloudflare connector must share the origin's network namespace, for example with `--network container:<origin-name>`, so it can reach loopback. Do not publish the origin port to the Internet as a shortcut. The connector and protected token file are separate runtime resources.

## Tested here

On 2026-10-07, the Linux x86_64 artifact ran under Docker's emulation on this ARM macOS host. Health, bundled web assets, unauthenticated API rejection, actual administrator login and authenticated aggregate statistics all passed with a read-only filesystem and no Linux capabilities. The service ran as UID 10001; state directory mode was 0700 and database/key files were 0600. The temporary container and state volume were stopped and removed afterward. Live Cloudflare ingress, external route privacy, upgrades and sustained capacity still require separate qualification.
