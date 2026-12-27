#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Linux x86_64 release artifacts are required. On macOS, build with cargo zigbuild.
binary="target/x86_64-unknown-linux-gnu/release/rays-connect"
if [ ! -f "$binary" ] || [ ! -d apps/rays/dist ]; then
  printf '%s\n' 'Build the Linux rays-cli release and apps/rays production web assets first.' >&2
  exit 1
fi
context_dir="$(mktemp -d "${TMPDIR:-/tmp}/rays-container.XXXXXX")"
trap 'rm -rf "$context_dir"' EXIT
install -m 0755 "$binary" "$context_dir/rays-connect"
cp docker/Dockerfile.release "$context_dir/Dockerfile"
cp -R apps/rays/dist "$context_dir/web"
docker build --platform linux/amd64 --tag "${RAYS_CONTAINER_TAG:-rays-connect:local}" "$context_dir"
