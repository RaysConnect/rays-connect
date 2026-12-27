# Rays Connect Legacy ICMP Prototype

Experimental legacy prototype that tunnels TCP traffic over custom ICMP echo frames. It has not been validated as a universal or production transport. The client exposes a local SOCKS5 proxy; the server dials requested targets.

## Requirements

- **root / sudo** on both client and server (raw ICMP sockets)
- Server reachable via ICMP from the client host
- Allow custom ICMP types through firewalls if needed

Kernel echo handling and raw socket permissions vary by host. Review local ICMP configuration manually before experimenting; this project does not change sysctls or firewall rules.

## Run

**Server** (on the machine that can reach the internet):

```bash
cargo run --release -- server --listen 127.0.0.1
```

**Client** (on the machine running Firefox):

```bash
cargo run --release -- client --server 127.0.0.1 --socks5-listen 127.0.0.1:1080
```

Or use the helper scripts:

```bash
./scripts/legacy/run_server.sh
./scripts/legacy/run_client.sh <SERVER_IP> 127.0.0.1:1080
```

## Firefox

1. Settings → Network → Manual proxy → SOCKS v5 → `127.0.0.1` port `1080`
2. Enable **Proxy DNS when using SOCKS v5**
3. No username/password (no-auth only)

## Logging

```bash
RUST_LOG=info cargo run --release -- client --server ...
RUST_LOG=debug cargo run --release -- server --listen 127.0.0.1
```

## Protocol sequence

| Frame     | Seq |
| --------- | --- |
| CONNECT   | 1   |
| CONNECTED | 1   |
| DATA      | 2+  |

The SOCKS5 client waits for CONNECTED before reporting success. Keep the SOCKS listener on localhost unless you intentionally configure access controls.

## Hamravesh / Kubernetes client

See [Hamravesh notes](../docker/HAMRAVESH.md) for experimental legacy client notes.

## Build

build for linux

```shell
cargo zigbuild --target x86_64-unknown-linux-gnu --release
```
