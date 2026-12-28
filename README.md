# Rays Connect

Rays Connect includes a Rust tunnel engine, a server and administration API, and a desktop and Android app. Clients use a local SOCKS5 proxy or system VPN integration on supported platforms.

## Download the latest release

Download a ready-to-run app or headless server from the [latest GitHub release](https://github.com/RaysConnect/rays-connect/releases/latest). Both are also on the [download site](https://raysconnect.github.io/).

| Platform | Release asset | Install |
| --- | --- | --- |
| Windows, x64 | [Setup EXE](https://github.com/RaysConnect/rays-connect/releases/download/v1.1.3/rays-connect-windows-x64-setup.exe) · [MSI](https://github.com/RaysConnect/rays-connect/releases/download/v1.1.3/rays-connect-windows-x64.msi) | Choose EXE for the current user or MSI for all users. Both are unsigned. [SHA-256 checksums](https://github.com/RaysConnect/rays-connect/releases/download/v1.1.3/SHA256SUMS.txt) |
| Headless Linux, AMD64 | [`rays-connect-server-linux-amd64.tar.gz`](https://github.com/RaysConnect/rays-connect/releases/latest/download/rays-connect-server-linux-amd64.tar.gz) | Extract the CLI and [configure it in your browser](https://raysconnect.github.io/server-config.html). |
| Headless Linux, ARM64 | [`rays-connect-server-linux-arm64.tar.gz`](https://github.com/RaysConnect/rays-connect/releases/latest/download/rays-connect-server-linux-arm64.tar.gz) | Extract the CLI and [configure it in your browser](https://raysconnect.github.io/server-config.html). |
| macOS, Apple Silicon | [`rays-connect-macos-arm64.dmg`](https://github.com/RaysConnect/rays-connect/releases/latest/download/rays-connect-macos-arm64.dmg) | Open the DMG and drag Rays Connect to Applications. |
| Linux, Debian-based AMD64 | [`rays-connect-linux-amd64.deb`](https://github.com/RaysConnect/rays-connect/releases/latest/download/rays-connect-linux-amd64.deb) | Run `sudo apt install ./rays-connect-linux-amd64.deb` in the download directory. |
| Linux, Debian-based ARM64 | [`rays-connect-linux-arm64.deb`](https://github.com/RaysConnect/rays-connect/releases/latest/download/rays-connect-linux-arm64.deb) | Run `sudo apt install ./rays-connect-linux-arm64.deb` in the download directory. |
| Android, ARM64 phones | [`rays-connect-android-arm64.apk`](https://github.com/RaysConnect/rays-connect/releases/latest/download/rays-connect-android-arm64.apk) | Open the APK on your phone and follow the installation prompts. |

Verify the server archive with the [AMD64 checksums](https://github.com/RaysConnect/rays-connect/releases/latest/download/SHA256SUMS-headless-linux.txt) or the [ARM64 checksums](https://github.com/RaysConnect/rays-connect/releases/latest/download/SHA256SUMS-headless-linux-arm64.txt). Verify the Linux ARM64 desktop installer with [`SHA256SUMS-linux-arm64.txt`](https://github.com/RaysConnect/rays-connect/releases/latest/download/SHA256SUMS-linux-arm64.txt). For the other v1.1.1 app installers, use [`SHA256SUMS.txt`](https://github.com/RaysConnect/rays-connect/releases/latest/download/SHA256SUMS.txt). Use `shasum -a 256 <filename>` on macOS or `sha256sum <filename>` on Linux. Check the release notes for signing and upgrade details. Windows x64 installers are available in [v1.1.3](https://github.com/RaysConnect/rays-connect/releases/tag/v1.1.3).

To connect, open **Client**, choose **Import profile**, and load the profile from your server administrator. Alternatively, choose **Enroll this device** and enter the control origin, the one-time token, the server public key, and the policy public key if supplied. Get the keys through a trusted channel from your administrator. Choose a connection mode and connect. Apps that use SOCKS5 explicitly can point to `127.0.0.1:1080`. See the [connection and routing guide](docs/connection-modes-and-routing.md) for platform support and split routing.

## Run a server

### In the desktop app

Use the downloaded desktop app for a local server. In **Settings**, enable **Add or activate a server**, then choose **Run a server on this device**. In the **Server** panel, enter a strong administrator password, keep a copy in your password manager, and select **Start local server**. While the app is running, the server listens on `127.0.0.1:8765` and stores its state in the app data directory. For a remote deployment, set the server's public origin to the HTTPS address clients will use and configure ingress below.

### On a headless Linux server

Download the server archive and matching checksum file above. Use AMD64 on `x86_64` hosts and ARM64 on `aarch64` hosts. Run the setup as a dedicated, unprivileged user. The CLI requires glibc 2.28 or newer. The JSON launcher requires Python 3.9 or newer.

1. Open the [Rays Connect server configuration builder](https://raysconnect.github.io/server-config.html). Download `server.json` and, for managed Cloudflare, download `cloudflare.json` too. The builder keeps your settings in the browser. Keep passwords and API tokens on the server.
2. On the server, verify and unpack the archive, then install the CLI and launcher.

   ```sh
   (
     set -e
     case "$(uname -m)" in
       x86_64)  arch=amd64; checksums=SHA256SUMS-headless-linux.txt ;;
       aarch64) arch=arm64; checksums=SHA256SUMS-headless-linux-arm64.txt ;;
       *) echo "Use a Linux AMD64 or ARM64 host"; exit 1 ;;
     esac
     bundle="rays-connect-server-linux-$arch"
     sha256sum -c "$checksums"
     tar -xzf "$bundle.tar.gz"
     install -d "$HOME/.local/bin" "$HOME/.config/rays-connect"
     chmod 700 "$HOME/.config/rays-connect"
     install -m 755 "$bundle/rays-connect" "$bundle/rays-connect-run" "$HOME/.local/bin/"
   )
   export PATH="$HOME/.local/bin:$PATH"
   ```

3. Copy the downloaded JSON files to the server. From the directory holding those files, install `server.json` and, if you downloaded it, `cloudflare.json`.

   ```sh
   install -m 600 server.json "$HOME/.config/rays-connect/server.json"
   if [ -f cloudflare.json ]; then
     install -m 600 cloudflare.json "$HOME/.config/rays-connect/cloudflare.json"
   fi
   rays-connect-run
   ```

The launcher creates `~/.config/rays-connect/admin-password` with a random password on first start and reuses it on subsequent starts. From a second shell on the server, run `curl --fail http://127.0.0.1:8765/health`, using your chosen port. Expect `ok`. Edit the JSON and restart to apply changes. For unattended operation, run `rays-connect-run` under your service manager with the service user's configuration and `PATH`. Use `--binary` for a CLI installed outside that path or `--config` to select a different JSON file.

### Run the CLI directly

Use the same downloaded binary with flags if you configure the server through a service manager or want to use it without the Python tool. The example assumes that `rays-connect` is on the service user's `PATH`.

Generate a password once and keep it in a private file. The command refuses to overwrite an existing password.

```sh
config_dir="$HOME/.config/rays-connect"
state_dir="$HOME/.local/state/rays-connect"
install -d -m 700 "$config_dir" "$state_dir"
(umask 077; set -C; openssl rand -hex 32 > "$config_dir/admin-password")
```

Start the server in a shell as the service user. Replace `rays.example.com` with your own hostname. Omit `--public-base` for a loopback-only test.

```sh
(
  IFS= read -r RAYS_ADMIN_PASSWORD < "$HOME/.config/rays-connect/admin-password" || exit 1
  export RAYS_ADMIN_PASSWORD
  exec rays-connect server \
    --listen 127.0.0.1:8765 \
    --state-dir "$HOME/.local/state/rays-connect" \
    --public-base https://rays.example.com
)
```

From another shell on that host, run `curl --fail http://127.0.0.1:8765/health`. Expect `ok`. Back up the private state directory before moving or upgrading the server. It contains the database and identity keys used by existing clients. See the [container packaging guide](docs/container.md) if you deploy containers.

## Manage a server from the app

1. Get the administrator password from whoever operates the server. For your own server, use the password you entered in the desktop app or read the headless password file in a private session as the service user with `cat "$HOME/.config/rays-connect/admin-password"`. If you deploy through a secret manager, retrieve the secret configured as `RAYS_ADMIN_PASSWORD`.
2. In **Settings**, enable **Add or activate a server**. Under **Control server origin**, enter the remote HTTPS origin, for example `https://rays.example.com`, or `http://127.0.0.1:8765` for a server on the same device. Choose **Save control origin**.
3. Open **Overview**, **Users**, or **Devices** under **Administrator**. Sign in with the server password and enter the current authenticator code if the server is configured with `RAYS_ADMIN_TOTP_SEED`. Enable **Save password** on a trusted device if you want the app to remember it and secure credential storage is available.
4. In **Users**, create a user for the device owner. Use the user's enrollment action to issue a one-time token or use the profile action to generate a connection profile. Share enrollment details or profiles through a private channel. In **Devices**, revoke a device when it should lose access.

The enrollment token expires after ten minutes when issued from the app. It grants device enrollment. The administrator password grants server management. You can view the server's public keys at `/api/v1/server-info` and verify them against the values supplied by the operator.

## Set up a domain and HTTPS

Choose an ingress option for `rays.example.com`. This is the address clients use for enrollment and the app uses for management. Keep the Rays listener on loopback and use HTTPS for remote access.

### Point a domain directly at a reverse proxy

1. At your DNS provider, create an A record for `rays.example.com` pointing to the server's public IPv4 address. Add an AAAA record only if the proxy is reachable over IPv6.
2. Run an HTTPS reverse proxy on the same host. For Caddy, allow inbound TCP 80 and 443 and use this Caddyfile. Caddy obtains the certificate and proxies requests, including WebSocket upgrades. [Caddy reverse proxy guide](https://caddyserver.com/docs/quick-starts/reverse-proxy)
3. Set `public_base` in the server configuration or pass `--public-base https://rays.example.com` to the CLI. Restart Rays and test the HTTPS URL below from another device.

```caddyfile
rays.example.com {
    reverse_proxy 127.0.0.1:8765
}
```

```sh
curl --fail https://rays.example.com/health
```

### Use a Cloudflare Tunnel from the dashboard

1. Add your domain to Cloudflare and wait for the zone to show as active. If moving DNS, make sure your existing records are present and follow Cloudflare's nameserver migration steps. [Cloudflare DNS setup](https://developers.cloudflare.com/dns/zone-setups/full-setup/setup/)
2. Create a remotely managed tunnel in **Networking → Tunnels**. Install `cloudflared` on the Rays host and start the connector using the tunnel's installation instructions. Keep the connector token private.
3. Add a **Published application** route for `rays.example.com` with service URL `http://127.0.0.1:8765`. Cloudflare creates the tunnel DNS record. Set the same hostname as the Rays public base and test its HTTPS `/health` URL. [Cloudflare Tunnel setup](https://developers.cloudflare.com/tunnel/get-started/)

### Let Rays manage the Cloudflare Tunnel and an optional Worker

Use this workflow for a hostname that Rays will provision and manage. Leave it free of conflicting records. The CLI creates the tunnel and proxied DNS record, starts the connector, and persists the recovery files under its state directory. The web builder exports the Cloudflare config when you choose **Managed Cloudflare**. The steps below cover token setup and manual configuration.

1. With an active zone, create a scoped API token with account-level tunnel write and zone-level DNS write and zone read permissions for that account and zone. To enable the Worker, include account-level **Workers Scripts Write**. Store the token in a private file readable by the Rays service user. Install `cloudflared` and confirm its absolute path with `command -v cloudflared`. [Cloudflare Tunnel API permissions](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel-api/) · [Workers subdomain permissions](https://developers.cloudflare.com/api/workers/subdomains/methods/update/)
2. Save this example as `cloudflare.json` in the private configuration directory from the headless setup. Replace the IDs, hostname, and absolute paths. Give the config and token files mode `0600` and their enclosing directories mode `0700`.

```json
{
  "account_id": "YOUR_ACCOUNT_ID",
  "zone_id": "YOUR_ZONE_ID",
  "hostname": "rays.example.com",
  "api_token_file": "/home/rays/.config/rays-connect/cloudflare-api-token",
  "cloudflared_binary": "/usr/local/bin/cloudflared",
  "protocol": "http2",
  "worker_bridge": true
}
```

3. In the [direct CLI startup command](#run-the-cli-directly), replace `--public-base https://rays.example.com` with `--cloudflare-config "$HOME/.config/rays-connect/cloudflare.json"`. Rays derives the public base from `hostname`. Set `worker_bridge` to `false` for a managed Tunnel alone.
4. Check the tunnel hostname's `/health` URL. With the Worker enabled, find its `workers.dev` URL in Cloudflare's **Workers & Pages**, and check that URL's `/health` too. Keep the tunnel hostname as the primary control URL. Clients learn eligible Worker URLs through the signed policy and can use them as HTTPS transport endpoints. [Cloudflare workers.dev routing](https://developers.cloudflare.com/workers/configuration/routing/workers-dev/)

The Worker forwards only Rays health, API, and transport requests to the configured HTTPS origin. It carries the WebSocket and polling transports. Native raw TCP and QUIC use their own listeners. The app's **Administrator → Cloudflare** panel shows Worker accounts for servers running with managed Cloudflare ingress. Provider limits and terms apply. [Cloudflare Workers limits](https://developers.cloudflare.com/workers/platform/limits/)

## Run multihop

In a two-hop setup, the client connects to a Rays entry server, which sends outbound traffic through a SOCKS5 gateway on the entry host. That gateway connects to a separate exit server.

1. Set up an exit server and enroll the entry host as a device on it. Put that device's profile on the entry host as a private file. As the entry service user, run a second Rays CLI in client mode to create a loopback gateway. An existing operator-managed SOCKS5 gateway can also serve this role.

   ```sh
   rays-connect client --profile "$HOME/.config/rays-connect/exit.rays" \
     --listen 127.0.0.1:1081
   ```

2. Enter the gateway, check URL, and expected IP in the configuration builder or set `egress_socks`, `egress_check_url`, and `egress_expect_ip` in `server.json`. For direct CLI startup, add the following flags. Replace the check URL with a trusted HTTPS endpoint that returns the caller's IP as plain text, and replace the example IP with your exit's public IP.

   ```sh
   --egress-socks 127.0.0.1:1081 \
   --egress-check-url https://check.example.net/ip \
   --egress-expect-ip 192.0.2.10
   ```

3. Connect a client to the **entry** server. From the client device, confirm the expected exit IP through the local proxy, using the same check URL. The entry server removes a gateway from rotation when its checks fail. If all gateways fail, traffic through the entry fails closed.

   ```sh
   curl --fail --socks5-hostname 127.0.0.1:1080 https://check.example.net/ip
   ```

The same startup command accepts up to eight loopback `--egress-socks` addresses. Multiple gateways require an HTTPS check. Use `--egress-doh` to send DNS lookups through the chosen gateway, and enable `--egress-udp` only with a gateway that supports SOCKS5 UDP ASSOCIATE. Keep the exit profile pointed at the exit server so the route cannot loop back through the entry. Client direct-routing rules can bypass the tunnel for matching destinations.

## Use Rays in a development workflow

- **Proxy an application.** Connect with the installed app in SOCKS5 mode or run `rays-connect client --profile ./device.rays --listen 127.0.0.1:1080`. Use `curl --socks5-hostname 127.0.0.1:1080 https://example.com/` to test proxy-side name resolution and an HTTPS request.
- **Test a profile.** Run `rays-connect probe --profile ./device.rays --all --table` to verify the configured transports. See the [transport selection guide](docs/transport-selection.md) and [server catalog guide](docs/catalog.md).
- **Integrate with the API.** Start with `GET /health` and `GET /api/v1/server-info`. Administrative routes use an administrator session obtained through `POST /api/v1/login`. See the [control API routes](crates/rays-control/src/lib.rs) for inputs and behavior. Use a disposable loopback server and state directory when developing against the API.
- **Find the code.** [`crates/rays-cli`](crates/rays-cli) contains the CLI, [`crates/rays-runtime`](crates/rays-runtime) runs the server, [`crates/rays-network`](crates/rays-network) implements tunnels and SOCKS, and [`apps/rays`](apps/rays) contains the Tauri app. See the [app development notes](apps/rays/README.md).

## Reporting issues

[Open an issue](https://github.com/RaysConnect/rays-connect/issues) with the version, platform, connection mode, and a redacted error message. Include whether `/health` works locally and externally when reporting ingress problems. Keep profiles, passwords, tokens, and signing keys private.

## Build from source

Install Rust, Node.js, and the dependencies for your platform. The lockfiles pin Rust and npm dependencies. To build a specific release, check out its corresponding source revision.

```sh
git clone https://github.com/RaysConnect/rays-connect.git
cd rays-connect
cargo test --workspace --locked
cargo build --release --locked -p rays-cli
```

The headless binary is `target/release/rays-connect` on Linux and macOS. To install it for the current user, run:

```sh
install -d "$HOME/.local/bin"
install -m 755 target/release/rays-connect "$HOME/.local/bin/rays-connect"
install -m 755 scripts/rays-connect-configure.py "$HOME/.local/bin/rays-connect-run"
export PATH="$HOME/.local/bin:$PATH"
```

To work on the app, run the following from the repository root:

```sh
cd apps/rays
npm ci
npm test
npm run build
npm run tauri -- dev
```

- **macOS** requires Xcode command-line tools. From `apps/rays`, run `npm run tauri -- build --bundles app,dmg`.
- **Linux** requires WebKitGTK 4.1 development headers, GTK 3, libayatana-appindicator, librsvg, and OpenSSL development headers. From `apps/rays`, run `npm run tauri -- build --bundles deb`.
- **Android** requires Java 21, Android SDK 36, NDK `28.2.13676358`, and Rust target `aarch64-linux-android`. From `apps/rays`, run `npm run android:init` and `npm run tauri -- android build --target aarch64 --apk --ci`. Use your own signing identity for builds you distribute.
- **Windows** setup and MSI and setup EXE packaging are covered in the [Windows installer guide](docs/windows-installer.md).

## License

Rays Connect is licensed under the [GNU General Public License, version 3](LICENSE), or any later version. Third-party components retain their own license terms and notices.
