# Rays Connect

Rays Connect includes a Rust tunnel engine, a server and administration API, and a Tauri client. Clients can connect through a local SOCKS5 proxy or through system VPN integration on supported platforms. A connection profile from a Rays server administrator is required.

[Downloads](https://raysconnect.github.io/) · [Release history](https://github.com/RaysConnect/rays-connect/releases) · [Report an issue](https://github.com/RaysConnect/rays-connect/issues)

## Build and test

Install Rust, Node.js, and the dependencies for your platform. The lockfiles pin the Rust and npm dependencies used by the source release.

```sh
cargo test --workspace --locked
cargo build --release --locked -p rays-cli
cd apps/rays
npm ci
npm test
npm run build
```

- **macOS** requires Xcode command-line tools. From `apps/rays`, run `npm run tauri -- build --bundles app,dmg`.
- **Linux** requires WebKitGTK 4.1 development headers, GTK 3, libayatana-appindicator, librsvg, and OpenSSL development headers. From `apps/rays`, run `npm run tauri -- build --bundles deb`.
- **Android** requires Java 21, Android SDK 36, NDK `28.2.13676358`, and Rust target `aarch64-linux-android`. From `apps/rays`, run `npm run android:init` and `npm run tauri -- android build --target aarch64 --apk --ci`. Use your own signing identity for builds you distribute.

The [application documentation](apps/rays/README.md) covers development. The [connection and routing guide](docs/connection-modes-and-routing.md) explains how the client handles traffic.

## Reporting issues

Include the version, platform, connection mode, and a redacted error message. Keep profiles, enrollment tokens, and signing keys private.

## License

Rays Connect is licensed under the [GNU General Public License, version 3](LICENSE), or any later version. Third-party components retain their own license terms and notices.
