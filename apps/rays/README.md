# Rays Connect

Rays Connect is a Tauri 2 desktop and Android client. The macOS client exposes a local SOCKS5 proxy at `127.0.0.1:1080`. Configure an application to use that address after importing or enrolling a valid Rays profile. Android additionally integrates a consent-driven VpnService packet bridge; see [Android qualification](docs/android-qualification.md) for the exact tested build and remaining release gates.

The profile parser and tunnel client live in `crates/rays-network`. Imported profiles and server catalogs stay in process memory and are cleared when the application exits. Native device enrollment validates the trusted server keys before sending the one-time token and saves the generated profile privately in app data for restart recovery. If saving fails, the profile remains usable in memory and the interface offers a private-save retry without consuming another token. Admin access uses the control API and keeps its bearer token in memory only.
On a single profile, the native client can use Auto endpoint selection or pin a validated endpoint ID. Endpoint changes take effect on the next connection, and manual selection fails closed without fallback.

## Server catalogs

The native client accepts either a single connection profile or a version 1 server catalog. A catalog contains `servers`, each with an `id` and a normal profile, plus an optional `manual_server` ID. With no manual choice, Rays authenticates the configured servers and selects the lowest-latency reachable one. A manual choice probes only that server and fails closed. Changing the selector takes effect on the next connection; the current SOCKS session is not migrated between server exits.

## Local server mode

The macOS app includes a local server mode that binds only to `127.0.0.1:8765` and stores server state under the app data directory. The administrator password is entered when starting the server and kept in memory. The Android app and browser client do not run the local server. The desktop panel accepts an optional loopback SOCKS egress gateway; it fails closed if unavailable and disables UDP in gateway mode. Direct egress is the default and exposes the server public IP to destination hosts. See [egress privacy](docs/origin-privacy.md).

The desktop server panel also supports an explicit Cloudflare workflow. Entering a token and choosing **Inspect plan** makes read-only Cloudflare API calls and saves a private recovery checkpoint. The panel shows the hostname, upstream, and tunnel before **Apply plan** makes changes. Applying can create public DNS; configure Cloudflare Access separately when required. The Cloudflare API token remains in process memory. The connector credential is kept in a private app-data file, and `cloudflared` is started with an explicit absolute binary path; it is not passed the credential in command arguments. Provisioning and connector controls are unavailable in the browser and Android app.

## Web UI

Run `npm install`, then `npm run dev`. Set `VITE_API_BASE_URL` to the control API origin when it is not same-origin. Remote API origins must use HTTPS; HTTP is accepted only for loopback development.

## macOS app

Run `npm run tauri -- build --bundles app`. The unsigned app bundle is written under `src-tauri/target/release/bundle/macos`.

## Android APK

With Android Studio, the Android SDK/NDK, and Rust target `aarch64-linux-android` installed, run `npm run android:init` once. This generates the Tauri Android project and pins both generated AGP plugin declarations to 8.12.1, Kotlin to 2.2.20, the Gradle wrapper to 8.14, and Android SDK compile/target to 36. Then run:

```sh
npm run tauri -- android build --debug --target aarch64 --apk --ci
```

The debug APK is generated under `src-tauri/gen/android/app/build/outputs/apk`.

## Checks

`npm run test` covers profile-input states, proxy state mapping, locale direction, API URL security rules, and bearer-auth errors. `npm run build` checks TypeScript and builds the web assets.
