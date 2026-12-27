# Tauri Android system VPN plugin

This plugin provides an Android `VpnService` front end for the separate `rays-android-vpn` Rust packet bridge. Android owns consent, the VPN TUN, routes, foreground notification, package exclusion, and service lifecycle. Rust owns packet-to-SOCKS forwarding and the TUN descriptor transferred through JNI.

The plugin is Android-only. Desktop and iOS builds report system VPN as unsupported. It does not support Android Always-on VPN because service restart cannot safely restore the active SOCKS endpoint and policy state.

## App integration

Add `tauri-plugin-rays-vpn = { path = "../../../crates/tauri-plugin-rays-vpn" }` to the Tauri app crate and register `tauri_plugin_rays_vpn::init()` on the app builder. The plugin build helper includes its `android/` library module and merges its manifest into the app. The final app library must be named `rays_connect_lib`, matching `NativeBridge.loadLibrary`.

The merged manifest declares `RaysVpnService` at `com.rays.connect.vpn.RaysVpnService`, protected by `BIND_VPN_SERVICE`, with the `android.net.VpnService` action and a `systemExempted` foreground-service type. This service is exported only behind Android's signature-level VPN binding permission. Always-on is explicitly disabled.

The frontend Tauri plugin commands are:

```js
await invoke("plugin:rays-vpn|start", {
  payload: {
    socksAddr: "127.0.0.1:1080",
    dnsResolver: "1.1.1.1",
    ipv6Enabled: true,
    mtu: 1500,
    applicationPolicy: "all", // all | include | exclude
    applications: [] // Android package IDs, at most 64
  }
});
await invoke("plugin:rays-vpn|status");
await invoke("plugin:rays-vpn|stop", { payload: { generation } });

// Android stores the credential encrypted and scoped to this API origin.
await invoke("plugin:rays-vpn|save_admin_password", { origin, password });
const savedPassword = await invoke<string | null>("plugin:rays-vpn|load_admin_password", { origin });
await invoke("plugin:rays-vpn|clear_admin_password", { origin });

// Opens Android's system document picker; returns false if the user cancels.
const saved = await invoke<boolean>("plugin:rays-vpn|export_routing_file", { contents: routingJson });
const imported = await invoke<string | null>("plugin:rays-vpn|import_routing_file");
```

Routing exports are limited to 128 KiB and the `{ "bypass": [...] }` format with at most 256 rules. Android writes the JSON to the document URI selected by the user; it does not save or share a file until the user chooses a destination.
Routing imports use Android's system document picker and read the selected content URI directly, so both document providers and file providers work without resolving a filesystem path. Input is bounded to 128 KiB while streaming; cancellation returns `null`.

Saved admin passwords use an AES-GCM key held by Android Keystore and ciphertext in the app's `noBackupFilesDir`, so the saved credential survives app process restarts and is excluded from Android backup. The normalized HTTPS origin is authenticated as AES-GCM additional data and determines the ciphertext filename. Plain HTTP is accepted only for `localhost` and `127.0.0.1`; paths other than `/`, credentials, query strings, and fragments are rejected. Passwords and origins are length bounded, and command failures do not include credential data.

`start` requests OS consent when needed and reports `starting`; only `running` means the Rust bridge initialized. That status does not prove an end-to-end packet reaches a remote server. Permission denial rejects the start call and leaves status stopped. Revocation and user stop pass through stopping and then stopped; bridge/service failures remain failed with a message. `cleanupPending` stays true while bridge teardown is incomplete; keep Start disabled and allow Stop to retry cleanup until it becomes false. Always poll status and fail closed in the UI.

## Routing and ownership

The service sets an IPv4 TUN address, `0.0.0.0/0`, and DNS sink `10.0.0.2`. Optional IPv6 adds an interface address and `::/0`; when disabled, Android receives no IPv6 route so that family stays blocked rather than bypassing the VPN. `applicationPolicy: "all"` tunnels all other apps, while `"include"` tunnels only the listed packages and `"exclude"` sends the listed packages directly. Android allows either an allowed list or a disallowed list, never both. Include mode never includes Rays itself; all/exclude mode always exempts Rays with `addDisallowedApplication(packageName)`. Every Rays package socket, including UI/API and carrier sockets, remains outside the VPN to prevent recursion. Missing packages, duplicates, invalid IDs, empty include lists, and attempts to include Rays are rejected before opening a TUN. Policy changes require stopping and restarting the VPN.

This application policy is separate from destination rules applied by the local SOCKS engine. App-level direct access bypasses destination processing entirely. The new membership policy is Kotlin-unit tested and compiled; actual OS per-UID enforcement with these new lists still needs an integrating APK/device run.

After `Builder.establish()`, Kotlin passes the borrowed descriptor to JNI. Rust duplicates it before parsing and owns that copy in the bridge worker; Kotlin retains the original `ParcelFileDescriptor` for the active VPN and closes it during stop, revoke, or startup-failure cleanup. The bridge handle is stored under a monotonically increasing session ID; stop/status commands are generation/session scoped. No tun2proxy JNI singleton is used.

The service's single worker serializes start and stop. Startup waits for Rust initialization on that worker, never the Android main thread. Stop, revoke, and destroy wait for Rust bridge stop off-main, then close the service's TUN wrapper and remove the foreground notification. The service keeps an active status monitor and tears down the VPN if the worker exits unexpectedly.

## Validation status

Rust unit coverage verifies that JNI's borrowed descriptor duplicate closes after config rejection while the caller retains ownership of the original. Kotlin state tests cover generation changes, duplicate-start rejection, failed teardown retry gating, idempotent Stop, and restart after cleanup. The plugin's Android library unit tests and an integrating app APK build pass. Consent, separate-UID packet capture, DNS, UDP, IPv6, and revoke still require device qualification.

Primary references: [Tauri mobile plugin development](https://v2.tauri.app/develop/plugins/develop-mobile/), [Android VPN guide](https://developer.android.com/develop/connectivity/vpn), [`VpnService.Builder`](https://developer.android.com/reference/android/net/VpnService.Builder), [Android foreground service types](https://developer.android.com/develop/background-work/services/fgs/service-types).
