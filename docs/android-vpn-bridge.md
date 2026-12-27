# Android VPN bridge foundation

The `rays-android-vpn` crate is a standalone native bridge foundation. It does not declare or start Android components. The `tauri-plugin-rays-vpn` integration now owns VPN consent, `VpnService`, notification, routes, DNS, package exclusion, and service cleanup. The app starts the authenticated SOCKS client before requesting the VPN. Device packet qualification is still in progress.

## Rust API and ownership

Start the existing Rays client first and wait for its loopback SOCKS listener to be ready. Then, after `VpnService.Builder.establish()` returns a `ParcelFileDescriptor`, provide an owned duplicate to the Rust API. The JNI adapter duplicates the borrowed Android fd immediately; Kotlin closes the original `ParcelFileDescriptor` in `finally`:

```rust,ignore
let handle = rays_android_vpn::start(
    owned_tun_fd,
    rays_android_vpn::Config {
        socks_addr: "127.0.0.1:1080".parse()?,
        dns_resolver: "1.1.1.1".parse()?, // explicit choice; use a resolver supporting TCP/53
        ipv6_enabled: true,
        mtu: 1500,
    },
)?;
handle.wait_running(std::time::Duration::from_secs(5)).await?; // bridge initialized, not an end-to-end health check
```

The crate validates the loopback SOCKS address, DNS address, and MTU. It duplicates the TUN fd for the TUN library, registers its async descriptor inside its Tokio runtime, uses the pinned `tun2proxy` 0.8.3 Rust `run` API, caps active sessions at 64, and uses DNS-over-TCP. `wait_running()` means the TUN descriptor is registered and tun2proxy has initialized its packet loop and yielded waiting for packets. It does not verify that the local SOCKS listener accepts connections or that a packet reaches the remote network. `stop().await` signals cancellation and waits up to eight seconds for the worker to exit and release its fd; dropping the handle also signals cancellation. If `wait()` returns unexpectedly, the service must close the Android VPN interface and stop the SOCKS client rather than leave a disconnected TUN route active.

Do not use tun2proxy's automatic `setup` route/DNS configuration. Android's `VpnService.Builder` has already configured the interface and owns all system routing. The crate creates a new Tokio runtime for the packet worker so cancellation drops its bounded flow tasks without calling the upstream C/JNI wrapper that has process-global stop state.

## VpnService responsibilities

The service should perform these steps in order:

1. Obtain user consent with `VpnService.prepare()` and run as a foreground service while active. A second VPN is mutually exclusive and can revoke this service.
2. Configure the interface MTU to match `Config.mtu`, assign a private IPv4 interface address, add `0.0.0.0/0`, and set the VPN DNS server to a TUN-routed sink such as `10.0.0.2`. The Rust bridge forwards DNS requests over TCP to the explicitly configured resolver through the local SOCKS listener.
3. Add an IPv6 interface address and `::/0` route only when `ipv6_enabled` is true. If false, configure no IPv6 route/address/DNS so Android blocks that family rather than sending it directly over the physical network.
4. Call `addDisallowedApplication("com.rays.connect")` before `establish()`. This excludes the full Rays package from the VPN, keeping its carrier sockets on the underlying network and preventing recursion. All other included packages use the TUN. This also means the Rays UI's own web/API sockets bypass the VPN.
5. Establish the TUN, give JNI its borrowed descriptor so it can duplicate ownership, close the original descriptor in `finally`, and start the bridge with the active SOCKS port and selected DNS resolver, and expose only a bridge-initialized state after `wait_running` succeeds. This signal is not end-to-end connectivity; the crate has no packet probe or SOCKS health check. Keep the `BridgeHandle` owned by the service.
6. On `onRevoke()`, `onDestroy()`, user disconnect, SOCKS-client exit, or bridge exit, cancel the bridge and close the TUN descriptor/interface. Stop the SOCKS client after the bridge stops. Do not silently fall back to physical networking while displaying a connected state.

`addDisallowedApplication` is package-wide and was chosen because it is the platform-supported way in this foundation to exempt Rays carrier sockets. It cannot selectively protect only those sockets. An app-level VPN with precise per-socket protection would require a different native networking integration.

Android's system VPN consent does not by itself guarantee fail-closed behavior after the service disconnects. The current plugin explicitly disables always-on support because it cannot securely reconstruct an authenticated SOCKS session after process restart. Always-on/lockdown must not be advertised as a supported recovery mode. Without lockdown, the app must accurately report disconnected state and the OS may return traffic to the underlying network.

## Data plane limits and tests

`tun2proxy`'s virtual-DNS mode currently synthesizes an address from a single configured pool; it is not used here because it does not preserve ordinary A and AAAA DNS responses. DNS-over-TCP preserves those records and sends queries through SOCKS. The chosen resolver must accept TCP on port 53. General UDP uses SOCKS5 UDP ASSOCIATE and the existing Rays client encapsulates that datagram channel in its selected carrier. This crate cannot verify that device OEM routing, UDP, or DNS behavior works end-to-end.

Host fixture tests cover validation, bounded configuration, Tokio async-descriptor registration context, worker cancellation, status transitions, failure reporting, and fd release. The Android target compiles for `aarch64-linux-android` against NDK 28.2, but this does not create a VPN interface or change host routes. Remaining checks include APK integration with the actual package manifest, user-consent testing, IPv4/IPv6 and DNS packet tests on emulator and device, UDP echo through the real client, sleep/network handoff, revoke, and worker crash. The bridge is wired into the Android Tauri app and the debug APK compiles. Four Kotlin state tests and one plugin descriptor-ownership test pass. Separate-UID TCP/UDP/DNS, revocation and teardown qualification is in progress; it is not yet a qualified system VPN.

Primary references: [Android VPN guide](https://developer.android.com/develop/connectivity/vpn), [`VpnService.Builder`](https://developer.android.com/reference/android/net/VpnService.Builder), [tun2proxy 0.8.3 repository metadata](https://github.com/tun2proxy/tun2proxy/blob/master/Cargo.toml), [tun2proxy Rust run API](https://docs.rs/tun2proxy/latest/tun2proxy/fn.run.html), [upstream MIT license](https://github.com/tun2proxy/tun2proxy/blob/master/LICENSE).
