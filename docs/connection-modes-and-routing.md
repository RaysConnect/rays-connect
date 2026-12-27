# Connection modes and shared routing

**Planning baseline: 2026-10-08.** This document records an implementation plan; it does not claim that the modes or routing rules described below are shipped.

## Current implementation boundary

The client engine in [`crates/rays-network/src/client.rs`](../crates/rays-network/src/client.rs) starts a loopback SOCKS5 listener and authenticates an encrypted Noise session for SOCKS `CONNECT` and `UDP ASSOCIATE`. Its current SOCKS handlers send destinations through that session; there is no shared `DIRECT`/`TUNNEL` rules engine or local direct-connect branch.

Desktop Tauri builds call that client and expose its SOCKS address. They do not install a system proxy or a tunnel adapter. Android additionally has a [`VpnService` plugin](../crates/tauri-plugin-rays-vpn/README.md) and the [`rays-android-vpn` TUN bridge](../crates/rays-android-vpn/src/lib.rs): Android supplies a TUN descriptor and the bridge translates IP traffic into the local SOCKS listener. The service excludes the Rays app package to keep carrier/control sockets out of the TUN. The plugin reports unsupported on desktop and iOS. No macOS Network Extension, Windows TUN/service, or Linux TUN/service adapter exists in this tree.

The first product distinction should be explicit:

| Mode | What it captures | What it cannot promise |
| --- | --- | --- |
| **SOCKS / per-app proxy** | Only applications configured to use the local SOCKS endpoint. Hostname-aware SOCKS requests retain the original hostname. | It does not capture other applications or make a non-proxy-aware app use the proxy. OS-wide proxy settings are not a universal substitute for a VPN. |
| **VPN** | Traffic selected by the operating system’s tunnel interface and routes, or by a supported flow proxy provider. | It requires a platform adapter, permissions/entitlements, DNS behavior, and a real packet/flow path. A local SOCKS listener by itself is not a system VPN. |

Per-app proxy and per-app VPN must also remain separate controls. “Per-app proxy” means explicitly configuring a proxy-aware application. “Per-app VPN” means the OS scopes traffic to an installed-app identity. The latter has platform policy and distribution restrictions, and cannot be inferred from an app-level SOCKS setting.

## Shared policy contract

Use one versioned, validated policy model for all connection modes. It belongs in local device preferences, not in an operator-signed server profile unless the operator explicitly owns the routing policy. It should contain a default action, ordered host/IP rules, and the selected connection mode. A reasonable initial contract is:

```text
default: tunnel
rules:
  - match: domain or IP/CIDR
    action: direct | tunnel
    priority: integer
```

`direct` is opt-in: an unclassified destination remains tunneled. Canonicalize domains to lower-case IDNA ASCII with a single trailing-dot normalization; match suffixes on DNS label boundaries. Normalize IP networks before comparison. Reject invalid rules and equal-priority conflicts instead of relying on iteration order. Define stable ordering as priority first, then the more-specific selector; if rules at the same effective priority and specificity disagree, reject the policy. Persist a schema version and validate the whole policy before applying it.

The decision API should take both the original destination (when known) and resolved address, for example `RouteDecision::evaluate(host: Option<Domain>, ip: IpAddr, port: u16)`. A SOCKS `CONNECT` request can provide a domain before DNS resolution; a raw IP request cannot. UDP must use the same policy function, not a separate rule table. A policy test suite should prove default-tunnel behavior, exact/suffix domain matching, CIDR longest-prefix matching, IPv4/IPv6 parity, priority/conflict behavior, and persistence migration.

### Domain rules and IP-only tunnels

Domain policy is exact when the incoming flow carries a hostname, as SOCKS `CONNECT` does. A packet TUN normally exposes destination IP addresses, not the hostname or the requesting application’s original DNS answer. A DNS-to-IP cache is not a safe general fix: DNS-over-HTTPS/TLS, OS DNS caches, short TTLs, CNAME chains, and shared hosting/CDN addresses can hide or ambiguate the relationship. Excluding an IP because one name mapped to it can send unrelated names and tenants directly. TLS SNI inspection is not a fallback: it is not present in every protocol, and encrypted client hello can hide it.

Therefore:

- IP/CIDR rules can be applied at a packet adapter using route prefixes.
- Domain rules can be applied reliably when the OS/provider supplies a hostname or when the application supplied it via SOCKS.
- A TUN implementation must keep ambiguous or unobserved destinations tunneled. Do not turn a domain direct-rule into a broad OS route exclusion based only on a shared IP mapping.
- If a future TUN mode must implement domain routing, first add an attributable mechanism such as a tested synthetic-address DNS map with expiry and collision handling, or use a flow-oriented OS provider that supplies endpoint names. Until then, expose the limitation and do not report domain bypass as enforced.

DNS is part of the route decision. In VPN mode, route the configured resolver through the selected secure path, prevent resolver queries from silently leaving the tunnel, and test IPv4 and IPv6 DNS separately. The Android bridge currently sends DNS-over-TCP to its configured resolver through SOCKS; this does not establish that arbitrary DoH/DoT or app-private resolvers are visible to the policy engine. Do not claim universal domain enforcement while that traffic is opaque.

`direct` also needs a documented point of egress. The recommended cross-mode meaning is “bypass the Rays overlay for this destination”; the adapter determines whether that is a local physical-network connection or a direct flow opened by a supported system flow provider. Do not silently change an unavailable direct path into a tunnel or vice versa. For Apple packet-tunnel mode, the path is constrained further below; a direct local socket branch from a packet tunnel provider is not an acceptable shortcut.

## Adapter and platform plan

| Platform | SOCKS/per-app proxy | VPN adapter plan | Per-app scope and gates |
| --- | --- | --- | --- |
| **Android** | Keep the local loopback SOCKS endpoint. Applications must opt in/configure it; the VPN toggle is not a proxy toggle. | Reuse `VpnService` and the existing JNI/TUN bridge. Keep carrier/control traffic outside the VPN using the existing Rays-package exclusion or `VpnService.protect()` for socket-level bypass. Add a rule-aware adapter only after route/DNS semantics are settled. Android’s builder supports allowed-app *or* disallowed-app sets, not both; an excluded app uses the underlying network. Route selection follows longest-prefix precedence on API 33+. | Package allow/include and disallow/exclude lists are an OS VPN feature. Preserve Rays’ exclusion so its encrypted carrier cannot loop into its own TUN. The current service excludes the entire Rays package, including its own app API requests. Consent, revoke, foreground service, active TUN descriptor lifetime, and route teardown already have device qualification; allowed-app mode and split-route correctness still need tests. See [Android VPN guide](https://developer.android.com/develop/connectivity/vpn) and [`VpnService.Builder`](https://developer.android.com/reference/android/net/VpnService.Builder). |
| **macOS** | Keep SOCKS as an explicit endpoint. If adding application integrations, store a proxy setting per supported application rather than claiming a system-wide or per-app interception guarantee from the loopback listener. | For flow interception, evaluate `NETransparentProxyProvider`/`NEAppProxyProvider` as a signed Network Extension. A packet tunnel is only appropriate if Rays actually tunnels packets to a remote network; do not adapt the current SOCKS flow proxy into a packet-tunnel provider that selectively claims packets then proxies them elsewhere. Apple documents this as an unsupported packet-tunnel use. | macOS per-app rules associate MDM-managed apps; non-MDM desktop per-app targeting is not a generally available proxy switch. Network Extension entitlement, extension target, signing, provisioning, notarization, installation/approval, and upgrade/removal behavior are gates. Apple documents packet/app-proxy app extensions as App Store-only on macOS and system extensions from macOS 10.15 for Developer ID distribution; verify the exact entitlement and distribution path before committing to a release channel. See [TN3120](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers), [TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment), [routing](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic), and [Network Extension entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension). |
| **Windows** | Expose the local SOCKS address and explicit per-application proxy instructions only for applications that support it. Do not equate Windows’ VPN proxy setting with an arbitrary per-app SOCKS setting. | Preferred first adapter: a user-mode packet worker over the official signed Wintun DLL, with a narrowly privileged Windows service responsible for adapter creation, address/route changes, and teardown. Keep route mutations transactional and restore only routes created by this service. WFP is an alternative only if process-identity filtering or enforced kill-switch policy requires it; a WFP callout brings kernel driver, signing, service, and upgrade obligations. | Windows VPNv2 supports MDM/profile-based traffic filters, app triggers, proxy settings, and split/forced routing for supported VPN profiles; this custom Noise carrier is not a native Windows VPN protocol plugin today. A custom Wintun adapter does not automatically supply robust per-app identity rules. Production driver/signing and elevated-service installation are gates. Wintun’s source repository is GPL-2.0 while its signed prebuilt DLL archive has a more permissive license; review the archive’s included license before packaging it. See [Wintun](https://www.wintun.net/), [Wintun integration docs](https://git.zx2c4.com/wintun/about/), [Windows Filtering Platform](https://learn.microsoft.com/en-us/windows/win32/fwp/about-windows-filtering-platform), [VPN profile options](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/vpn/vpn-profile-options), and [VPNv2 CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/vpnv2-csp). |
| **Linux** | Use the loopback SOCKS endpoint. Per-process proxying is explicit (for example, app-supported SOCKS configuration or a launcher environment); it is not system VPN capture. | Use `/dev/net/tun` plus a privileged helper/service to create the TUN and install/remove routes. Keep the Tauri UI/client unprivileged and use authenticated local IPC to ask the helper to apply a constrained, validated configuration. A network namespace can isolate development/integration tests. | Linux has no single cross-desktop per-app VPN UI contract. Per-app scope requires an explicit mechanism (separate namespace, supported cgroup/eBPF policy, or app proxy config); do not imply a TUN route is app-specific. TUN creation and route changes require `CAP_NET_ADMIN` or equivalent privileged service. See [Linux kernel TUN/TAP](https://docs.kernel.org/networking/tuntap.html). |
| **iOS / iPadOS** | SOCKS only applies inside applications that explicitly use it; iOS does not make a local SOCKS listener a general per-app system proxy. | The current plugin is unsupported here. A packet-tunnel extension is the consumer VPN candidate only if the server/data plane is a real packet tunnel to a remote network. The current flow-oriented Noise/SOCKS server opens TCP/UDP destination flows and is not a remote IP router; an iOS packet-tunnel port cannot honestly be called complete by connecting its packets to the present SOCKS bridge. | Apple requires the Network Extension entitlement and extension target. Apple’s per-app VPN routing is MDM configured; app-proxy provider configurations are managed-only on iOS. If per-app flow proxy is acceptable, scope the product to managed deployments and use the proper App Proxy provider. Otherwise defer iOS VPN until remote packet forwarding and the entitlement/distribution path are qualified. See [TN3120](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers), [TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment), [App Proxy Provider](https://developer.apple.com/documentation/networkextension/app-proxy-provider), and [per-app routing](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic). |

### Apple packet tunnel constraint

This is a design gate, not an implementation detail. Apple says a packet-tunnel provider is for packets sent over the tunnel to a remote network; it explicitly advises against using it to selectively take traffic and proxy it elsewhere. For macOS it recommends a transparent proxy for that flow-proxy use case. For iOS, Apple points to per-app VPN or destination-IP `includedRoutes`; per-app configuration is MDM-managed. Accordingly, the present “TUN packet → local SOCKS → remote per-flow origin socket” bridge is suitable for its currently qualified Android scope, but must not be relabeled as an Apple VPN implementation. Choose between (a) implementing a packet-routing exit that transports and injects IP packets into a remote network, or (b) restricting Apple support to a correctly entitled flow-proxy provider with its documented macOS/iOS deployment scope.

## Mode changes, persistence, and failure behavior

Treat mode and routing policy as device-local preferences, separate from the imported profile’s server identity, pinned key, endpoint credentials, and signed server policy. Persist through the app’s existing private/atomic state path, with an explicit schema version. Never serialize ephemeral connection status as preference state.

Mode transitions should be serialized:

1. Validate the selected mode and its platform capability before changing the active connection.
2. If connected, stop the active mode and await confirmed resource cleanup: SOCKS listener/flow tasks, TUN descriptor, routes, OS proxy/provider state, and carrier sockets.
3. Persist the user’s selected mode and rules atomically. Do not persist secrets or route-proxy credentials into logs.
4. Start only the selected adapter. Report `running` only after its OS interface/provider is active and the carrier is authenticated; separately qualify end-to-end packets with a probe.
5. If startup fails, clean up partially installed OS state and report failure. Do not silently fall back to another mode. Leave the requested mode visible so the user can correct the platform/permission problem or explicitly choose another mode.
6. On app/service/extension crash, revoke, logout, or OS restart, remove transient routes and restore only the settings this install owns. On restart, reload persisted mode/rules but require the platform to reauthorize/restore the adapter before reporting active.

For a platform without a shipped adapter, disable its VPN choice with an explicit reason; it may still expose the SOCKS mode where the UI can show a reachable local SOCKS endpoint. Never show “VPN connected” from a SOCKS-ready state.

## Executable acceptance plan

Run these gates in order. Every platform test must use an isolated VM, emulator, network namespace, or disposable device profile; do not edit the developer machine’s default routes.

### 1. Policy engine (host CI; no OS routing)

- Table-driven unit tests for defaults, domain canonicalization/suffix boundaries, CIDR specificity, priority ties, IPv4/IPv6, invalid/duplicate rules, state migration, and round-trip persistence.
- Tests prove direct is opt-in and a missing hostname/DNS correlation returns `Tunnel`.
- Shared-CDN fixture maps two unrelated domains to one address. A direct rule for one domain must not bypass the other. Test expired DNS entries and CNAME aliases.
- For SOCKS TCP and UDP, assert that `Tunnel` creates an authenticated Noise flow and `Direct` uses the explicitly implemented local/direct adapter. Assert routing result and byte counters; status labels alone do not count.

### 2. SOCKS mode (all platforms)

- Start only the loopback listener; verify its bound address is loopback and no system route, VPN, or proxy setting changed.
- Configure a proxy-aware test application to use SOCKS; verify TCP and UDP as implemented. Start a second application with no proxy setting and prove it remains outside the SOCKS mode.
- Exercise explicit direct and tunnel rules by hostname and literal IP, DNS failure, IPv6, connect refusal, cancellation, and restart. Verify which network/exit observes each connection.
- Confirm no interface reports VPN/traffic protection merely because SOCKS is ready.

### 3. Android VPN mode

- On an API 36 emulator, run the app and a separate-UID probe. Test allow-list and disallow-list separately (the Builder cannot combine them), verify app UID inclusion/exclusion, carrier/control socket exclusion, IPv4 and IPv6 behavior, resolver traffic, and direct/tunnel rules.
- Capture both TUN and underlying-interface traffic. For tunnel destinations, prove payload is carried only through the authenticated tunnel; for direct destinations, prove the documented direct path and that unrelated destinations remain tunneled. Include shared-IP and DoH cases and assert they stay tunneled/unsupported when unclassifiable.
- Test consent denial, Settings revoke, Stop during connect/traffic, repeated start-stop, mode changes, and process death. Wait for `tun0`, VPN `NetworkAgent`, service, descriptor, and owned routes to disappear; assert resource cleanup, not just plugin status.

### 4. Linux VPN mode

- In a disposable network namespace/container with only the required `CAP_NET_ADMIN`, create the TUN, install IPv4/IPv6 routes and DNS, run a controlled HTTP/TCP/UDP echo target, then remove the interface and routes on normal stop, SIGTERM, crash, and startup failure.
- Use `ip route`, packet capture, TUN reads, DNS capture, and server accounting to verify tunnel/direct rules. Check no traffic escapes when a tunneled route has no active tunnel. Test the privileged helper’s IPC authorization and reject arbitrary route/interface requests.

### 5. Windows VPN mode

- On a disposable Windows VM, install the signed Wintun package and service with elevation; configure address, DNS, full/split routes and rollback. Run separate user-process tests for supported app-scoped behavior.
- Capture Wintun and physical-interface traffic for tunnel/direct destinations; test IPv4, IPv6, resolver/DoH limitation, sleep/resume, adapter removal, service crash, uninstall/upgrade, and restore routes exactly.
- If using WFP, add driver signing/HVCI/Secure Boot matrix tests and validate filter ownership/removal. A development test-signing setup is not a release test; Microsoft notes driver signature requirements and test-signing’s administrator/reboot implications.

### 6. macOS Network Extension

- First validate the product distribution choice, entitlement approval, extension bundle/signature/provisioning, and user/system-extension installation on a clean supported macOS VM. Confirm the same team/signing identity and that uninstall removes the provider.
- Test SOCKS mode independently from the Network Extension. For a flow proxy, test host-aware TCP/UDP and direct/tunnel rules using provider flow metadata; exercise sleep/wake, app/provider crash, user revoke, and routes/settings cleanup.
- For a packet tunnel, do not pass acceptance with the SOCKS bridge. Require a packet-routing remote exit and packet-injection test, including direct rules represented by supported route semantics.

### 7. iOS / iPadOS

- Run on a physical device with the signed Network Extension entitlement; simulator compilation does not prove VPN entitlement or provider lifecycle.
- If per-app flow proxy is selected, use a supervised/MDM device, install the managed configuration and target app rules, then validate TCP/UDP and that non-target apps are excluded. If consumer full VPN is selected, wait for the packet-forwarding exit architecture and verify full IPv4/IPv6/DNS through remote packet capture.
- Test consent, user disconnect, system revoke, app update/reboot, provider crash, connectivity switching, and OS-visible VPN teardown. Do not claim iOS per-app support from a simulator or a SOCKS-only test.

## Remaining gates

1. Apps/Control are still defining mode preferences and shared routing semantics; keep this policy device-local until ownership and override rules are agreed.
2. Implement and test the shared classifier and DNS/hostname evidence path before adding any direct toggle. Domain-based TUN bypass is a known correctness/privacy risk on shared IPs and opaque DNS.
3. The only qualified system VPN adapter is Android. Desktop clients currently expose SOCKS only; the iOS plugin explicitly returns unsupported.
4. Select an Apple architecture and release lane (entitlements/signing/MDM versus consumer packet VPN) before allocating extension work. Current remote SOCKS flow handling is not an Apple packet-routing VPN.
5. Build platform adapters with lifecycle cleanup and packet/flow evidence; publish per-platform scope limitations until each acceptance section passes.

## Official platform references

- Android: [VPN guide](https://developer.android.com/develop/connectivity/vpn), [`VpnService.Builder`](https://developer.android.com/reference/android/net/VpnService.Builder).
- Apple: [TN3120 packet tunnel expected uses](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers), [TN3134 provider deployment](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment), [Network Extension routing](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic), [App Proxy Provider](https://developer.apple.com/documentation/networkextension/app-proxy-provider), [Network Extension entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension).
- Windows: [Wintun](https://www.wintun.net/), [Wintun API/integration documentation](https://git.zx2c4.com/wintun/about/), [Windows Filtering Platform](https://learn.microsoft.com/en-us/windows/win32/fwp/about-windows-filtering-platform), [VPN profile options](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/vpn/vpn-profile-options), [VPNv2 CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/vpnv2-csp), [driver test signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option).
- Linux: [Kernel TUN/TAP documentation](https://docs.kernel.org/networking/tuntap.html).
