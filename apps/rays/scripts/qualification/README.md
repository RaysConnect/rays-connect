# Android separate-UID VPN probe

## Resource profiling on a physical device

With Rays running, collect a read-only CPU and memory report:

```sh
node apps/rays/scripts/qualification/android-resources.mjs 120 android-resources.json
```

Set `ADB` to the SDK's adb executable if it is not on PATH, and use
`ANDROID_SERIAL` when multiple devices are attached. The script samples process
CPU counters, thread count, RSS, PSS, native heap and graphics memory every five
seconds. It discovers the app's isolated WebView renderer from its bound service
records and includes it alongside the main process and native VPN service.
An unexpected process exit or unreadable process counter fails the run.

Run separate phases for SOCKS transfers, VPN transfers, visible idle and
background idle. Keep test traffic and screen state consistent when comparing
builds. CPU 100% means one occupied core, rather than the whole device; RSS
contains shared mapped pages, so use combined PSS for attributed memory.
Memory snapshots and ADB itself add measurement overhead. USB charging and
short temperature observations cannot establish battery life or long-term
stability. This tool does not reset device statistics, clear app data, enable
debugging in a release APK, or install an always-running profiler.

## Network qualification

This small standalone APK is for isolated VPN qualification. It has package ID
`com.rays.qualification` and requests only `android.permission.INTERNET`; it
contains no VPN service, proxy settings, credentials, or host-specific values.
It makes TCP, UDP, and DNS requests from a UID separate from Rays Connect.

Build with the installed Android SDK 36 and Android Studio JBR:

```sh
apps/rays/scripts/qualification/build_probe.sh /tmp/rays-qualification.apk
```

The script creates a fresh temporary signing key in its build directory and
removes that directory at exit. This signature is for temporary test sideloads
only; it is not a production or store signing identity. The APK is verified
with the installed `apksigner` after building.

Install and run against test services on an isolated emulator (replace the
placeholders locally):

```sh
adb -s "$SERIAL" install -r /tmp/rays-qualification.apk
adb -s "$SERIAL" shell am start -n com.rays.qualification/.ProbeActivity \
  --es tcp_host "$TCP_HOST" --ei tcp_port "$TCP_PORT" \
  --es tcp_mode echo --es tcp_request rays-qualification-tcp \
  --es udp_host "$UDP_HOST" --ei udp_port "$UDP_PORT" \
  --es udp_request rays-qualification-udp --es udp_expected rays-qualification-udp \
  --es dns_host "$DNS_HOST"
adb -s "$SERIAL" logcat -d -s RaysQualProbe:I '*:S'
```

TCP echo mode reads exactly the request length and requires an exact byte-for-
byte echo, so a persistent echo connection does not wait for EOF. To test an
HTTP endpoint, set `tcp_mode` to `http`, `tcp_request` to a path, and
`tcp_expected` to a unique response marker. HTTP mode reads a bounded response
until EOF. UDP replies are received from the connected destination peer and must exactly
match the UTF-8 bytes of `udp_expected`. DNS uses Android's `InetAddress` resolver.

Logs contain only each probe's PASS/FAIL result and TCP/UDP received byte
counts; they do not print hosts, addresses, payloads, or response bodies. DNS
may be served from the OS cache, so a DNS pass alone does not prove VPN DNS
routing; use a unique, uncached test hostname under a zone you control when
qualifying DNS forwarding.

## Isolated Android lifecycle and traffic check

`android_lifecycle_smoke.mjs` exercises native enrollment and restart restore,
the separate-UID TCP/UDP/DNS probes, stop cleanup, quota settlement, and two
extra same-profile stop cycles. It deliberately replaces local enrollment
state and clears the probe log, so use only a newly created disposable AVD
whose name begins with `RaysTask-`. It verifies the selected serial reports
that exact AVD name before touching app data or creating temporary ADB
mappings. It refuses physical devices.

Start the local test server binary, an IPv4 echo target on the host, and a
resolver reachable through that test server. The harness starts and verifies
its own server listener and TCP/UDP echo listeners; `--dns-host` should be a
fresh uncached name in a zone you control. For example:

```sh
node apps/rays/scripts/qualification/android_lifecycle_smoke.mjs \
  --serial emulator-5554 --avd-name RaysTask-local \
  --cli target/release/rays-connect --resolver 192.168.200.1 \
  --target-host 192.168.200.101 --dns-host "$UNIQUE_DNS_NAME" \
  --probe-apk /tmp/rays-qualification-udp-exact.apk
```

The current debug app must be installed and open on that disposable AVD. The
script may accept Android's first-run VPN consent dialog only after verifying
the focused system dialog and its explicit `OK` button. Add `--consent-denial
true` on a fresh AVD to verify the Cancel path before accepting a second prompt;
add `--os-revoke true` to use Android VPN Settings to revoke a running service.
Each Stop duration is measured from the first native Stop request through OS
absence. ADB operations and WebView IPC have bounded timeouts. Cleanup removes
only mappings and test app state created by the run.
