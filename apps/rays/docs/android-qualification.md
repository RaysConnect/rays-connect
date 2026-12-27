# Android VPN qualification

The stripped API 36 arm64 debug APK passed the isolated end-to-end client test after the Android bridge shutdown fix and the vendored `ipstack` TCP-drop fix. Separate-UID TCP, UDP, and controlled DNS requests traversed Android's VPN UID route; consent denial failed closed; Android Settings-driven disconnect and repeated Stops removed the TUN interface, VPN network, service, and TUN file descriptor. This is emulator qualification, not production signing or a physical-device release claim.

## Exact tested artifacts

| Artifact | Size | SHA-256 |
| --- | ---: | --- |
| Stripped QA APK `target/qualification/rays-connect-android-api36-arm64-ipstack-drop-stripped-debug-qa.apk` | 61,196,097 bytes | `99613e06b4433e532e3b18375c32b44a0264bbece0e4b457c8ae422047f41057` |
| Original full debug APK `target/qualification/rays-connect-android-api36-arm64-ipstack-drop-debug.apk` | 253,228,349 bytes | `3d097faa41f03237515cdd31219060a05aa76c171b321e4130087ab1efe11457` |
| Original packaged `librays_connect_lib.so` | 245,726,272 bytes | `c6614bbfba9e2cfb7b7b3fdcb4db7d6b4fce4eb66b3de01f1c4192667f3c9b26` |

The stripped APK is about 75.8% smaller than the original. Its packaged ARM64 library is 54,174,368 bytes. The `.text` section hash before and after `llvm-strip --strip-debug` is identical: `fa36d794541a3baeb30d8692c429d832274862059726767770e07eaf0c1cc05c`. The stripped copy was zip-aligned and verified with Android APK Signature Scheme v2/v3 using an ephemeral QA key that was discarded after signing. This is a test-only debug signature, not a release signature. Production signing, store distribution, and physical-device qualification remain open. Both APKs contain only `lib/arm64-v8a/librays_connect_lib.so`.

## Test evidence

The latest stripped-copy test ran on disposable AVD `RaysTask-stripped-qa` (API 36 arm64, serial `emulator-5554`). The harness created an isolated local server and temporary account, enrolled through native IPC, stored the profile in app-private storage, and restored its summary after force-stopping and relaunching the app. The resolver preference also restored. The WebView storage check found neither the one-time enrollment token nor the server public key.

The first VPN consent prompt was explicitly denied. The plugin remained stopped and the OS had no TUN interface, VPN network, or service. The second prompt was explicitly accepted. Android's UID ranges included the separate qualification probe UID and excluded the Rays app UID, avoiding carrier recursion.

Three unique 20,026-byte TCP echo requests, a 25-byte UDP echo, and a fresh DNS query through the controlled LAN resolver passed. The owned listener received 60,078 TCP payload bytes and 25 UDP payload bytes. After graceful client disconnection and a graceful same-database server restart, consumed usage was 153,494 bytes and reserved usage was zero, above the harness minimum of 120,206 bytes (`2 × (60,078 + 25)`). This is whole-session application traffic accounting; it does not attribute every charged byte to the unique probe markers.

The primary double-Stop and two further rapid start/stop cycles all passed OS absence checks: no `tun0`, VPN NetworkAgent, `RaysVpnService`, or TUN descriptor remained. End-to-end Stop durations, measured from before the first native Stop through OS absence, were 579 ms, 463 ms, and 451 ms. Android Settings-driven VPN disconnect also passed; the OS absence check completed in 134 ms after native stopped status. This is not total Settings-action latency. The test explicitly canceled the first system consent dialog, verified native and OS stopped state, and explicitly accepted its second prompt.

The app also passed a real local-server admin browser flow and pagination coverage documented in the related release notes. This document describes only Android client qualification.

## Repeating the isolated lifecycle test

Build the separate-UID probe with Android SDK 36 and the Android Studio JBR:

```sh
apps/rays/scripts/qualification/build_probe.sh /tmp/rays-qualification-udp-exact.apk
```

Create a fresh AVD beneath a task-owned temporary `ANDROID_AVD_HOME`, name it with the `RaysTask-` prefix, install the exact APK above, and run:

```sh
node apps/rays/scripts/qualification/android_lifecycle_smoke.mjs \
  --serial "$SERIAL" --avd-name "$AVD_NAME" \
  --cli target/release/rays-connect --resolver "$CONTROLLED_RESOLVER" \
  --target-host "$HOST_IPV4" --dns-host "$UNIQUE_DNS_NAME" \
  --probe-apk /tmp/rays-qualification-udp-exact.apk \
  --consent-denial true --os-revoke true
```

The harness checks the connected emulator's declared AVD name before it touches app state. It replaces enrollment data and clears probe logs, so use only a fresh disposable AVD. The selected server listener must belong exclusively to the child CLI process. The harness uses test-owned ports and credentials and removes only resources it created.

Public DNS-over-TCP was not tested because direct public resolver connections timed out on the test network; the successful DNS test used a controlled LAN resolver through the VPN, with no physical-DNS fallback. A previous attempt using port `8765` was invalidated after that port was found to belong to an unrelated process; enrollment requests may have reached that application before listener ownership was checked. Those results were invalidated, and its process and state were left untouched; see [isolation record](../../../docs/test-isolation.md).
