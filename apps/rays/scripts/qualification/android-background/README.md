# Android connection lifecycle regression test

Use a disposable emulator and a development-signed release payload. The small instrumentation APK must use the same development key as the app. It runs in `com.rays.connect:connection`, so removing the UI task cannot terminate the test itself. No production signing key is needed.

With JDK 21, Android SDK/build-tools 36 and a dedicated test profile:

```powershell
./build.ps1 -ProfilePath /absolute/path/to/isolated-test-profile.json
adb install -r /absolute/path/to/background-test.apk
adb shell am instrument -w -e mode socks -e profile true com.rays.qsqualification/.Setup
adb shell am instrument -w -e test background -e expectedExit 5.199.168.67 com.rays.qsqualification/.Setup
```

The optional `expectedExit` asserts the public exit address. The test always requires a complete successful HTTPS response through SOCKS. It verifies traffic after `finishAndRemoveTask`, closed listeners and no automatic restart after explicit Stop, three reconnect cycles, and five immediate start/stop cycles. The provider under test is private to the app UID; ordinary third-party apps cannot invoke it.

Repeat with `-e mode vpn` after granting VPN consent through the app or tile. This lifecycle test checks the service and SOCKS transport in both modes. Use a separate-UID network probe to qualify actual system VPN routing; traffic from the Rays UID bypasses its own VPN.

The fixture command replaces profile/preferences on the target installation. Use only an isolated test installation, never a user's saved profile. Fixtures and test APKs belong in the ignored `.artifacts` directory. Uninstall `com.rays.qsqualification` after testing. Instrumentation completion itself can stop the instrumented process, so start the connection normally from the tile for subsequent independent traffic tests.
