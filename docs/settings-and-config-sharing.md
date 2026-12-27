# Settings and config transfer

Settings is available in desktop sidebar navigation and mobile bottom navigation. Start on system startup, auto-connect on app start, and start minimized in the system tray all default to false. Startup registration uses the desktop OS login mechanism. Android exposes auto-connect; desktop startup and tray switches are disabled on mobile. Startup preferences live in private `startup.json` beside the existing connection preferences. Minimize on close defaults to true, including when reading older settings without this field, and takes effect immediately. Closing the desktop window hides it while connections remain active. Tray clicks and macOS Dock reopening restore and focus the window; the tray Open command also restores it. Explicit Quit continues through normal VPN and server cleanup. Turning Minimize on close off restores normal window-close behavior.

Auto-connect waits for native profile restoration, connection preferences, and initial connection/VPN status. It attempts the existing connection action once per app launch. Enabling the switch while the app is open takes effect on the next launch. Imported profiles are now saved using the existing private profile storage, including Windows encryption.

Share config exports the active native profile or catalog and generates a QR code. Copy config puts the same text on the native clipboard. Import from clipboard and Import from camera decode it and call the existing validated native import. Plain JSON remains supported. Shared text uses `rays://config/1/<UTF-8 byte count>/<base64url raw DEFLATE data>`; the import size/allocation limit is 1 MiB. Configs too large for one QR code can still be copied. A shared profile contains the original device credentials and uses that device's server quota and restrictions.

Android/iOS camera scanning uses Tauri's native barcode scanner with QR-only scanning, an explicit platform camera permission request, and a cancellable camera overlay. Desktop scanning uses the camera preview and jsQR; capture stops when the dialog closes or a code is found. No remote QR generation service is used.

## Validation on Windows, 2026-10-08

- Frontend production build and 24 tests passed, including rendered QR decoding, Unicode/certificate round trips, JSON compatibility, and malformed/oversized input rejection.
- Windows native build and 15 native tests passed.
- Android ARM64 APK and AAB packaging passed, and the APK was installed on the Android 15 phone with its existing profile preserved. Physical camera, system-bar/keyboard visuals, and end-to-end VPN traffic checks remain pending; see `android-windows-attempt-20261008.md`.
- Headless desktop UI checked off defaults, persistence, auto-connect once after restart, QR display, clipboard copy/import, actual QR decoding from a simulated camera video, mobile-width layout, and absence of page errors. These UI connection tests used a synthetic profile and mocked native connection commands.
- Mobile UI checked desktop-only switch availability, explicit permission requests, scan cancellation and cleanup, and a subsequent QR import using mocked mobile plugin responses.
- Live Windows app checked private profile export, QR display, native clipboard read/write with restoration, and OS startup enable/disable with restoration.
- Live Windows restart with start-minimized enabled confirmed the main window was hidden and the connection stayed disconnected. All startup settings were restored to false after the test.

Logs, synthetic screenshots, and executable are under ignored `.artifacts/settings-*` paths. No profile credentials or native profile QR screenshots are included in this document.

## macOS tray follow-up, 2026-10-13

The tray tooltip and menu distinguish System VPN and SOCKS proxy, including Connecting and Disconnected. Active mode titles appear beside the macOS tray icon. Connection attempts use a scoped counter so success, failure, cancellation and overlapping helper setup do not strand the Connecting indicator. The tray reads helper IPC without starting connections. Active SOCKS flow states count as ready; failed helper status no longer attempts proxy restoration. A raw utun helper is not an Apple-managed VPN configuration and does not appear as a native macOS VPN status service.

The Mac app raises only its process soft descriptor ceiling (up to 8192, bounded by the inherited hard limit). The approved helper session receives its own launchd descriptor allowance. Installation explicitly starts the freshly approved job; a reboot cannot automatically replay its old route digest. Connection errors use an error-colored alert instead of a green success toast.
