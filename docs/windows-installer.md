# Windows installer

Windows builds automatically merge
`apps/rays/src-tauri/tauri.windows.conf.json`, which selects NSIS and supplies
the Rays installer, uninstaller, and shortcut icons. From `apps/rays`, run:

```powershell
node node_modules/@tauri-apps/cli/tauri.js build
```

To package an existing release build without recompiling it:

```powershell
node node_modules/@tauri-apps/cli/tauri.js bundle --bundles nsis --ci
```

The NSIS post-install hook sets the icon on existing or newly created shortcuts
without changing their application identity. It also sets the Installed Apps
icon and notifies the Windows shell. These hooks are supported by
[Tauri's Windows installer configuration](https://v2.tauri.app/distribute/windows-installer/#nsis-installer-hooks).

An EFS-encrypted installation directory can prevent shell icon readers from
reading its assets. The installer detects an encrypted icon and extracts a
public copy to `%USERPROFILE%\.rays-connect\branding\com.rays.connect.ico`.
The shortcuts then use that copy. No enrolled profiles or settings are moved or
decrypted. The uninstaller removes only this fallback icon and its empty
branding directory.

On 2026-10-15, the installer was verified on the Windows test PC with encrypted
AppData. Both upgrade installation and shortcut creation after removing the
old shortcuts succeeded. Both shortcuts referenced the matching, unencrypted
Rays icon, the enrolled profile's file hash remained unchanged, and the user
confirmed that the correct Start menu icon appeared. This qualifies the icon
installation path; it does not requalify VPN traffic.

## Launching from a packaged development host

Launching the installer directly as a child of an MSIX-packaged host can place
the installation in that host's redirected LocalAppData. For development
automation, use Windows Explorer's `Shell.Application.ShellExecute` to launch
the installer in the ordinary Windows user context. Both the Start menu and
desktop shortcuts must resolve to that same installation. Existing enrolled
state in a redirected profile must be migrated privately before retiring its
old executable.

This test PC's consolidated installation is
`%USERPROFILE%\.rays-connect\app`, which avoids the development host's redirected
LocalAppData. Its Start menu and desktop shortcuts point to that same executable.

Desktop builds register Tauri's single-instance plugin before other plugins.
Subsequent launches show, restore, and focus the existing main window.
On 2026-10-15, three extra launches (two installed launches and one from the
build directory) retained the original process, with its minimized window
restored. The private RaysNet Void profile and export restriction were verified
in the ordinary Windows installation after migration.
