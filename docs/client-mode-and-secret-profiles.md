# Client navigation and secret profiles

The app opens in Client on every platform. Client, Routing, and Settings are the default navigation. In Settings, enable **Add or activate a server** to access server setup and administration. Saving a control server origin also enables these tools. A running local server keeps management available until it is stopped. The app's built-in transport/control origin does not enable management by itself.

Scrollbars use the active light or dark application palette, including forms, dialogs, lists, and the main scrolling area.

The file picker accepts both `.rays` and JSON documents. It shows the file name and reads its contents on import. The profile card supports [transport testing and selection](transport-selection.md) while disconnected. A normal test stays within the configured endpoints. The optional speed test sends one download request per passing route to the host shown in the UI.

The import dialog supports **Import as a secret profile** for JSON, files, clipboard, and camera imports. Providers can also include `"secret": true` in a profile document before distributing it. Explicitly importing with `secret: false` cannot override that document flag. Enrollment supports the same import option.

Secret profiles keep this flag in private saved storage. Their summary exposes only the flag and existing noncredential metadata. Share, Copy, and QR actions are unavailable, and the native `export_connection_config` command rejects them. Exporting an entire catalog is blocked if any entry is secret, including when a public entry is selected. Plain imported config text is cleared after import. Existing profiles without the flag remain shareable.

This is an application export restriction. It does not revoke a config's original source or protect credentials against a device owner who can modify the client or read its private storage. Existing server quotas, expiry, and device restrictions still apply.
