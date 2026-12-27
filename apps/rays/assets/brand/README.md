# Rays Connect icons

Generated with the built-in image generation tool, then packaged with the Tauri icon CLI. Full-quality masters are preserved here. Platform sizes are committed under `src-tauri/icons`; the monochrome variant supplies the macOS template tray and Android VPN notification. Windows/Linux trays use the colored mark.

## Master prompt

Use case: logo-brand. Production app icon for Rays Connect, a Rust multiprotocol tunnel. Original bold geometric lowercase r made of two smooth connected paths suggesting a ray, tunnel and adaptive connection. Mint teal and deep navy palette; refined flat geometry and subtle highlight. Readable at 16 and 32 pixels. Centered, generously padded dark rounded square tile at 88% of canvas, monogram at 60%. Transparent outside the tile. Frontal, crisp edges. No text, lock, shield, Wi-Fi symbol or watermark.

## Template edit prompt

Use case: precise-object-edit, logo-brand menu-bar template derived from the app logo. Preserve the central r two-path silhouette. Remove the navy tile. Render an opaque pure-white flat monogram on actual transparent alpha. No gradient, shadow, stroke or tile. Center with 12% padding, readable at 16 and 22 pixels.

## Regeneration

Run `npm run tauri -- icon assets/brand/rays-connect-icon-master.png --output src-tauri/icons --ios-color '#0B1C33'` from `apps/rays`. When an Android generated project exists, Tauri writes its Android output there: synchronize the `ic_launcher*` resources back to committed `src-tauri/icons/android`, with background `#0B1C33`. `android:init` restores those committed resources. Resize the transparent template master to 44×44 for the native tray and 24/36/48/72/96 for Android notification densities.

The favicon/sidebar derivative lives in `public/rays-connect-mark.png`. Apple bundle icons use ICNS, Windows uses ICO, and mobile launchers use their generated density/size assets. The Apple menu itself is an OS symbol and cannot be replaced by an app; the app icon is used in Dock, Finder, the app switcher and menu-bar tray.
