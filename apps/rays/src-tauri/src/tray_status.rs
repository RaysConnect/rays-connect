#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrayState {
    Disconnected,
    ConnectingSocks,
    ConnectingVpn,
    Socks,
    Vpn,
}

pub(crate) fn state(vpn_mode: bool, connecting: bool, proxy_ready: bool, vpn_active: bool) -> TrayState {
    if connecting {
        if vpn_mode { TrayState::ConnectingVpn } else { TrayState::ConnectingSocks }
    } else if vpn_mode {
        if proxy_ready && vpn_active { TrayState::Vpn } else { TrayState::Disconnected }
    } else if proxy_ready {
        TrayState::Socks
    } else {
        TrayState::Disconnected
    }
}

#[cfg(windows)]
impl TrayState {
    pub(crate) fn icon(self) -> tauri::image::Image<'static> {
        let base = tauri::include_image!("icons/32x32.png");
        let mut rgba = base.rgba().to_vec();
        let width = base.width() as usize;
        let color = match self {
            Self::Disconnected => [99, 115, 129, 255],
            Self::ConnectingSocks | Self::ConnectingVpn => [242, 168, 45, 255],
            Self::Socks => [37, 99, 235, 255],
            Self::Vpn => [5, 145, 105, 255],
        };
        let mut pixel = |x: usize, y: usize, color: [u8; 4]| {
            let offset = (y * width + x) * 4;
            rgba[offset..offset + 4].copy_from_slice(&color);
        };
        // Preserve the Rays mark. The badge is legible at Windows tray sizes;
        // letters also distinguish SOCKS/VPN without relying on color alone.
        for y in 16..32usize {
            for x in 16..32usize {
                let distance = (x as i32 - 24).pow(2) + (y as i32 - 24).pow(2);
                if distance <= 64 { pixel(x, y, if distance <= 42 { color } else { [15, 23, 31, 255] }); }
            }
        }
        let glyph: [u8; 5] = match self {
            Self::Socks => [0b111, 0b100, 0b111, 0b001, 0b111],
            Self::Vpn => [0b101, 0b101, 0b101, 0b101, 0b010],
            Self::Disconnected => [0b101, 0b101, 0b010, 0b101, 0b101],
            Self::ConnectingSocks | Self::ConnectingVpn => [0, 0, 0b101, 0, 0],
        };
        let foreground = if matches!(self, Self::ConnectingSocks | Self::ConnectingVpn) { [15, 23, 31, 255] } else { [255; 4] };
        for (y, row) in glyph.into_iter().enumerate() {
            for x in 0..3 {
                if row & (1 << (2 - x)) != 0 {
                    for dy in 0..2 { for dx in 0..2 { pixel(22 + x * 2 + dx, 20 + y * 2 + dy, foreground); } }
                }
            }
        }
        tauri::image::Image::new_owned(rgba, base.width(), base.height())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmed_vpn_and_socks_have_distinct_states_and_setup_is_never_connected() {
        assert_eq!(state(false, false, true, false), TrayState::Socks);
        assert_eq!(state(true, false, true, true), TrayState::Vpn);
        assert_eq!(state(true, false, true, false), TrayState::Disconnected);
        assert_eq!(state(true, false, false, true), TrayState::Disconnected);
        assert_eq!(state(true, true, true, true), TrayState::ConnectingVpn);
        assert_eq!(state(false, true, true, false), TrayState::ConnectingSocks);
        assert_eq!(state(false, false, false, false), TrayState::Disconnected);
    }

    #[cfg(windows)]
    #[test]
    fn windows_icons_have_distinct_visible_badges_and_preserve_the_brand() {
        let base = tauri::include_image!("icons/32x32.png");
        let icons = [TrayState::Disconnected, TrayState::ConnectingVpn, TrayState::Socks, TrayState::Vpn].map(TrayState::icon);
        for (i, icon) in icons.iter().enumerate() {
            assert_eq!((icon.width(), icon.height()), (32, 32));
            assert_eq!(&icon.rgba()[..16 * 32 * 4], &base.rgba()[..16 * 32 * 4]);
            for other in icons.iter().skip(i + 1) { assert_ne!(icon.rgba(), other.rgba()); }
        }
    }
}
