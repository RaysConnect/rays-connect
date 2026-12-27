//! Fixed-purpose authorized installer; no shell, user paths or credentials are accepted.
#[cfg(target_os = "macos")]
pub(super) fn install(args: super::RunArgs) -> anyhow::Result<()> {
    use anyhow::{ensure, Context};
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        path::Path,
        process::Command,
    };
    const HELPER: &str = "/Library/PrivilegedHelperTools/com.rays.connect.vpn";
    const PLIST: &str = "/Library/LaunchDaemons/com.rays.connect.vpn.session.plist";
    const LABEL: &str = "com.rays.connect.vpn.session";
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "installation requires macOS administrator authorization"
    );
    ensure!(
        args.ui_uid != 0 && args.ui_gid != 0,
        "a non-root app identity is required"
    );
    ensure!(
        args.approved_digest.len() == 64
            && args.approved_digest.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid approval digest"
    );
    let owner_start = rays_macos_vpn::watchdog::process_start(args.ui_pid, args.ui_uid)?;
    let config = super::config(args.plan.clone())?;
    let plan = rays_macos_vpn::RoutePlan::create(&config, &rays_macos_vpn::snapshot_system()?)?;
    ensure!(
        plan.digest()? == args.approved_digest,
        "Network settings changed during authorization. Retry Start VPN."
    );
    // Never replace a helper that might still own routes, even after lost IPC.
    ensure!(
        !Path::new(rays_macos_vpn::session::JOURNAL_PATH).exists(),
        "Stop VPN and confirm route cleanup before installing the helper"
    );
    for parent in ["/Library/PrivilegedHelperTools", "/Library/LaunchDaemons"] {
        let m = fs::symlink_metadata(parent)?;
        ensure!(
            m.is_dir() && !m.file_type().is_symlink() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "unsafe helper installation directory"
        );
    }
    if Path::new(PLIST).exists() {
        let m = fs::symlink_metadata(PLIST)?;
        ensure!(
            m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "untrusted launchd configuration"
        );
        let old = fs::read_to_string(PLIST)?;
        ensure!(
            old.contains("<string>com.rays.connect.vpn.session</string>")
                && old.contains(
                    "<string>/Library/PrivilegedHelperTools/com.rays.connect.vpn</string>"
                ),
            "launchd label is not owned by Rays Connect"
        );
        // Owned prior sessions are already stopped (journal absent). Bootout releases their lock.
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", "system/com.rays.connect.vpn.session"])
            .status()?;
    }
    // Wait for an owned stopped/recovery receipt to release the singleton lock.
    let mut available = false;
    for _ in 0..20 {
        if rays_macos_vpn::session::HelperLock::acquire(Path::new(
            rays_macos_vpn::session::LOCK_PATH,
        ))
        .is_ok()
        {
            available = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    ensure!(
        available,
        "A previous VPN session is still stopping. Retry shortly."
    );
    let bytes = fs::read(std::env::current_exe()?)?;
    ensure!(bytes.len() <= 32 * 1024 * 1024, "helper exceeds size limit");
    let temporary = format!("{HELPER}.install-{}", std::process::id());
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, HELPER)?;
    fs::set_permissions(HELPER, fs::Permissions::from_mode(0o755))?;
    let mut argv = vec![
        HELPER.to_owned(),
        "run".into(),
        "--socks".into(),
        config.socks_addr.to_string(),
        "--dns".into(),
        config.dns_resolver.to_string(),
        "--ingress-peer".into(),
    ];
    argv.extend(config.ingress_peers.iter().map(ToString::to_string));
    for route in &config.direct_routes {
        argv.push("--direct-route".into());
        argv.push(route.to_string());
    }
    argv.extend(["--virtual-dns".into(), config.virtual_dns.to_string()]);
    argv.extend([
        "--ipv6".into(),
        "true".into(),
        "--mtu".into(),
        config.mtu.to_string(),
        "--approved-digest".into(),
        args.approved_digest,
        "--ui-uid".into(),
        args.ui_uid.to_string(),
        "--ui-gid".into(),
        args.ui_gid.to_string(),
        "--ui-pid".into(),
        args.ui_pid.to_string(),
        "--ui-start".into(),
        owner_start.to_string(),
    ]);
    let strings = argv
        .iter()
        .map(|s| format!("<string>{s}</string>"))
        .collect::<String>();
    // Values above are fixed paths, numeric addresses, numbers and a hex digest; no XML input.
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>Label</key><string>{LABEL}</string><key>ProgramArguments</key><array>{strings}</array><key>RunAtLoad</key><false/><key>KeepAlive</key><false/><key>UserName</key><string>root</string><key>ProcessType</key><string>Interactive</string><key>SoftResourceLimits</key><dict><key>NumberOfFiles</key><integer>8192</integer></dict></dict></plist>"#
    );
    let temp_plist = format!("{PLIST}.install-{}", std::process::id());
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp_plist)?;
    file.write_all(plist.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(temp_plist, PLIST)?;
    ensure!(
        Command::new("/bin/launchctl")
            .args(["bootstrap", "system", PLIST])
            .status()
            .context("launchd unavailable")?
            .success(),
        "macOS could not start the VPN helper"
    );
    // Start only this freshly approved session. Reboot must not replay an old
    // gateway, ingress address list or route approval digest automatically.
    ensure!(
        Command::new("/bin/launchctl")
            .args(["kickstart", &format!("system/{LABEL}")])
            .status()
            .context("launchd unavailable")?
            .success(),
        "macOS could not launch the approved VPN session"
    );
    println!("Installed verified Rays VPN helper and started the approved session");
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub(super) fn install(_: super::RunArgs) -> anyhow::Result<()> {
    anyhow::bail!("VPN installation is supported only on macOS")
}
