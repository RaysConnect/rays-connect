fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        let root = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let helper = root.join("../../../crates/rays-linux-vpn");
        println!("cargo:rerun-if-changed={}/src", helper.display());
        println!("cargo:rerun-if-changed={}/Cargo.toml", helper.display());
        println!("cargo:rerun-if-changed={}/Cargo.lock", helper.display());
        let status = std::process::Command::new(std::env::var_os("CARGO").unwrap())
            .args(["build", "--release", "--locked", "--manifest-path"])
            .arg(helper.join("Cargo.toml"))
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .status()
            .expect("Build Linux VPN helper");
        assert!(status.success(), "Linux VPN helper build failed");
        println!(
            "cargo:rustc-env=RAYS_LINUX_VPN_HELPER={}/target/release/rays-linux-vpn",
            helper.display()
        );
    }

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        use sha2::{Digest, Sha256};
        assert_eq!(
            std::env::var("CARGO_CFG_TARGET_ARCH").unwrap(),
            "x86_64",
            "The bundled Wintun adapter currently supports Windows x64"
        );
        let root = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let helper = root.join("../../../crates/rays-windows-vpn");
        let prepare = root.join("../../../scripts/prepare-windows-vpn.ps1");
        println!("cargo:rerun-if-changed={}", prepare.display());
        let powershell = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32/WindowsPowerShell/v1.0/powershell.exe");
        assert!(
            std::process::Command::new(powershell)
                .env_remove("PSModulePath")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File"
                ])
                .arg(&prepare)
                .status()
                .expect("Prepare verified Wintun driver")
                .success(),
            "Wintun preparation failed"
        );
        println!("cargo:rerun-if-changed={}/src", helper.display());
        println!("cargo:rerun-if-changed={}/Cargo.toml", helper.display());
        println!("cargo:rerun-if-changed={}/Cargo.lock", helper.display());
        println!("cargo:rerun-if-changed={}/build.rs", helper.display());
        let target = root.join("../../../.artifacts/windows-vpn-build");
        for dependency in ["ipstack", "tun2proxy"] {
            println!("cargo:rerun-if-changed={}", root.join("../../../crates/rays-android-vpn/vendor").join(dependency).display());
        }
        let status = std::process::Command::new(std::env::var_os("CARGO").unwrap())
            .args([
                "build",
                "--release",
                "--locked",
                "--features",
                "bridge",
                "--manifest-path",
            ])
            .arg(helper.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target)
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .status()
            .expect("Build bundled Windows VPN helper");
        assert!(status.success(), "Windows VPN helper failed to build");
        // Packet forwarding must be optimized even when the GUI is a dev build.
        let binary = target.join("release/rays-windows-vpn.exe");
        let bytes = std::fs::read(&binary).expect("Built Windows VPN helper");
        println!(
            "cargo:rustc-env=RAYS_WINDOWS_VPN_HELPER={}",
            binary.display()
        );
        println!(
            "cargo:rustc-env=RAYS_WINDOWS_VPN_HELPER_SHA256={:x}",
            Sha256::digest(bytes)
        );
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        use sha2::{Digest, Sha256};
        let root = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let helper = root.join("../../../crates/rays-macos-vpn");
        println!("cargo:rerun-if-changed={}/src", helper.display());
        println!("cargo:rerun-if-changed={}/Cargo.toml", helper.display());
        println!("cargo:rerun-if-changed={}/Cargo.lock", helper.display());
        for dependency in ["ipstack", "tun2proxy"] {
            println!(
                "cargo:rerun-if-changed={}",
                root.join("../../../crates/rays-android-vpn/vendor")
                    .join(dependency)
                    .display()
            );
        }
        let status =
            std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
                .args(["build", "--release", "--locked", "--manifest-path"])
                .arg(helper.join("Cargo.toml"))
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .status()
                .expect("build packaged VPN helper");
        assert!(status.success(), "packaged VPN helper failed to build");
        let binary = helper.join("target/release/rays-macos-vpn");
        assert!(std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&binary)
            .status()
            .expect("sign packaged helper")
            .success());
        let bytes = std::fs::read(&binary).expect("built helper binary");
        let resource = root.join("resources/rays-macos-vpn");
        std::fs::create_dir_all(resource.parent().unwrap()).unwrap();
        std::fs::write(&resource, &bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&resource, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        println!(
            "cargo:rustc-env=RAYS_VPN_HELPER_SHA256={:x}",
            Sha256::digest(&bytes)
        );
    }
    tauri_build::build()
}
