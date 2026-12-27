fn main() {
    if std::env::var_os("CARGO_FEATURE_BRIDGE").is_some() {
        let path = std::env::var_os("RAYS_WINTUN_DLL")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap())
                    .join("../../.artifacts/windows-vpn-deps/wintun/bin/amd64/wintun.dll")
            });
        let path = path.canonicalize().expect(
            "Run scripts/prepare-windows-vpn.ps1 to obtain the verified official Wintun DLL",
        );
        println!("cargo:rerun-if-env-changed=RAYS_WINTUN_DLL");
        println!("cargo:rerun-if-changed={}", path.display());
        println!("cargo:rustc-env=RAYS_WINTUN_DLL={}", path.display());
    }
}
