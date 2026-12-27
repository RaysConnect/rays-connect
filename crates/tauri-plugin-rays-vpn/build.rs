const COMMANDS: &[&str] = &[
    "start",
    "stop",
    "status",
    "add_quick_settings_tile",
    "save_admin_password",
    "load_admin_password",
    "clear_admin_password",
    "export_routing_file",
    "import_routing_file",
];

fn main() {
    println!("cargo:rustc-check-cfg=cfg(mobile)");
    tauri_plugin::Builder::new(COMMANDS)
        .android_path("android")
        .build();
}
