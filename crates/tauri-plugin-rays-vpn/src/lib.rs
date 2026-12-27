use tauri::{
    plugin::{Builder, TauriPlugin},
    Manager, Runtime,
};

pub use models::*;

#[cfg(not(target_os = "android"))]
mod desktop;
#[cfg(target_os = "android")]
mod mobile;

mod commands;
mod error;
mod fd;
#[cfg(target_os = "android")]
mod jni_bridge;
mod models;

pub use error::{Error, Result};

#[cfg(not(target_os = "android"))]
use desktop::RaysVpn;
#[cfg(target_os = "android")]
use mobile::RaysVpn;

/// Extensions to [`tauri::App`], [`tauri::AppHandle`] and [`tauri::Window`] to access the rays-vpn APIs.
pub trait RaysVpnExt<R: Runtime> {
    fn rays_vpn(&self) -> &RaysVpn<R>;
}

impl<R: Runtime, T: Manager<R>> crate::RaysVpnExt<R> for T {
    fn rays_vpn(&self) -> &RaysVpn<R> {
        self.state::<RaysVpn<R>>().inner()
    }
}

/// Initializes the plugin.
pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("rays-vpn")
        .invoke_handler(tauri::generate_handler![
            commands::start,
            commands::stop,
            commands::status,
            commands::add_quick_settings_tile,
            commands::save_admin_password,
            commands::load_admin_password,
            commands::clear_admin_password,
            commands::export_routing_file,
            commands::import_routing_file
        ])
        .setup(|app, api| {
            #[cfg(target_os = "android")]
            jni_bridge::force_link();
            #[cfg(target_os = "android")]
            let rays_vpn = mobile::init(app, api)?;
            #[cfg(not(target_os = "android"))]
            let rays_vpn = desktop::init(app, api)?;
            app.manage(rays_vpn);
            Ok(())
        })
        .build()
}
