use tauri::{command, AppHandle, Runtime};

use crate::{models::*, RaysVpnExt, Result};

#[command]
pub(crate) async fn start<R: Runtime>(
    app: AppHandle<R>,
    payload: StartRequest,
) -> Result<VpnStatus> {
    app.rays_vpn().start(payload).await
}

#[command]
pub(crate) async fn stop<R: Runtime>(app: AppHandle<R>, payload: StopRequest) -> Result<VpnStatus> {
    app.rays_vpn().stop(payload).await
}

#[command]
pub(crate) async fn status<R: Runtime>(app: AppHandle<R>) -> Result<VpnStatus> {
    app.rays_vpn().status().await
}

#[command]
pub(crate) async fn save_admin_password<R: Runtime>(
    app: AppHandle<R>,
    origin: String,
    password: String,
) -> Result<()> {
    app.rays_vpn()
        .save_admin_password(SaveAdminPasswordRequest { origin, password })
        .await
}

#[command]
pub(crate) async fn load_admin_password<R: Runtime>(
    app: AppHandle<R>,
    origin: String,
) -> Result<Option<String>> {
    app.rays_vpn()
        .load_admin_password(AdminPasswordOriginRequest { origin })
        .await
}

#[command]
pub(crate) async fn clear_admin_password<R: Runtime>(
    app: AppHandle<R>,
    origin: String,
) -> Result<()> {
    app.rays_vpn()
        .clear_admin_password(AdminPasswordOriginRequest { origin })
        .await
}

#[command]
pub(crate) async fn export_routing_file<R: Runtime>(
    app: AppHandle<R>,
    contents: String,
) -> Result<bool> {
    app.rays_vpn()
        .export_routing_file(ExportRoutingFileRequest { contents })
        .await
}

#[command]
pub(crate) async fn import_routing_file<R: Runtime>(app: AppHandle<R>) -> Result<Option<String>> {
    app.rays_vpn().import_routing_file().await
}

#[command]
pub(crate) async fn add_quick_settings_tile<R: Runtime>(app: AppHandle<R>) -> Result<bool> {
    app.rays_vpn().add_quick_settings_tile().await
}
