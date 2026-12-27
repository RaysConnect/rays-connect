use serde::de::DeserializeOwned;
use tauri::{plugin::PluginApi, AppHandle, Runtime};

use crate::models::*;

pub fn init<R: Runtime, C: DeserializeOwned>(
    app: &AppHandle<R>,
    _api: PluginApi<R, C>,
) -> crate::Result<RaysVpn<R>> {
    Ok(RaysVpn(app.clone()))
}

/// Access to the rays-vpn APIs.
pub struct RaysVpn<R: Runtime>(AppHandle<R>);

impl<R: Runtime> RaysVpn<R> {
    pub async fn start(&self, _payload: StartRequest) -> crate::Result<VpnStatus> {
        Err(crate::Error::Unsupported)
    }

    pub async fn stop(&self, _payload: StopRequest) -> crate::Result<VpnStatus> {
        Err(crate::Error::Unsupported)
    }

    pub async fn add_quick_settings_tile(&self) -> crate::Result<bool> { Ok(false) }

    pub async fn status(&self) -> crate::Result<VpnStatus> {
        Ok(VpnStatus::default())
    }

    pub async fn save_admin_password(
        &self,
        _payload: SaveAdminPasswordRequest,
    ) -> crate::Result<()> {
        Err(crate::Error::Unsupported)
    }

    pub async fn load_admin_password(
        &self,
        _payload: AdminPasswordOriginRequest,
    ) -> crate::Result<Option<String>> {
        Err(crate::Error::Unsupported)
    }

    pub async fn clear_admin_password(
        &self,
        _payload: AdminPasswordOriginRequest,
    ) -> crate::Result<()> {
        Err(crate::Error::Unsupported)
    }

    pub async fn export_routing_file(
        &self,
        _payload: ExportRoutingFileRequest,
    ) -> crate::Result<bool> {
        Err(crate::Error::Unsupported)
    }

    pub async fn import_routing_file(&self) -> crate::Result<Option<String>> {
        Err(crate::Error::Unsupported)
    }
}
