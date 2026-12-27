use serde::de::DeserializeOwned;
use tauri::{
    plugin::{PluginApi, PluginHandle},
    AppHandle, Runtime,
};

use crate::models::*;

// initializes the Kotlin or Swift plugin classes
pub fn init<R: Runtime, C: DeserializeOwned>(
    _app: &AppHandle<R>,
    api: PluginApi<R, C>,
) -> crate::Result<RaysVpn<R>> {
    let handle = api.register_android_plugin("com.rays.connect.vpn", "RaysVpnPlugin")?;
    Ok(RaysVpn(handle))
}

/// Access to the rays-vpn APIs.
pub struct RaysVpn<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> RaysVpn<R> {
    pub async fn start(&self, payload: StartRequest) -> crate::Result<VpnStatus> {
        self.0
            .run_mobile_plugin_async("start", payload)
            .await
            .map_err(Into::into)
    }

    pub async fn stop(&self, payload: StopRequest) -> crate::Result<VpnStatus> {
        self.0
            .run_mobile_plugin_async("stop", payload)
            .await
            .map_err(Into::into)
    }

    pub async fn add_quick_settings_tile(&self) -> crate::Result<bool> {
        self.0.run_mobile_plugin_async("addQuickSettingsTile", ()).await.map_err(Into::into)
    }

    pub async fn status(&self) -> crate::Result<VpnStatus> {
        self.0
            .run_mobile_plugin_async("status", ())
            .await
            .map_err(Into::into)
    }

    pub async fn save_admin_password(
        &self,
        payload: SaveAdminPasswordRequest,
    ) -> crate::Result<()> {
        self.0
            .run_mobile_plugin_async("saveAdminPassword", payload)
            .await
            .map_err(Into::into)
    }

    pub async fn load_admin_password(
        &self,
        payload: AdminPasswordOriginRequest,
    ) -> crate::Result<Option<String>> {
        self.0
            .run_mobile_plugin_async("loadAdminPassword", payload)
            .await
            .map_err(Into::into)
    }

    pub async fn clear_admin_password(
        &self,
        payload: AdminPasswordOriginRequest,
    ) -> crate::Result<()> {
        self.0
            .run_mobile_plugin_async("clearAdminPassword", payload)
            .await
            .map_err(Into::into)
    }

    pub async fn export_routing_file(
        &self,
        payload: ExportRoutingFileRequest,
    ) -> crate::Result<bool> {
        self.0
            .run_mobile_plugin_async("exportRoutingFile", payload)
            .await
            .map_err(Into::into)
    }

    pub async fn import_routing_file(&self) -> crate::Result<Option<String>> {
        self.0
            .run_mobile_plugin_async("importRoutingFile", ())
            .await
            .map_err(Into::into)
    }
}
