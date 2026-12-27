use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartRequest {
    pub socks_addr: String,
    pub dns_resolver: String,
    pub ipv6_enabled: bool,
    pub mtu: u16,
    #[serde(default)]
    pub application_policy: ApplicationPolicy,
    #[serde(default)]
    pub applications: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct VpnStatus {
    pub state: String,
    pub generation: u64,
    pub error: Option<String>,
    #[serde(default)]
    pub cleanup_pending: bool,
    #[serde(default)]
    pub proxy: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StopRequest {
    pub generation: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveAdminPasswordRequest {
    pub origin: String,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdminPasswordOriginRequest {
    pub origin: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportRoutingFileRequest {
    pub contents: String,
}

/// Android enforces application membership before packets reach the Rust bridge.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationPolicy {
    #[default]
    All,
    Include,
    Exclude,
}
