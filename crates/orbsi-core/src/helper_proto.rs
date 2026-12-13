use serde::{Deserialize, Serialize};

pub const HELPER_SERVICE_NAME: &str = "TTunHelper";
pub const HELPER_DISPLAY_NAME: &str = "T TUN Network Helper";
pub const HELPER_PIPE_NAME: &str = r"\\.\pipe\TTunHelper";
pub const HELPER_PROTOCOL_VERSION: u32 = 1;
pub const HELPER_RUNTIME_REG_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\TTunHelper\Runtime";
pub const HELPER_PORT_REG_VALUE: &str = "Port";
pub const HELPER_INSTALL_DIR_REL: &str = r"T\Helper";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperPipeRequest {
    Ping,
    Start(HelperStartRequest),
    Stop,
    KillSwitch(HelperKillSwitchRequest),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperKillSwitchRequest {
    pub enable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperPingResponse {
    pub version: u32,
    pub service: String,
    pub core_running: bool,
    pub core_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperStartRequest {
    pub home_dir: String,
    pub config_path: String,
    pub client_pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperStartResponse {
    pub ok: bool,
    pub core_pid: Option<u32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperStopResponse {
    pub ok: bool,
    pub error: Option<String>,
}
