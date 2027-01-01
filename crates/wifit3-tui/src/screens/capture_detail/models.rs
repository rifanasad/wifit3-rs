use super::*;
pub const EMPTY_DETAIL_TEXT: &str = "Select an AP to view its captures";
pub const VAULT_DETAIL_TITLE: &str = "Vault Detail";
pub const HIDDEN_SSID: &str = "‹hidden›";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsidLine {
    pub section: String,
    pub ssid: String,
    pub dates: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRowView {
    pub key_id: KeyId,
    pub kind: CaptureType,
    pub badge: &'static str,
    pub status: PasswordStatus,
    pub expanded: bool,
    pub has_history: bool,
    pub toggle_label: &'static str,
    pub toggle_tooltip: &'static str,
    pub summary: String,
    pub tooltip: String,
    pub key_text: String,
    pub history: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashlineRowView {
    pub group_index: usize,
    pub text: String,
    pub tooltip: String,
    pub ticked: bool,
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeView {
    pub text: String,
    pub tooltip: &'static str,
    pub authorized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaeView {
    pub text: String,
    pub tooltip: &'static str,
    pub pwe: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrackerButton {
    pub tool: ToolName,
    pub label: &'static str,
    pub visible: bool,
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchRequest {
    pub tool: ToolName,
    pub bssid: String,
    pub hashlines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBadge {
    pub status: PasswordStatus,
    pub chip_text: Option<String>,
    pub chip_style: Option<&'static str>,
    pub text: String,
}

pub fn current_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}
