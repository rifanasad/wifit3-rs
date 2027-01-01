use super::*;
pub const PREFERENCES_TITLE: &str = "Preferences";
pub const NICKNAME_TITLE: &str = "Set Router Nickname";
pub const HIDDEN_NETWORK: &str = "Hidden network";
pub const NICKNAME_PLACEHOLDER: &str = "Nickname (leave empty to clear)";
pub const CONFIG_ERROR_TITLE: &str = "Config Error";
pub const CONFIG_TITLE: &str = "Config";

#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const DFS_LABEL: &str = "Enable DFS channels";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const SAVE_PCAP_LABEL: &str = "Save .pcap handshakes";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const SAVE_PROBED_LABEL: &str = "Save probed SSIDs";
pub const CAPTURES_DIR_TITLE: &str = "Save directory";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const AUTO_CRACK_LABEL: &str = "Auto-crack new captures with";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const CONFIGURE_LABEL: &str = "≡";
pub const SAVE_LABEL: &str = "Save";
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const CANCEL_LABEL: &str = "Cancel";

pub const SORT_DELAY_OPTIONS: [(&str, f64); 7] = [
    ("Instant", 0.0),
    ("0.25 seconds", 0.25),
    ("1 second", 1.0),
    ("2 seconds", 2.0),
    ("3 seconds", 3.0),
    ("5 seconds", 5.0),
    ("Never", -1.0),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub message: String,
    pub title: Option<String>,
    pub severity: Option<&'static str>,
}

impl Notification {
    pub fn new(
        message: impl Into<String>,
        title: Option<&str>,
        severity: Option<&'static str>,
    ) -> Self {
        Self { message: message.into(), title: title.map(str::to_string), severity }
    }
}

/// Baseline `ThemeSetting._sort_key`: wifit3 themes, then dark, then light.
pub fn sorted_themes(themes: &[(String, bool)]) -> Vec<String> {
    let mut sorted = themes.to_vec();
    sorted.sort_by_key(|(name, dark)| {
        let group = if name.contains("wifit3") {
            0
        } else if *dark {
            1
        } else {
            2
        };
        (group, name.clone())
    });
    sorted.into_iter().map(|(name, _)| name).collect()
}

pub fn auto_crack_options() -> Vec<(String, String)> {
    let mut tools = vec![
        (ToolName::CpuCrack, "CPU Crack"),
        (ToolName::Hashcat, "Hashcat"),
        (ToolName::Hashtopolis, "Hashtopolis"),
    ];
    tools.sort_by(|left, right| left.1.cmp(right.1));
    let mut options = vec![("Off".to_string(), String::new())];
    options.extend(
        tools.into_iter().map(|(tool, label)| (label.to_string(), tool.as_str().to_string())),
    );
    options
}

pub fn auto_crack_tool(config: &Config, tool: ToolName) -> bool {
    match tool {
        ToolName::CpuCrack | ToolName::SaeCpuCrack => {
            let settings = &config.cpu_crack;
            !settings.wordlists.is_empty()
                || settings.default_passwords
                || settings.ap_ssid_passwords
                || settings.probed_ssid_passwords
        }
        ToolName::Hashcat => {
            let settings = &config.hashcat;
            settings.path.as_deref().is_some_and(|path| !path.is_empty())
                && (!settings.wordlists.is_empty()
                    || settings.default_passwords
                    || settings.ap_ssid_passwords
                    || settings.probed_ssid_passwords)
        }
        ToolName::Hashtopolis => {
            let settings = &config.hashtopolis;
            settings.url.as_deref().is_some_and(|url| !url.is_empty())
                && settings.access_key.as_deref().is_some_and(|key| !key.is_empty())
                && settings.wordlist_id.is_some_and(|id| id != 0)
                && settings.access_group_id.is_some_and(|id| id != 0)
        }
    }
}

pub fn selected_auto_crack(config: &Config) -> String {
    config.auto_crack.map(|tool| tool.as_str().to_string()).unwrap_or_default()
}
