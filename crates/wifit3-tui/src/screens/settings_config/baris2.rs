use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuCrackSettings {
    pub wordlists: Vec<String>,
    pub default_passwords: bool,
    pub ap_ssid_passwords: bool,
    pub probed_ssid_passwords: bool,
}

impl CpuCrackSettings {
    pub fn defaults() -> Self {
        Self {
            wordlists: Vec::new(),
            default_passwords: true,
            ap_ssid_passwords: true,
            probed_ssid_passwords: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashcatSettings {
    pub path: Option<String>,
    pub args: Option<String>,
    pub wordlists: Vec<String>,
    pub default_passwords: bool,
    pub ap_ssid_passwords: bool,
    pub probed_ssid_passwords: bool,
}

impl HashcatSettings {
    pub fn defaults() -> Self {
        Self {
            path: None,
            args: None,
            wordlists: Vec::new(),
            default_passwords: true,
            ap_ssid_passwords: true,
            probed_ssid_passwords: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HashtopolisSettings {
    pub url: Option<String>,
    pub access_key: Option<String>,
    pub wordlist_id: Option<i64>,
    pub wordlist_name: Option<String>,
    pub access_group_id: Option<i64>,
    pub access_group_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub theme: String,
    pub captures_dir: String,
    pub save_pcap: bool,
    pub save_probed_ssids: bool,
    pub log_level: String,
    pub scanner_sort: String,
    pub scanner_sort_reverse: bool,
    pub scanner_sort_delay: f64,
    pub silenced_bssids: Vec<String>,
    pub decloaked_ssids: BTreeMap<String, String>,
    pub nicknames: Option<BTreeMap<String, String>>,
    pub hide_silenced: bool,
    pub wps_auto_pbc: bool,
    pub wps_relentless: bool,
    pub wps_attempt_delay: f64,
    pub wps_max_lock_wait: f64,
    pub enable_dfs_channels: bool,
    pub portal_dir: String,
    pub portal_title: String,
    pub portal_message: String,
    pub portal_button_text: String,
    pub portal_redirect_url: String,
    pub auto_crack: Option<ToolName>,
    pub cpu_crack: CpuCrackSettings,
    pub hashcat: HashcatSettings,
    pub hashtopolis: HashtopolisSettings,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            theme: "textual-dark".to_string(),
            captures_dir: "captures".to_string(),
            save_pcap: true,
            save_probed_ssids: false,
            log_level: "info".to_string(),
            scanner_sort: "signal".to_string(),
            scanner_sort_reverse: true,
            scanner_sort_delay: 2.0,
            silenced_bssids: Vec::new(),
            decloaked_ssids: BTreeMap::new(),
            nicknames: None,
            hide_silenced: false,
            wps_auto_pbc: true,
            wps_relentless: false,
            wps_attempt_delay: 0.0,
            wps_max_lock_wait: 360.0,
            enable_dfs_channels: false,
            portal_dir: String::new(),
            portal_title: "Sign in to Wi-Fi".to_string(),
            portal_message: "Enter the Wi-Fi password to continue.".to_string(),
            portal_button_text: "Connect".to_string(),
            portal_redirect_url: String::new(),
            auto_crack: Some(ToolName::CpuCrack),
            cpu_crack: CpuCrackSettings::defaults(),
            hashcat: HashcatSettings::defaults(),
            hashtopolis: HashtopolisSettings::default(),
        }
    }
}

impl Config {
    pub fn nickname(&self, bssid: &str) -> Option<&str> {
        self.nicknames.as_ref().and_then(|map| map.get(&bssid.to_lowercase())).map(String::as_str)
    }

    pub fn set_nickname(&mut self, bssid: &str, nickname: &str) {
        let map = self.nicknames.get_or_insert_with(BTreeMap::new);
        let key = bssid.to_lowercase();
        if nickname.is_empty() {
            map.remove(&key);
        } else {
            map.insert(key, nickname.to_string());
        }
    }

    pub fn to_toml(&self) -> String {
        config_toml::emit(self)
    }

    pub fn from_toml(text: &str) -> Result<Self, String> {
        config_toml::parse(text)
    }

    pub fn save_with(&self, store: &dyn ConfigStore) -> Result<(), ConfigError> {
        store
            .write(&self.to_toml())
            .map_err(|err| ConfigError(format!("Failed to save config at {}: {err}", store.path())))
    }

    pub fn load_with(store: &dyn ConfigStore) -> Result<Self, ConfigError> {
        let text = store.read().map_err(|err| {
            ConfigError(format!("Failed to load config at {}: {err}", store.path()))
        })?;
        let Some(text) = text else {
            return Ok(Self::default());
        };
        Self::from_toml(&text)
            .map_err(|err| ConfigError(format!("Failed to load config at {}: {err}", store.path())))
    }
}
