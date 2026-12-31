// Interim `#![allow(dead_code)]`: these items are not yet referenced by
// non-test code (batch 11.5 wires the vault models through the Vault
// workspace; tracked for the follow-up UI wiring lanes).
#![allow(dead_code)]
//! Local headless `Config`: defaults, nicknames and persistence seams.
//!
//! Mirrors `persist/config.py`. `wifit3-tui` cannot import `wifit3-storage`, so
//! the config file model lives here; [`ConfigStore`] is the persistence seam
//! ([`FileConfigStore`] uses `std::fs`, [`MemoryConfigStore`] serves tests).
//! TOML parsing/formatting lives in `config_toml.rs`.

use std::collections::BTreeMap;
use std::fmt;

use wifit3_types::ToolName;

use super::config_toml;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

pub trait ConfigStore {
    fn path(&self) -> String;
    fn read(&self) -> Result<Option<String>, String>;
    fn write(&self, text: &str) -> Result<(), String>;
}

#[derive(Debug, Clone)]
pub struct FileConfigStore {
    pub path: String,
}

impl ConfigStore for FileConfigStore {
    fn path(&self) -> String {
        self.path.clone()
    }

    fn read(&self) -> Result<Option<String>, String> {
        match std::fs::read_to_string(&self.path) {
            Ok(text) => Ok(Some(text)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.to_string()),
        }
    }

    fn write(&self, text: &str) -> Result<(), String> {
        if let Some(parent) = std::path::Path::new(&self.path).parent() {
            std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        std::fs::write(&self.path, text).map_err(|err| err.to_string())
    }
}

#[derive(Debug, Clone, Default)]
pub struct MemoryConfigStore {
    pub path: String,
    pub content: Option<String>,
    pub fail_read: Option<String>,
    pub fail_write: Option<String>,
}

impl ConfigStore for MemoryConfigStore {
    fn path(&self) -> String {
        self.path.clone()
    }

    fn read(&self) -> Result<Option<String>, String> {
        match &self.fail_read {
            Some(error) => Err(error.clone()),
            None => Ok(self.content.clone()),
        }
    }

    fn write(&self, _text: &str) -> Result<(), String> {
        match &self.fail_write {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }
}

/// A memory store whose `write` succeeds and records the text.
#[derive(Debug, Clone, Default)]
pub struct RecordingStore {
    pub path: String,
    pub written: std::rc::Rc<std::cell::RefCell<Option<String>>>,
    pub fail_write: Option<String>,
    pub content: Option<String>,
}

impl ConfigStore for RecordingStore {
    fn path(&self) -> String {
        self.path.clone()
    }

    fn read(&self) -> Result<Option<String>, String> {
        Ok(self.content.clone())
    }

    fn write(&self, text: &str) -> Result<(), String> {
        if let Some(error) = &self.fail_write {
            return Err(error.clone());
        }
        *self.written.borrow_mut() = Some(text.to_string());
        Ok(())
    }
}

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

#[cfg(test)]
#[path = "settings_config_tests.rs"]
mod tests;
