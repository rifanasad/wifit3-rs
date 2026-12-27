//! Persistent user preferences: a TOML file in the OS config dir, one table per
//! cracking tool.
//!
//! Mirrors `wifit3.persist.config.Config` with three deliberate hardening changes
//! required by plan §7.2/§25.5/§29.1: writes are atomic, parse errors leave the
//! in-memory configuration untouched, and unknown keys are retained on save.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::Path;

use toml::Value;
use wifit3_types::ToolName;

use crate::{atomic_write, config_file_path};

const KNOWN_TOP_LEVEL: &[&str] = &[
    "theme",
    "captures_dir",
    "save_pcap",
    "save_probed_ssids",
    "log_level",
    "scanner_sort",
    "scanner_sort_reverse",
    "scanner_sort_delay",
    "silenced_bssids",
    "decloak",
    "nicknames",
    "hide_silenced",
    "wps_auto_pbc",
    "enable_dfs_channels",
    "auto_crack",
    "cpu_crack",
    "hashcat",
    "hashtopolis",
    // Legacy flat keys are read-only aliases; they are migrated and never written.
    "auto_crack_tool",
    "wordlist_path",
    "wordlist_paths",
    "hashcat_path",
    "hashcat_args",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    fn load(path: &Path, error: impl fmt::Display) -> Self {
        Self::new(format!("Failed to load config at {}: {error}", path.display()))
    }

    fn save(path: &Path, error: impl fmt::Display) -> Self {
        Self::new(format!("Failed to save config at {}: {error}", path.display()))
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuCrackSettings {
    pub wordlists: Vec<String>,
    pub default_passwords: bool,
    pub ap_ssid_passwords: bool,
    pub probed_ssid_passwords: bool,
}

impl Default for CpuCrackSettings {
    fn default() -> Self {
        Self {
            wordlists: Vec::new(),
            default_passwords: true,
            ap_ssid_passwords: true,
            probed_ssid_passwords: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HashcatSettings {
    pub path: Option<String>,
    pub args: Option<String>,
    pub wordlists: Vec<String>,
    pub default_passwords: bool,
    pub ap_ssid_passwords: bool,
    pub probed_ssid_passwords: bool,
}

impl HashcatSettings {
    fn defaults() -> Self {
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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HashtopolisSettings {
    pub url: Option<String>,
    pub access_key: Option<String>,
    pub wordlist_id: Option<i64>,
    pub wordlist_name: Option<String>,
    pub access_group_id: Option<i64>,
    pub access_group_name: Option<String>,
}

/// User configuration loaded from `config.toml`.
///
/// Unlike the Python class-level globals, callers own an instance and choose the
/// path explicitly (`load_path`/`save_path`), which keeps tests isolated without a
/// process-global mutable config. `load_path` mutates in place like the baseline:
/// keys absent from the file keep whatever value the instance already holds.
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
    pub enable_dfs_channels: bool,
    pub auto_crack: Option<ToolName>,
    pub cpu_crack: CpuCrackSettings,
    pub hashcat: HashcatSettings,
    pub hashtopolis: HashtopolisSettings,
    extra_top: BTreeMap<String, Value>,
    extra_cpu_crack: BTreeMap<String, Value>,
    extra_hashcat: BTreeMap<String, Value>,
    extra_hashtopolis: BTreeMap<String, Value>,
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
            enable_dfs_channels: false,
            auto_crack: Some(ToolName::CpuCrack),
            cpu_crack: CpuCrackSettings::default(),
            hashcat: HashcatSettings::defaults(),
            hashtopolis: HashtopolisSettings::default(),
            extra_top: BTreeMap::new(),
            extra_cpu_crack: BTreeMap::new(),
            extra_hashcat: BTreeMap::new(),
            extra_hashtopolis: BTreeMap::new(),
        }
    }
}

impl Config {
    /// Load the process configuration path, keeping defaults when the file is
    /// missing. Returns `ConfigError` when the path cannot be resolved.
    pub fn load_default() -> Result<Self, ConfigError> {
        let mut config = Self::default();
        let path = config_file_path()
            .ok_or_else(|| ConfigError::new("Failed to resolve config directory"))?;
        config.load_path(&path)?;
        Ok(config)
    }

    /// Save to the process configuration path.
    pub fn save_default(&self) -> Result<(), ConfigError> {
        let path = config_file_path()
            .ok_or_else(|| ConfigError::new("Failed to resolve config directory"))?;
        self.save_path(&path)
    }

    pub fn is_silenced(&self, bssid: &str) -> bool {
        self.silenced_bssids.iter().any(|stored| stored == &bssid.to_lowercase())
    }

    pub fn decloaked_ssid(&self, bssid: &str) -> Option<&str> {
        self.decloaked_ssids.get(&bssid.to_lowercase()).map(String::as_str)
    }

    /// Store a confirmed BSSID-to-SSID reveal; returns whether it is new.
    pub fn remember_decloak(&mut self, bssid: &str, ssid: &str) -> bool {
        if ssid.is_empty() || ssid.len() > crate::common::SSID_MAX {
            return false;
        }
        let key = bssid.to_lowercase();
        if self.decloaked_ssids.get(&key).map(String::as_str) == Some(ssid) {
            return false;
        }
        self.decloaked_ssids.insert(key, ssid.to_string());
        true
    }

    /// Note the Python check is `len(ssid.encode("utf-8")) > 32`, which equals
    /// `ssid.len()` in Rust because `&str` is UTF-8.
    pub fn nickname(&self, bssid: &str) -> Option<&str> {
        self.nicknames.as_ref()?.get(&bssid.to_lowercase()).map(String::as_str)
    }

    /// Store the AP's nickname; `""` clears it.
    pub fn set_nickname(&mut self, bssid: &str, nickname: &str) {
        if self.nicknames.is_none() {
            self.nicknames = Some(BTreeMap::new());
        }
        let key = bssid.to_lowercase();
        if let Some(map) = self.nicknames.as_mut() {
            if nickname.is_empty() {
                map.remove(&key);
            } else {
                map.insert(key, nickname.to_string());
            }
        }
    }

    /// Load from `path`; missing file is a no-op success, parse/read failure is
    /// an error and leaves `self` untouched.
    pub fn load_path(&mut self, path: &Path) -> Result<(), ConfigError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(ConfigError::load(path, error)),
        };
        let table: toml::Table = toml::from_str(&text).map_err(|e| ConfigError::load(path, e))?;
        self.apply_table(table);
        Ok(())
    }

    /// Parse TOML text into this config; parse errors leave `self` untouched.
    pub fn load_str(&mut self, text: &str) -> Result<(), ConfigError> {
        let table: toml::Table = toml::from_str(text)
            .map_err(|e| ConfigError::new(format!("Invalid config TOML: {e}")))?;
        self.apply_table(table);
        Ok(())
    }

    fn apply_table(&mut self, data: toml::Table) {
        apply_string(&data, "captures_dir", &mut self.captures_dir);
        apply_bool_raw(&data, "save_pcap", &mut self.save_pcap);
        if let Some(value) = data.get("save_probed_ssids") {
            self.save_probed_ssids = ternary(value);
        }
        apply_string(&data, "theme", &mut self.theme);
        apply_string(&data, "log_level", &mut self.log_level);
        apply_string(&data, "scanner_sort", &mut self.scanner_sort);
        apply_bool_raw(&data, "scanner_sort_reverse", &mut self.scanner_sort_reverse);
        if let Some(raw) = data.get("scanner_sort_delay") {
            if let Some(parsed) = parse_float(raw) {
                self.scanner_sort_delay = parsed;
            }
        }
        if let Some(Value::Array(items)) = data.get("silenced_bssids") {
            self.silenced_bssids =
                items.iter().map(|item| python_str(item).to_lowercase()).collect();
        }
        if let Some(Value::Table(stored)) = data.get("decloak") {
            self.decloaked_ssids = stored
                .iter()
                .filter_map(|(bssid, ssid)| match ssid {
                    Value::String(ssid)
                        if !ssid.is_empty() && ssid.len() <= crate::common::SSID_MAX =>
                    {
                        Some((bssid.to_lowercase(), ssid.clone()))
                    }
                    _ => None,
                })
                .collect();
        }
        if let Some(Value::Table(stored)) = data.get("nicknames") {
            self.nicknames = Some(
                stored
                    .iter()
                    .filter_map(|(bssid, nickname)| match nickname {
                        Value::String(nickname) if !nickname.is_empty() => {
                            Some((bssid.to_lowercase(), nickname.clone()))
                        }
                        _ => None,
                    })
                    .collect(),
            );
        }
        if let Some(value) = data.get("hide_silenced") {
            self.hide_silenced = ternary(value);
        }
        if let Some(value) = data.get("wps_auto_pbc") {
            self.wps_auto_pbc = ternary(value);
        }
        if let Some(value) = data.get("enable_dfs_channels") {
            self.enable_dfs_channels = ternary(value);
        }
        self.auto_crack = auto_crack(&data, self.auto_crack);

        let cpu_raw = table_entries(data.get("cpu_crack"));
        self.extra_cpu_crack = extras_for(data.get("cpu_crack"), CPU_KEYS);
        apply_cpu(&cpu_raw, &mut self.cpu_crack);

        let mut hashcat_raw = BTreeMap::new();
        if let Some(value) = data.get("hashcat_path") {
            hashcat_raw.insert("path".to_string(), value.clone());
        }
        if let Some(value) = data.get("hashcat_args") {
            hashcat_raw.insert("args".to_string(), value.clone());
        }
        if let Some(value) = legacy_wordlists(&data) {
            hashcat_raw.insert("wordlists".to_string(), value);
        }
        hashcat_raw.extend(table_entries(data.get("hashcat")));
        self.extra_hashcat = extras_for(data.get("hashcat"), HASHCAT_KEYS);
        apply_hashcat(&hashcat_raw, &mut self.hashcat);

        let mut hashtopolis_raw = BTreeMap::new();
        for (name, value) in &data {
            if let Some(stripped) = name.strip_prefix("hashtopolis_") {
                hashtopolis_raw.insert(stripped.to_string(), value.clone());
            }
        }
        hashtopolis_raw.extend(table_entries(data.get("hashtopolis")));
        self.extra_hashtopolis = extras_for(data.get("hashtopolis"), HASHTOPOLIS_KEYS);
        apply_hashtopolis(&hashtopolis_raw, &mut self.hashtopolis);

        self.extra_top = data
            .into_iter()
            .filter(|(key, _)| {
                !KNOWN_TOP_LEVEL.contains(&key.as_str()) && !key.starts_with("hashtopolis_")
            })
            .collect();
    }

    /// Exact baseline `Config.save` text format, plus preserved unknown keys.
    pub fn render_toml(&self) -> String {
        let mut text = String::new();
        text.push_str(&format!("captures_dir = {}\n", fmt_str(&self.captures_dir)));
        text.push_str(&format!("save_pcap = {}\n", fmt_bool(self.save_pcap)));
        text.push_str(&format!("save_probed_ssids = {}\n", fmt_bool(self.save_probed_ssids)));
        text.push_str(&format!("theme = {}\n", fmt_str(&self.theme)));
        text.push_str(&format!("log_level = {}\n", fmt_str(&self.log_level)));
        text.push_str(&format!("scanner_sort = {}\n", fmt_str(&self.scanner_sort)));
        text.push_str(&format!("scanner_sort_reverse = {}\n", fmt_bool(self.scanner_sort_reverse)));
        text.push_str(&format!("scanner_sort_delay = {}\n", fmt_float(self.scanner_sort_delay)));
        text.push_str(&format!("silenced_bssids = {}\n", fmt_string_list(&self.silenced_bssids)));
        text.push_str(&format!("hide_silenced = {}\n", fmt_bool(self.hide_silenced)));
        text.push_str(&format!("wps_auto_pbc = {}\n", fmt_bool(self.wps_auto_pbc)));
        text.push_str(&format!("enable_dfs_channels = {}\n", fmt_bool(self.enable_dfs_channels)));
        let auto = self.auto_crack.map(ToolName::as_str).unwrap_or("");
        text.push_str(&format!("auto_crack = {}\n", fmt_str(auto)));

        // Unknown top-level keys must be emitted before any table header, otherwise
        // TOML would fold them into the preceding table.
        for (key, value) in &self.extra_top {
            text.push_str(&format!("{} = {}\n", fmt_key(key), fmt_value(value)));
        }

        text.push_str(&table_text("cpu_crack", &self.cpu_crack, &self.extra_cpu_crack));
        text.push_str(&table_text_hashcat("hashcat", &self.hashcat, &self.extra_hashcat));
        text.push_str(&table_text_hashtopolis(&self.hashtopolis, &self.extra_hashtopolis));
        if !self.decloaked_ssids.is_empty() {
            text.push_str("\n[decloak]\n");
            for (bssid, ssid) in &self.decloaked_ssids {
                text.push_str(&format!("{} = {}\n", fmt_str(bssid), fmt_str(ssid)));
            }
        }
        if let Some(nicknames) = &self.nicknames {
            text.push_str("\n[nicknames]\n");
            for (bssid, nickname) in nicknames {
                text.push_str(&format!("{} = {}\n", fmt_str(bssid), fmt_str(nickname)));
            }
        }
        text
    }

    /// Save atomically to `path`, creating parent directories as needed.
    pub fn save_path(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| ConfigError::save(path, e))?;
            }
        }
        atomic_write(path, self.render_toml().as_bytes()).map_err(|e| ConfigError::save(path, e))
    }
}

const CPU_KEYS: &[&str] =
    &["wordlists", "default_passwords", "ap_ssid_passwords", "probed_ssid_passwords"];
const HASHCAT_KEYS: &[&str] = &[
    "path",
    "args",
    "wordlists",
    "default_passwords",
    "ap_ssid_passwords",
    "probed_ssid_passwords",
];
const HASHTOPOLIS_KEYS: &[&str] =
    &["url", "access_key", "wordlist_id", "wordlist_name", "access_group_id", "access_group_name"];

fn apply_string(data: &toml::Table, key: &str, target: &mut String) {
    if let Some(Value::String(value)) = data.get(key) {
        *target = value.clone();
    }
}

fn apply_bool_raw(data: &toml::Table, key: &str, target: &mut bool) {
    if let Some(Value::Boolean(value)) = data.get(key) {
        *target = *value;
    }
}

/// Python `bool(value)` for TOML values.
fn ternary(value: &Value) -> bool {
    match value {
        Value::Boolean(value) => *value,
        Value::Integer(value) => *value != 0,
        Value::Float(value) => *value != 0.0,
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Table(value) => !value.is_empty(),
        Value::Datetime(_) => true,
    }
}

/// Python `str(value)` for the scalar/list shapes TOML can produce.
fn python_str(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Boolean(true) => "True".to_string(),
        Value::Boolean(false) => "False".to_string(),
        Value::Integer(value) => value.to_string(),
        Value::Float(value) => fmt_float(*value),
        Value::Datetime(value) => value.to_string(),
        Value::Array(_) | Value::Table(_) => fmt_value(value),
    }
}

fn parse_float(value: &Value) -> Option<f64> {
    match value {
        Value::Float(value) => Some(*value),
        Value::Integer(value) => Some(*value as f64),
        Value::Boolean(value) => Some(if *value { 1.0 } else { 0.0 }),
        Value::String(value) => value.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn table_entries(value: Option<&Value>) -> BTreeMap<String, Value> {
    match value {
        Some(Value::Table(table)) => table.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        _ => BTreeMap::new(),
    }
}

fn extras_for(value: Option<&Value>, known: &[&str]) -> BTreeMap<String, Value> {
    table_entries(value).into_iter().filter(|(key, _)| !known.contains(&key.as_str())).collect()
}

fn legacy_wordlists(data: &toml::Table) -> Option<Value> {
    if let Some(value) = data.get("wordlist_paths") {
        return Some(value.clone());
    }
    match data.get("wordlist_path") {
        Some(value) if ternary(value) => Some(Value::Array(vec![value.clone()])),
        _ => None,
    }
}

fn auto_crack(data: &toml::Table, current: Option<ToolName>) -> Option<ToolName> {
    let raw = data.get("auto_crack_tool").or_else(|| data.get("auto_crack"));
    let Some(raw) = raw else { return current };
    match raw {
        Value::Boolean(value) => {
            if *value {
                Some(ToolName::CpuCrack)
            } else {
                None
            }
        }
        Value::String(value) => ToolName::parse(value),
        _ => None,
    }
}

fn load_string(raw: &BTreeMap<String, Value>, key: &str, target: &mut Option<String>) {
    if let Some(Value::String(value)) = raw.get(key) {
        if !value.is_empty() {
            *target = Some(value.clone());
        }
    }
}

fn load_bool(raw: &BTreeMap<String, Value>, key: &str, target: &mut bool) {
    if let Some(Value::Boolean(value)) = raw.get(key) {
        *target = *value;
    }
}

fn load_int(raw: &BTreeMap<String, Value>, key: &str, target: &mut Option<i64>) {
    if let Some(Value::Integer(value)) = raw.get(key) {
        *target = Some(*value);
    }
}

fn load_string_list(raw: &BTreeMap<String, Value>, key: &str, target: &mut Vec<String>) {
    if let Some(Value::Array(items)) = raw.get(key) {
        if items.iter().all(|item| matches!(item, Value::String(_))) {
            *target = items
                .iter()
                .filter_map(|item| match item {
                    Value::String(value) => Some(value.clone()),
                    _ => None,
                })
                .collect();
        }
    }
}

fn apply_cpu(raw: &BTreeMap<String, Value>, settings: &mut CpuCrackSettings) {
    load_string_list(raw, "wordlists", &mut settings.wordlists);
    load_bool(raw, "default_passwords", &mut settings.default_passwords);
    load_bool(raw, "ap_ssid_passwords", &mut settings.ap_ssid_passwords);
    load_bool(raw, "probed_ssid_passwords", &mut settings.probed_ssid_passwords);
}

fn apply_hashcat(raw: &BTreeMap<String, Value>, settings: &mut HashcatSettings) {
    load_string(raw, "path", &mut settings.path);
    load_string(raw, "args", &mut settings.args);
    load_string_list(raw, "wordlists", &mut settings.wordlists);
    load_bool(raw, "default_passwords", &mut settings.default_passwords);
    load_bool(raw, "ap_ssid_passwords", &mut settings.ap_ssid_passwords);
    load_bool(raw, "probed_ssid_passwords", &mut settings.probed_ssid_passwords);
}

fn apply_hashtopolis(raw: &BTreeMap<String, Value>, settings: &mut HashtopolisSettings) {
    load_string(raw, "url", &mut settings.url);
    load_string(raw, "access_key", &mut settings.access_key);
    load_int(raw, "wordlist_id", &mut settings.wordlist_id);
    load_string(raw, "wordlist_name", &mut settings.wordlist_name);
    load_int(raw, "access_group_id", &mut settings.access_group_id);
    load_string(raw, "access_group_name", &mut settings.access_group_name);
}

fn fmt_bool(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn fmt_float(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() { "-inf".to_string() } else { "inf".to_string() };
    }
    if value == 0.0 && value.is_sign_negative() {
        return "-0.0".to_string();
    }
    let text = format!("{value:?}");
    if text.contains(['.', 'e', 'E']) { text } else { format!("{text}.0") }
}

fn fmt_str(value: &str) -> String {
    let needs_basic =
        value.contains('\'') || value.chars().any(|c| c == '\n' || c == '\r' || c.is_control());
    if !needs_basic {
        format!("'{value}'")
    } else {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for c in value.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                c if c.is_control() => {
                    use std::fmt::Write;
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
}

/// A TOML key: bare when it uses only unquoted-key characters, else a literal string.
fn fmt_key(key: &str) -> String {
    let bare =
        !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if bare { key.to_string() } else { fmt_str(key) }
}

fn fmt_string_list(values: &[String]) -> String {
    let joined = values.iter().map(|value| fmt_str(value)).collect::<Vec<_>>().join(", ");
    format!("[{joined}]")
}

fn fmt_value(value: &Value) -> String {
    match value {
        Value::String(value) => fmt_str(value),
        Value::Integer(value) => value.to_string(),
        Value::Float(value) => fmt_float(*value),
        Value::Boolean(value) => fmt_bool(*value).to_string(),
        Value::Datetime(value) => value.to_string(),
        Value::Array(items) => {
            let joined = items.iter().map(fmt_value).collect::<Vec<_>>().join(", ");
            format!("[{joined}]")
        }
        Value::Table(table) => {
            let joined = table
                .iter()
                .map(|(key, value)| format!("{} = {}", fmt_key(key), fmt_value(value)))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{{{joined}}}")
        }
    }
}

fn table_lines_cpu(settings: &CpuCrackSettings) -> Vec<String> {
    let mut lines = Vec::new();
    if !settings.wordlists.is_empty() {
        lines.push(format!("wordlists = {}\n", fmt_string_list(&settings.wordlists)));
    }
    lines.push(format!("default_passwords = {}\n", fmt_bool(settings.default_passwords)));
    lines.push(format!("ap_ssid_passwords = {}\n", fmt_bool(settings.ap_ssid_passwords)));
    lines.push(format!("probed_ssid_passwords = {}\n", fmt_bool(settings.probed_ssid_passwords)));
    lines
}

fn table_lines_hashcat(settings: &HashcatSettings) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(path) = &settings.path {
        if !path.is_empty() {
            lines.push(format!("path = {}\n", fmt_str(path)));
        }
    }
    if let Some(args) = &settings.args {
        if !args.is_empty() {
            lines.push(format!("args = {}\n", fmt_str(args)));
        }
    }
    if !settings.wordlists.is_empty() {
        lines.push(format!("wordlists = {}\n", fmt_string_list(&settings.wordlists)));
    }
    lines.push(format!("default_passwords = {}\n", fmt_bool(settings.default_passwords)));
    lines.push(format!("ap_ssid_passwords = {}\n", fmt_bool(settings.ap_ssid_passwords)));
    lines.push(format!("probed_ssid_passwords = {}\n", fmt_bool(settings.probed_ssid_passwords)));
    lines
}

fn push_optional_str(lines: &mut Vec<String>, key: &str, value: &Option<String>) {
    if let Some(value) = value {
        if !value.is_empty() {
            lines.push(format!("{key} = {}\n", fmt_str(value)));
        }
    }
}

fn table_lines_hashtopolis(settings: &HashtopolisSettings) -> Vec<String> {
    let mut lines = Vec::new();
    push_optional_str(&mut lines, "url", &settings.url);
    push_optional_str(&mut lines, "access_key", &settings.access_key);
    if let Some(value) = settings.wordlist_id {
        lines.push(format!("wordlist_id = {value}\n"));
    }
    push_optional_str(&mut lines, "wordlist_name", &settings.wordlist_name);
    if let Some(value) = settings.access_group_id {
        lines.push(format!("access_group_id = {value}\n"));
    }
    push_optional_str(&mut lines, "access_group_name", &settings.access_group_name);
    lines
}

fn render_table(name: &str, mut lines: Vec<String>, extras: &BTreeMap<String, Value>) -> String {
    for (key, value) in extras {
        lines.push(format!("{} = {}\n", fmt_key(key), fmt_value(value)));
    }
    if lines.is_empty() { String::new() } else { format!("\n[{name}]\n{}", lines.concat()) }
}

fn table_text(name: &str, settings: &CpuCrackSettings, extras: &BTreeMap<String, Value>) -> String {
    render_table(name, table_lines_cpu(settings), extras)
}

fn table_text_hashcat(
    name: &str,
    settings: &HashcatSettings,
    extras: &BTreeMap<String, Value>,
) -> String {
    render_table(name, table_lines_hashcat(settings), extras)
}

fn table_text_hashtopolis(
    settings: &HashtopolisSettings,
    extras: &BTreeMap<String, Value>,
) -> String {
    render_table("hashtopolis", table_lines_hashtopolis(settings), extras)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with(text: &str) -> Config {
        let mut cfg = Config::default();
        cfg.load_str(text).expect("valid TOML");
        cfg
    }

    #[test]
    fn missing_file_keeps_defaults_and_corrupt_file_errors() {
        let dir = std::env::temp_dir().join(format!("wifit3-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp");
        let file = dir.join("config.toml");
        let mut cfg = Config::default();
        cfg.load_path(&file).expect("missing is ok");
        assert_eq!(cfg.theme, "textual-dark");
        assert_eq!(cfg.auto_crack, Some(ToolName::CpuCrack));

        cfg.theme = "nord".to_string();
        std::fs::write(&file, "this is = = not toml").expect("seed");
        assert!(cfg.load_path(&file).is_err());
        assert_eq!(cfg.theme, "nord");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_reads_values_and_ignores_unknown_keys() {
        let cfg = cfg_with(
            "theme = \"gruvbox\"\nscanner_sort = \"channel\"\nscanner_sort_reverse = false\nfuture = 1\n",
        );
        assert_eq!(cfg.theme, "gruvbox");
        assert_eq!(cfg.scanner_sort, "channel");
        assert!(!cfg.scanner_sort_reverse);
        assert_eq!(cfg.scanner_sort_delay, 2.0);
        assert_eq!(cfg.auto_crack, Some(ToolName::CpuCrack));
        assert_eq!(cfg.nicknames, None);
        assert_eq!(cfg.captures_dir, "captures");
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn save_then_load_round_trips_and_formats_exactly() {
        let mut cfg = Config::default();
        cfg.theme = "nord".to_string();
        cfg.scanner_sort = "channel".to_string();
        cfg.scanner_sort_reverse = false;
        cfg.scanner_sort_delay = 5.0;
        cfg.silenced_bssids = vec!["aa:bb:cc:dd:ee:ff".to_string()];
        let text = cfg.render_toml();
        assert!(text.contains("scanner_sort_delay = 5.0\n"));
        assert!(text.contains("silenced_bssids = ['aa:bb:cc:dd:ee:ff']\n"));
        assert!(text.contains("auto_crack = 'cpu_crack'\n"));
        assert!(text.contains("\n[cpu_crack]\n"));
        assert!(text.contains("\n[hashcat]\n"));
        assert!(!text.contains("[hashtopolis]"));
        assert!(!text.contains("None"));
        let mut loaded = Config::default();
        loaded.load_str(&text).expect("roundtrip");
        assert_eq!(loaded, cfg);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn save_preserves_windows_paths_and_apostrophes() {
        let mut cfg = Config::default();
        cfg.theme = r"C:\Users\Someone\theme".to_string();
        let text = cfg.render_toml();
        assert!(text.contains(r"'C:\Users\Someone\theme'"));
        cfg.captures_dir = r"C:\Users\O'Brien\captures".to_string();
        let text = cfg.render_toml();
        let mut loaded = Config::default();
        loaded.load_str(&text).expect("roundtrip");
        assert_eq!(loaded.captures_dir, r"C:\Users\O'Brien\captures");
    }

    #[test]
    fn save_writes_atomically_and_reports_failure() {
        let dir = std::env::temp_dir().join(format!("wifit3-config-write-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp");
        let file = dir.join("config.toml");
        let cfg = Config::default();
        cfg.save_path(&file).expect("save");
        assert!(!dir.join("config.toml.tmp").exists());
        let encoded = std::fs::read_to_string(&file).expect("read");
        assert_eq!(encoded, cfg.render_toml());
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        assert!(cfg.save_path(&blocker.join("config.toml")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn silenced_bssids_and_bool_conversions_match_baseline() {
        let cfg = cfg_with("silenced_bssids = ['AA:BB:CC:DD:EE:FF']\n");
        assert_eq!(cfg.silenced_bssids, vec!["aa:bb:cc:dd:ee:ff"]);
        assert!(cfg.is_silenced("AA:BB:CC:DD:EE:FF"));
        assert!(!cfg.is_silenced("11:22:33:44:55:66"));
        let mut cfg = Config::default();
        cfg.silenced_bssids = Vec::new();
        cfg.load_str("silenced_bssids = 'not-a-list'\n").expect("load");
        assert!(cfg.silenced_bssids.is_empty());
    }

    #[test]
    fn auto_crack_legacy_and_unknown_values() {
        assert_eq!(cfg_with("auto_crack = true\n").auto_crack, Some(ToolName::CpuCrack));
        assert_eq!(cfg_with("auto_crack = false\n").auto_crack, None);
        assert_eq!(cfg_with("auto_crack = ''\n").auto_crack, None);
        assert_eq!(cfg_with("auto_crack = 'nonexistent'\n").auto_crack, None);
        assert_eq!(
            cfg_with("auto_crack_tool = 'hashtopolis'\n").auto_crack,
            Some(ToolName::Hashtopolis)
        );
        assert_eq!(cfg_with("auto_crack = 'hashcat'\n").auto_crack, Some(ToolName::Hashcat));
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn tool_settings_type_check_and_round_trip() {
        let text = "[hashtopolis]\nurl = 5\nwordlist_id = 'three'\naccess_group_id = true\n[hashcat]\nwordlists = 'rockyou.txt'\npath = ''\n";
        let cfg = cfg_with(text);
        assert_eq!(cfg.hashtopolis, HashtopolisSettings::default());
        assert_eq!(cfg.hashcat, HashcatSettings::defaults());

        let mut saved = Config::default();
        saved.hashcat = HashcatSettings {
            path: Some(r"D:\tools\hashcat\hashcat.exe".to_string()),
            args: Some("-a 0 -w 3".to_string()),
            wordlists: vec![r"D:\wordlists\rockyou.txt".to_string()],
            default_passwords: false,
            ap_ssid_passwords: true,
            probed_ssid_passwords: false,
        };
        saved.cpu_crack = CpuCrackSettings {
            wordlists: vec!["/dicts/small.txt".to_string()],
            default_passwords: false,
            ap_ssid_passwords: true,
            probed_ssid_passwords: false,
        };
        saved.hashtopolis = HashtopolisSettings {
            url: Some("http://server:8080".to_string()),
            access_key: Some("key".to_string()),
            wordlist_id: Some(3),
            wordlist_name: Some("rockyou.txt".to_string()),
            access_group_id: Some(1),
            access_group_name: Some("Default Group".to_string()),
        };
        let mut loaded = Config::default();
        loaded.load_str(&saved.render_toml()).expect("roundtrip");
        assert_eq!(loaded.hashcat, saved.hashcat);
        assert_eq!(loaded.cpu_crack, saved.cpu_crack);
        assert_eq!(loaded.hashtopolis, saved.hashtopolis);
    }

    #[test]
    fn legacy_flat_keys_migrate_and_tables_win() {
        let cfg = cfg_with(
            "hashcat_path = '/usr/bin/hashcat'\nhashcat_args = '-w 3'\nwordlist_paths = ['/dicts/rockyou.txt']\nhashtopolis_url = 'http://server:8080'\nhashtopolis_access_key = 'key'\nhashtopolis_wordlist_id = 3\nhashtopolis_wordlist_name = 'rockyou.txt'\nhashtopolis_access_group_id = 1\n",
        );
        assert_eq!(cfg.hashcat.path.as_deref(), Some("/usr/bin/hashcat"));
        assert_eq!(cfg.hashcat.args.as_deref(), Some("-w 3"));
        assert_eq!(cfg.hashcat.wordlists, vec!["/dicts/rockyou.txt"]);
        assert!(cfg.cpu_crack.wordlists.is_empty());
        assert_eq!(cfg.hashtopolis.url.as_deref(), Some("http://server:8080"));
        assert_eq!(cfg.hashtopolis.access_key.as_deref(), Some("key"));
        assert_eq!(cfg.hashtopolis.wordlist_id, Some(3));
        let text = cfg.render_toml();
        assert!(!text.contains("hashcat_path"));
        assert!(!text.contains("wordlist_paths"));
        assert!(!text.contains("hashtopolis_url"));

        let cfg = cfg_with(
            "hashcat_path = '/old/hashcat'\nwordlist_path = 'D:\\wordlists\\rockyou.txt'\n[hashcat]\npath = '/new/hashcat'\n",
        );
        assert_eq!(cfg.hashcat.path.as_deref(), Some("/new/hashcat"));
        assert_eq!(cfg.hashcat.wordlists, vec![r"D:\wordlists\rockyou.txt"]);
    }

    #[test]
    fn load_without_tool_settings_keeps_existing_settings() {
        let mut cfg = Config::default();
        cfg.hashcat.path = Some("/usr/bin/hashcat".to_string());
        cfg.load_str("theme = 'gruvbox'\n").expect("load");
        assert_eq!(cfg.hashcat.path.as_deref(), Some("/usr/bin/hashcat"));
    }

    #[test]
    fn decloak_and_nicknames_rules_match_baseline() {
        let mut cfg = Config::default();
        assert!(cfg.remember_decloak("AA:BB:CC:DD:EE:FF", "Net-Guest"));
        assert!(!cfg.remember_decloak("aa:bb:cc:dd:ee:ff", "Net-Guest"));
        assert!(!cfg.remember_decloak("aa:bb:cc:dd:ee:ff", &"x".repeat(33)));
        assert!(!cfg.remember_decloak("aa:bb:cc:dd:ee:ff", ""));
        let text = cfg.render_toml();
        assert!(text.contains("[decloak]\n'aa:bb:cc:dd:ee:ff' = 'Net-Guest'"));
        let mut loaded = Config::default();
        loaded.load_str(&text).expect("load");
        assert_eq!(loaded.decloaked_ssid("aa:bb:cc:dd:ee:ff"), Some("Net-Guest"));

        let mut cfg = cfg_with("[decloak]\n'AA:BB:CC:DD:EE:FF' = 'Net'\n'11:22:33:44:55:66' = 7\n");
        assert_eq!(cfg.decloaked_ssid("aa:bb:cc:dd:ee:ff"), Some("Net"));
        assert_eq!(cfg.decloaked_ssids.len(), 1);

        cfg.set_nickname("AA:BB:CC:DD:EE:FF", "Den");
        assert_eq!(cfg.nickname("aa:bb:cc:dd:ee:ff"), Some("Den"));
        cfg.set_nickname("aa:bb:cc:dd:ee:ff", "");
        assert_eq!(cfg.nicknames, Some(BTreeMap::new()));
        let cfg = cfg_with("theme = 'wifit3-green-dark'\n");
        assert_eq!(cfg.nicknames, None);
    }

    #[test]
    fn unknown_keys_are_retained_across_save() {
        let mut cfg = cfg_with(
            "theme = 'nord'\nfuture = 1\n[future_table]\nanswer = 42\n[hashcat]\nfuture_hashcat = 'keep'\n",
        );
        cfg.theme = "gruvbox".to_string();
        let text = cfg.render_toml();
        assert!(text.contains("future = 1"));
        assert!(text.contains("future_hashcat = 'keep'"));
        let mut loaded = Config::default();
        loaded.load_str(&text).expect("reload");
        assert_eq!(loaded.extra_top.get("future"), Some(&Value::Integer(1)));
        assert!(loaded.extra_top.contains_key("future_table"));
        assert_eq!(loaded.extra_hashcat.get("future_hashcat"), Some(&Value::String("keep".into())));
        assert_eq!(loaded.theme, "gruvbox");
    }
}
