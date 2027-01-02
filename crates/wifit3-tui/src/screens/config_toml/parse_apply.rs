use super::*;

use std::collections::BTreeMap;
use wifit3_types::ToolName;

use crate::screens::settings_config::{Config, HashcatSettings, HashtopolisSettings};

fn as_str(value: &TomlValue) -> Option<&str> {
    match value {
        TomlValue::Str(text) => Some(text),
        _ => None,
    }
}

fn as_bool(value: &TomlValue) -> Option<bool> {
    match value {
        TomlValue::Bool(flag) => Some(*flag),
        _ => None,
    }
}

fn as_i64(value: &TomlValue) -> Option<i64> {
    match value {
        TomlValue::Int(number) => Some(*number),
        _ => None,
    }
}

fn as_f64(value: &TomlValue) -> Option<f64> {
    match value {
        TomlValue::Float(number) => Some(*number),
        TomlValue::Int(number) => Some(*number as f64),
        _ => None,
    }
}

fn as_strings(value: &TomlValue) -> Option<Vec<String>> {
    match value {
        TomlValue::Array(items) => {
            items.iter().map(as_str).map(|v| v.map(str::to_string)).collect()
        }
        _ => None,
    }
}

fn legacy_auto_crack(value: &TomlValue) -> Option<Option<ToolName>> {
    match value {
        TomlValue::Bool(flag) => Some(if *flag { Some(ToolName::CpuCrack) } else { None }),
        TomlValue::Str(name) => Some(ToolName::parse(name)),
        _ => None,
    }
}

fn non_empty<'a>(map: &'a BTreeMap<String, TomlValue>, key: &str) -> Option<&'a TomlValue> {
    map.get(key).filter(|value| !matches!(value, TomlValue::Str(text) if text.is_empty()))
}

fn apply_wordlist_settings(
    map: &BTreeMap<String, TomlValue>,
    wordlists: &mut Vec<String>,
    defaults: &mut bool,
    ap_ssid: &mut bool,
    probed: &mut bool,
) {
    if let Some(items) = non_empty(map, "wordlists").and_then(as_strings) {
        *wordlists = items;
    }
    if let Some(flag) = non_empty(map, "default_passwords").and_then(as_bool) {
        *defaults = flag;
    }
    if let Some(flag) = non_empty(map, "ap_ssid_passwords").and_then(as_bool) {
        *ap_ssid = flag;
    }
    if let Some(flag) = non_empty(map, "probed_ssid_passwords").and_then(as_bool) {
        *probed = flag;
    }
}

pub fn parse(text: &str) -> Result<Config, String> {
    let doc = parse_document(text)?;
    let mut config = Config::default();
    let top = doc.get("").cloned().unwrap_or_default();

    if let Some(value) = non_empty(&top, "captures_dir").and_then(as_str) {
        config.captures_dir = value.to_string();
    }
    if let Some(flag) = non_empty(&top, "save_pcap").and_then(as_bool) {
        config.save_pcap = flag;
    }
    if let Some(flag) = non_empty(&top, "save_probed_ssids").and_then(as_bool) {
        config.save_probed_ssids = flag;
    }
    if let Some(value) = non_empty(&top, "theme").and_then(as_str) {
        config.theme = value.to_string();
    }
    if let Some(value) = non_empty(&top, "log_level").and_then(as_str) {
        config.log_level = value.to_string();
    }
    if let Some(value) = non_empty(&top, "scanner_sort").and_then(as_str) {
        config.scanner_sort = value.to_string();
    }
    if let Some(flag) = non_empty(&top, "scanner_sort_reverse").and_then(as_bool) {
        config.scanner_sort_reverse = flag;
    }
    if let Some(delay) = non_empty(&top, "scanner_sort_delay").and_then(|value| match value {
        TomlValue::Str(text) => text.parse::<f64>().ok(),
        other => as_f64(other),
    }) {
        config.scanner_sort_delay = delay;
    }
    if let Some(items) = non_empty(&top, "silenced_bssids").and_then(as_strings) {
        config.silenced_bssids = items.iter().map(|item| item.to_lowercase()).collect();
    }
    if let Some(flag) = non_empty(&top, "hide_silenced").and_then(as_bool) {
        config.hide_silenced = flag;
    }
    if let Some(flag) = non_empty(&top, "wps_auto_pbc").and_then(as_bool) {
        config.wps_auto_pbc = flag;
    }
    if let Some(flag) = non_empty(&top, "wps_relentless").and_then(as_bool) {
        config.wps_relentless = flag;
    }
    if let Some(value) = non_empty(&top, "wps_attempt_delay").and_then(as_f64) {
        config.wps_attempt_delay = value;
    }
    if let Some(value) = non_empty(&top, "wps_max_lock_wait").and_then(as_f64) {
        config.wps_max_lock_wait = value;
    }
    if let Some(flag) = non_empty(&top, "enable_dfs_channels").and_then(as_bool) {
        config.enable_dfs_channels = flag;
    }
    if let Some(value) = non_empty(&top, "portal_dir").and_then(as_str) {
        config.portal_dir = value.to_string();
    }
    if let Some(value) = non_empty(&top, "portal_title").and_then(as_str) {
        config.portal_title = value.to_string();
    }
    if let Some(value) = non_empty(&top, "portal_message").and_then(as_str) {
        config.portal_message = value.to_string();
    }
    if let Some(value) = non_empty(&top, "portal_button_text").and_then(as_str) {
        config.portal_button_text = value.to_string();
    }
    if let Some(value) = non_empty(&top, "portal_redirect_url").and_then(as_str) {
        config.portal_redirect_url = value.to_string();
    }
    let auto_key =
        if top.contains_key("auto_crack_tool") { "auto_crack_tool" } else { "auto_crack" };
    if let Some(value) = top.get(auto_key) {
        if let Some(parsed) = legacy_auto_crack(value) {
            config.auto_crack = parsed;
        }
    }

    if let Some(table) = doc.get("decloak") {
        config.decloaked_ssids = table
            .iter()
            .filter_map(|(bssid, value)| {
                let ssid = as_str(value).filter(|ssid| !ssid.is_empty() && ssid.len() <= 32)?;
                Some((bssid.to_lowercase(), ssid.to_string()))
            })
            .collect();
    }
    if let Some(table) = doc.get("nicknames") {
        let map: BTreeMap<String, String> = table
            .iter()
            .filter_map(|(bssid, value)| {
                let nickname = as_str(value).filter(|name| !name.is_empty())?;
                Some((bssid.to_lowercase(), nickname.to_string()))
            })
            .collect();
        config.nicknames = Some(map);
    }

    if let Some(table) = doc.get("cpu_crack") {
        let settings = &mut config.cpu_crack;
        apply_wordlist_settings(
            table,
            &mut settings.wordlists,
            &mut settings.default_passwords,
            &mut settings.ap_ssid_passwords,
            &mut settings.probed_ssid_passwords,
        );
    }

    let mut hashcat = HashcatSettings::defaults();
    if let Some(path) = non_empty(&top, "hashcat_path").and_then(as_str) {
        hashcat.path = Some(path.to_string());
    }
    if let Some(args) = non_empty(&top, "hashcat_args").and_then(as_str) {
        hashcat.args = Some(args.to_string());
    }
    let legacy_wordlists = non_empty(&top, "wordlist_paths").and_then(as_strings).or_else(|| {
        non_empty(&top, "wordlist_path").and_then(as_str).map(|path| vec![path.to_string()])
    });
    if let Some(items) = legacy_wordlists {
        hashcat.wordlists = items;
    }
    if let Some(table) = doc.get("hashcat") {
        if let Some(path) = non_empty(table, "path").and_then(as_str) {
            hashcat.path = Some(path.to_string());
        }
        if let Some(args) = non_empty(table, "args").and_then(as_str) {
            hashcat.args = Some(args.to_string());
        }
        apply_wordlist_settings(
            table,
            &mut hashcat.wordlists,
            &mut hashcat.default_passwords,
            &mut hashcat.ap_ssid_passwords,
            &mut hashcat.probed_ssid_passwords,
        );
    }
    config.hashcat = hashcat;

    let mut hashtopolis = HashtopolisSettings::default();
    let legacy_ht: BTreeMap<String, TomlValue> = top
        .iter()
        .filter_map(|(key, value)| {
            key.strip_prefix("hashtopolis_").map(|name| (name.to_string(), value.clone()))
        })
        .collect();
    let mut apply_ht = |table: &BTreeMap<String, TomlValue>| {
        if let Some(url) = non_empty(table, "url").and_then(as_str) {
            hashtopolis.url = Some(url.to_string());
        }
        if let Some(key) = non_empty(table, "access_key").and_then(as_str) {
            hashtopolis.access_key = Some(key.to_string());
        }
        if let Some(id) = non_empty(table, "wordlist_id").and_then(as_i64) {
            hashtopolis.wordlist_id = Some(id);
        }
        if let Some(name) = non_empty(table, "wordlist_name").and_then(as_str) {
            hashtopolis.wordlist_name = Some(name.to_string());
        }
        if let Some(id) = non_empty(table, "access_group_id").and_then(as_i64) {
            hashtopolis.access_group_id = Some(id);
        }
        if let Some(name) = non_empty(table, "access_group_name").and_then(as_str) {
            hashtopolis.access_group_name = Some(name.to_string());
        }
    };
    apply_ht(&legacy_ht);
    if let Some(table) = doc.get("hashtopolis") {
        apply_ht(table);
    }
    config.hashtopolis = hashtopolis;
    Ok(config)
}
