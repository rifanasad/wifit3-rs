#![allow(dead_code)]
//! Minimal TOML emitter/parser for [`super::settings_config::Config`].
//!
//! Matches `Config.save()` byte-for-byte for the fields the UI edits and reads
//! the subset of TOML that file can contain (plus legacy keys). Unknown tables
//! and keys are ignored on load (typed difference: no full TOML 1.0 parser).

use std::collections::BTreeMap;

use wifit3_types::ToolName;

use super::settings_config::{Config, HashcatSettings, HashtopolisSettings};

#[derive(Debug, Clone, PartialEq)]
pub enum TomlValue {
    Str(String),
    Bool(bool),
    Int(i64),
    Float(f64),
    Array(Vec<TomlValue>),
}

pub fn fmt_string(value: &str) -> String {
    if !value.contains('\'') && !value.contains('\n') {
        format!("'{value}'")
    } else {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn fmt_float(value: f64) -> String {
    if value.fract() == 0.0 && value.is_finite() {
        format!("{value:.1}")
    } else {
        format!("{value}")
    }
}

pub fn fmt_value(value: &TomlValue) -> String {
    match value {
        TomlValue::Str(text) => fmt_string(text),
        TomlValue::Bool(true) => "true".to_string(),
        TomlValue::Bool(false) => "false".to_string(),
        TomlValue::Int(number) => number.to_string(),
        TomlValue::Float(number) => fmt_float(*number),
        TomlValue::Array(items) => {
            let parts: Vec<String> = items.iter().map(fmt_value).collect();
            format!("[{}]", parts.join(", "))
        }
    }
}

fn array_str(items: &[String]) -> TomlValue {
    TomlValue::Array(items.iter().cloned().map(TomlValue::Str).collect())
}

fn push_opt_string(out: &mut String, key: &str, value: &Option<String>) {
    if let Some(text) = value {
        if !text.is_empty() {
            out.push_str(&format!("{key} = {}\n", fmt_string(text)));
        }
    }
}

fn push_opt_int(out: &mut String, key: &str, value: Option<i64>) {
    if let Some(number) = value {
        out.push_str(&format!("{key} = {number}\n"));
    }
}

fn push_bool(out: &mut String, key: &str, value: bool) {
    out.push_str(&format!("{key} = {}\n", if value { "true" } else { "false" }));
}

fn wordlist_table(name: &str, wordlists: &[String], defaults: (bool, bool, bool)) -> String {
    let mut body = String::new();
    if !wordlists.is_empty() {
        body.push_str(&format!("wordlists = {}\n", fmt_value(&array_str(wordlists))));
    }
    push_bool(&mut body, "default_passwords", defaults.0);
    push_bool(&mut body, "ap_ssid_passwords", defaults.1);
    push_bool(&mut body, "probed_ssid_passwords", defaults.2);
    format!("\n[{name}]\n{body}")
}

pub fn emit(config: &Config) -> String {
    let mut text = String::new();
    text.push_str(&format!("captures_dir = {}\n", fmt_string(&config.captures_dir)));
    push_bool(&mut text, "save_pcap", config.save_pcap);
    push_bool(&mut text, "save_probed_ssids", config.save_probed_ssids);
    text.push_str(&format!("theme = {}\n", fmt_string(&config.theme)));
    text.push_str(&format!("log_level = {}\n", fmt_string(&config.log_level)));
    text.push_str(&format!("scanner_sort = {}\n", fmt_string(&config.scanner_sort)));
    push_bool(&mut text, "scanner_sort_reverse", config.scanner_sort_reverse);
    text.push_str(&format!("scanner_sort_delay = {}\n", fmt_float(config.scanner_sort_delay)));
    text.push_str(&format!(
        "silenced_bssids = {}\n",
        fmt_value(&array_str(&config.silenced_bssids))
    ));
    push_bool(&mut text, "hide_silenced", config.hide_silenced);
    push_bool(&mut text, "wps_auto_pbc", config.wps_auto_pbc);
    push_bool(&mut text, "wps_relentless", config.wps_relentless);
    text.push_str(&format!("wps_attempt_delay = {}\n", fmt_float(config.wps_attempt_delay)));
    text.push_str(&format!("wps_max_lock_wait = {}\n", fmt_float(config.wps_max_lock_wait)));
    push_bool(&mut text, "enable_dfs_channels", config.enable_dfs_channels);
    text.push_str(&format!("portal_dir = {}\n", fmt_string(&config.portal_dir)));
    text.push_str(&format!("portal_title = {}\n", fmt_string(&config.portal_title)));
    text.push_str(&format!("portal_message = {}\n", fmt_string(&config.portal_message)));
    text.push_str(&format!("portal_button_text = {}\n", fmt_string(&config.portal_button_text)));
    text.push_str(&format!("portal_redirect_url = {}\n", fmt_string(&config.portal_redirect_url)));
    text.push_str(&format!(
        "auto_crack = {}\n",
        fmt_string(config.auto_crack.map(|tool| tool.as_str()).unwrap_or(""))
    ));

    text.push_str(&wordlist_table(
        "cpu_crack",
        &config.cpu_crack.wordlists,
        (
            config.cpu_crack.default_passwords,
            config.cpu_crack.ap_ssid_passwords,
            config.cpu_crack.probed_ssid_passwords,
        ),
    ));

    let mut hashcat = String::new();
    push_opt_string(&mut hashcat, "path", &config.hashcat.path);
    push_opt_string(&mut hashcat, "args", &config.hashcat.args);
    if !config.hashcat.wordlists.is_empty() {
        hashcat.push_str(&format!(
            "wordlists = {}\n",
            fmt_value(&array_str(&config.hashcat.wordlists))
        ));
    }
    push_bool(&mut hashcat, "default_passwords", config.hashcat.default_passwords);
    push_bool(&mut hashcat, "ap_ssid_passwords", config.hashcat.ap_ssid_passwords);
    push_bool(&mut hashcat, "probed_ssid_passwords", config.hashcat.probed_ssid_passwords);
    text.push_str(&format!("\n[hashcat]\n{hashcat}"));

    let settings = &config.hashtopolis;
    let mut ht = String::new();
    push_opt_string(&mut ht, "url", &settings.url);
    push_opt_string(&mut ht, "access_key", &settings.access_key);
    push_opt_int(&mut ht, "wordlist_id", settings.wordlist_id);
    push_opt_string(&mut ht, "wordlist_name", &settings.wordlist_name);
    push_opt_int(&mut ht, "access_group_id", settings.access_group_id);
    push_opt_string(&mut ht, "access_group_name", &settings.access_group_name);
    if !ht.is_empty() {
        text.push_str(&format!("\n[hashtopolis]\n{ht}"));
    }

    if !config.decloaked_ssids.is_empty() {
        text.push_str("\n[decloak]\n");
        for (bssid, ssid) in &config.decloaked_ssids {
            text.push_str(&format!("{} = {}\n", fmt_string(bssid), fmt_string(ssid)));
        }
    }
    if let Some(nicknames) = &config.nicknames {
        text.push_str("\n[nicknames]\n");
        for (bssid, nickname) in nicknames {
            text.push_str(&format!("{} = {}\n", fmt_string(bssid), fmt_string(nickname)));
        }
    }
    text
}

fn parse_string(value: &str) -> Result<String, String> {
    if let Some(inner) = value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
        return Ok(inner.to_string());
    }
    if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    Err(format!("invalid string: {value}"))
}

fn split_array(inner: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote == Some('"') {
            current.push(ch);
            escaped = true;
            continue;
        }
        if let Some(active) = quote {
            current.push(ch);
            if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                current.push(ch);
            }
            ',' => {
                items.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        items.push(current.trim().to_string());
    }
    items
}

fn parse_value(raw: &str) -> Result<TomlValue, String> {
    let value = raw.trim();
    if value == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if value == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if value.starts_with('\'') || value.starts_with('"') {
        return parse_string(value).map(TomlValue::Str);
    }
    if let Some(inner) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        let mut items = Vec::new();
        for item in split_array(inner) {
            items.push(parse_value(&item)?);
        }
        return Ok(TomlValue::Array(items));
    }
    if value.contains('.') || value.contains('e') || value.contains('E') {
        if let Ok(number) = value.parse::<f64>() {
            return Ok(TomlValue::Float(number));
        }
    }
    if let Ok(number) = value.parse::<i64>() {
        return Ok(TomlValue::Int(number));
    }
    Err(format!("invalid value: {value}"))
}

type Document = BTreeMap<String, BTreeMap<String, TomlValue>>;

fn parse_document(text: &str) -> Result<Document, String> {
    let mut doc: Document = BTreeMap::new();
    let mut section = String::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            doc.entry(section.clone()).or_default();
            continue;
        }
        let Some((key, raw)) = line.split_once('=') else {
            return Err(format!("line {}: expected key = value", index + 1));
        };
        let key = key.trim().trim_matches('"').trim_matches('\'').to_string();
        let value = parse_value(raw.trim()).map_err(|err| format!("line {}: {err}", index + 1))?;
        doc.entry(section.clone()).or_default().insert(key, value);
    }
    Ok(doc)
}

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
