use super::*;

use crate::screens::settings_config::Config;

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
