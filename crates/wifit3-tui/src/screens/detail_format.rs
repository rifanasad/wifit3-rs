// Interim `#![allow(dead_code)]`: these items are not yet referenced by
// non-test code (batch 11.5 wires the vault models through the Vault
// workspace; tracked for the follow-up UI wiring lanes).
#![allow(dead_code)]
//! Plain-text row formatting for the Vault detail lists (`rows.py`, `key_row.py`,
//! `hashlines.py`, `handshakes.py`, `sae_commits.py`). Rich styles become
//! semantic strings returned beside the text.

use std::collections::BTreeMap;

use wifit3_types::{CaptureType, credential_name, displayable_ssid};

use super::vault_models::date::date_text_at;
use super::vault_models::{
    DatedHashline, ExhaustedWordlist, HandshakeRow, Key, KeyId, PasswordStatus, SaeCommitRow,
};

pub const AUTHORIZED_TOOLTIP: &str = "authorized: PMKID or M3/M4 (the AP accepted this password)";
pub const CHALLENGE_TOOLTIP: &str = "challenge: No M3/M4 (could be a wrong password)";
pub const CRACKABLE_TOOLTIP: &str = "Commit is crackable via wordlists";
pub const MAYBE_CRACKABLE_TOOLTIP: &str = "Commit may not be crackable\nClick check to check.";
pub const UNCRACKABLE_TOOLTIP: &str = "Commit is not crackable\nAP is not vulnerable to weak PRNG";
pub const EMPTY_PIN_LABEL: &str = "<empty>";
pub const EXPAND_LABEL: &str = "▶";
pub const COLLAPSE_LABEL: &str = "▼";
pub const EXPAND_TOOLTIP: &str = "Show captures and verifications";
pub const COLLAPSE_TOOLTIP: &str = "Hide captures and verifications";
pub const STATUS_ADD_KEY: &str = "Add key";
pub const STATUS_KEYS: &str = "KEYS";
pub const STATUS_NONE_YET: &str = "none yet";
pub const STATUS_UNCRACKED_HASHES: &str = "UNCRACKED HASHES";
pub const STATUS_UNCRACKED_HANDSHAKES: &str = "UNCRACKED HANDSHAKES";
pub const DWPA_LABEL: &str = "DWPA";
pub const DWPA_TOOLTIP: &str = "Not implemented yet; work in progress";
pub const SHOW_AP_LABEL: &str = "Show AP";
pub const SHOW_AP_TOOLTIP: &str = "Focus this AP";

pub fn ljust(text: &str, width: usize) -> String {
    if text.chars().count() >= width {
        text.to_string()
    } else {
        format!("{text}{}", " ".repeat(width - text.chars().count()))
    }
}

pub fn verdict_column(authorized: bool) -> (&'static str, &'static str) {
    if authorized { ("authorized", "$text-success") } else { ("challenge", "$text-warning") }
}

pub fn verdict_tooltip(authorized: bool) -> &'static str {
    if authorized { AUTHORIZED_TOOLTIP } else { CHALLENGE_TOOLTIP }
}

pub fn row_content(
    epoch: Option<i64>,
    now: i64,
    pair: &str,
    client: &str,
    verdict: (&str, &str),
    show_client: bool,
    trailing: &[(&str, &str)],
) -> String {
    let mut columns = vec![
        (ljust(&date_text_at(epoch, now), 12), "$foreground-muted".to_string()),
        (ljust(pair, 5), String::new()),
    ];
    if show_client {
        columns.push((ljust(client, 6), "$text-secondary".to_string()));
    }
    columns.push((ljust(verdict.0, 10), verdict.1.to_string()));
    columns.extend(trailing.iter().map(|(text, style)| (text.to_string(), style.to_string())));
    columns.into_iter().map(|(text, _)| text).collect::<Vec<_>>().join(" ")
}

pub fn wep_key_ascii(key_hex: &str) -> Option<String> {
    let bytes = hex_bytes(key_hex)?;
    if bytes.is_empty() || !bytes.iter().all(|byte| (0x20..0x7f).contains(byte)) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            Some(((hi << 4) | lo) as u8)
        })
        .collect()
}

pub fn key_text(key: &Key) -> String {
    match key.kind {
        CaptureType::Wep => wep_key_ascii(&key.value).unwrap_or_else(|| key.value.clone()),
        CaptureType::WpsPin if key.value.is_empty() => EMPTY_PIN_LABEL.to_string(),
        _ => key.value.clone(),
    }
}

pub fn key_badge(kind: CaptureType) -> &'static str {
    match kind {
        CaptureType::WpaPsk => "PSK",
        CaptureType::WpsPin => "WPS",
        CaptureType::Wep => "WEP",
        _ => "KEY",
    }
}

pub fn key_description(key: &Key) -> String {
    format!("{} {}", credential_name(key.kind).unwrap_or("KEY"), key_text(key))
}

pub fn key_status_reason(key: &Key, status: PasswordStatus) -> &'static str {
    match status {
        PasswordStatus::Current => "verified",
        PasswordStatus::Stale => "stale",
        PasswordStatus::NotVerified if !key.manual_capture_names.is_empty() => "added, unverified",
        _ => "not verified yet",
    }
}

pub fn key_details(key: &Key, status: PasswordStatus, total_hashlines: usize) -> String {
    let mut details: Vec<String> = Vec::new();
    if key.kind == CaptureType::WpaPsk && total_hashlines > 0 {
        details.push(format!("{}/{} hashlines", key.hashline_ids.len(), total_hashlines));
    }
    details.push(key_status_reason(key, status).to_string());
    details.join(", ")
}

pub fn key_summary_text(key: &Key, status: PasswordStatus, total_hashlines: usize) -> String {
    let badge = ljust(key_badge(key.kind), 3);
    let details = key_details(key, status, total_hashlines);
    format!("{badge} {} ({details})", key_text(key))
}

pub fn live_verification_text(at: i64, correct: bool, now: i64, show_client: bool) -> String {
    let verdict =
        if correct { ("verified live", "$text-success") } else { ("rejected live", "$text-error") };
    row_content(Some(at), now, "", "", verdict, show_client, &[])
}

type HashlineGroupKey = (Option<i64>, String, String, Vec<u8>, bool);

pub fn hashline_groups(hashlines: &[DatedHashline]) -> Vec<Vec<DatedHashline>> {
    let mut groups: Vec<Vec<DatedHashline>> = Vec::new();
    let mut last_key: Option<HashlineGroupKey> = None;
    for hashline in hashlines {
        let key = (
            hashline.first_captured().map(|epoch| epoch.div_euclid(60)),
            hashline.pair_label.clone(),
            hashline.mac_sta.clone(),
            hashline.essid.clone(),
            hashline.authorized,
        );
        if last_key.as_ref() == Some(&key) {
            if let Some(group) = groups.last_mut() {
                group.push(hashline.clone());
            }
        } else {
            groups.push(vec![hashline.clone()]);
            last_key = Some(key);
        }
    }
    groups
}

fn wordlists_text(count: usize) -> String {
    format!("{count} wordlist{}", if count == 1 { "" } else { "s" })
}

pub fn exhausted_count_text(
    group: &[DatedHashline],
    exhausted: &BTreeMap<String, Vec<ExhaustedWordlist>>,
) -> String {
    let per_line: Vec<std::collections::BTreeSet<String>> = group
        .iter()
        .map(|hashline| {
            exhausted
                .get(&hashline.id)
                .map(|items| items.iter().map(|item| item.identity.clone()).collect())
                .unwrap_or_default()
        })
        .collect();
    let on_any: std::collections::BTreeSet<String> =
        per_line.iter().flat_map(|set| set.iter().cloned()).collect();
    if on_any.is_empty() {
        return String::new();
    }
    let all_lines =
        per_line.iter().fold(on_any.clone(), |acc, set| acc.intersection(set).cloned().collect());
    let on_some = on_any.len().saturating_sub(all_lines.len());
    format!(
        "{} exhausted{}",
        wordlists_text(on_any.len()),
        if on_some > 0 { format!(" ({on_some} on some lines)") } else { String::new() }
    )
}

pub fn hashline_prompt(
    group: &[DatedHashline],
    now: i64,
    show_client: bool,
    show_ssid: bool,
    exhausted_count: &str,
    exhausted_width: usize,
) -> String {
    let first = &group[0];
    let verdict = verdict_column(first.authorized);
    let mut trailing: Vec<(String, String)> = vec![(
        ljust(&if group.len() > 1 { format!("×{}", group.len()) } else { String::new() }, 3),
        "$foreground-muted".to_string(),
    )];
    if exhausted_width > 0 {
        trailing.push((ljust(exhausted_count, exhausted_width), "italic $text-accent".to_string()));
    }
    if show_ssid {
        trailing.push((displayable_ssid(&first.essid), String::new()));
    }
    let trailing_refs: Vec<(&str, &str)> =
        trailing.iter().map(|(text, style)| (text.as_str(), style.as_str())).collect();
    row_content(
        first.first_captured(),
        now,
        &first.pair_label,
        &first.client_text(),
        verdict,
        show_client,
        &trailing_refs,
    )
}

pub fn hashline_tooltip(_group: &[DatedHashline], authorized: bool) -> String {
    verdict_tooltip(authorized).to_string()
}

pub fn handshake_prompt(
    handshake: &HandshakeRow,
    now: i64,
    show_client: bool,
    show_ssid: bool,
    label_width: usize,
) -> String {
    let mut trailing: Vec<(String, String)> = Vec::new();
    if show_ssid {
        let ssid = match &handshake.hashline_essid {
            Some(bytes) => displayable_ssid(bytes),
            None => handshake.ssid.clone(),
        };
        trailing.push((ssid, String::new()));
    }
    let trailing_refs: Vec<(&str, &str)> =
        trailing.iter().map(|(text, style)| (text.as_str(), style.as_str())).collect();
    let client = format!("…{}", last_five(&handshake.client_mac));
    row_content(
        Some(handshake.first_seen),
        now,
        &ljust(&handshake.messages_label, label_width),
        &client,
        verdict_column(handshake.authorized),
        show_client,
        &trailing_refs,
    )
}

pub fn last_five(mac: &str) -> String {
    let chars: Vec<char> = mac.chars().collect();
    let start = chars.len().saturating_sub(5);
    chars[start..].iter().collect()
}

pub fn pwe_column(commit: &SaeCommitRow) -> (&'static str, &'static str) {
    if commit.has_target {
        ("crackable", "$text-success")
    } else if commit.state_search_failed {
        ("uncrackable", "$text-error")
    } else {
        ("maybe crackable?", "$text-warning")
    }
}

pub fn pwe_tooltip(commit: &SaeCommitRow) -> &'static str {
    if commit.has_target {
        CRACKABLE_TOOLTIP
    } else if commit.state_search_failed {
        UNCRACKABLE_TOOLTIP
    } else {
        MAYBE_CRACKABLE_TOOLTIP
    }
}

pub fn sae_prompt(
    commit: &SaeCommitRow,
    now: i64,
    show_client: bool,
    exhausted_count: &str,
    exhausted_width: usize,
) -> String {
    let mut trailing: Vec<(String, String)> = Vec::new();
    if exhausted_width > 0 {
        trailing.push((ljust(exhausted_count, exhausted_width), "italic $text-accent".to_string()));
    }
    let trailing_refs: Vec<(&str, &str)> =
        trailing.iter().map(|(text, style)| (text.as_str(), style.as_str())).collect();
    row_content(
        Some(commit.timestamp),
        now,
        commit.method.label(),
        &format!("…{}", last_five(&commit.client_mac)),
        pwe_column(commit),
        show_client,
        &trailing_refs,
    )
}

pub fn key_id(key: &Key) -> KeyId {
    key.id()
}

#[cfg(test)]
#[path = "detail_format_tests.rs"]
mod tests;
