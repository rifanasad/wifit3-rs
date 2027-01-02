//! Headless Vault capture detail view (`vault/item.py`, `key_row.py`,
//! `handshakes.py`, `hashlines.py`, `sae_commits.py`).
//!
//! Tracks expansion, ticked hashlines, highlighted rows, copy/delete intents
//! and tool-launch requests. Clipboard, crypto and job submission are caller
//! seams; rich markup is rendered as plain text with semantic companions.
pub use super::detail_format::{
    COLLAPSE_LABEL, COLLAPSE_TOOLTIP, DWPA_LABEL, DWPA_TOOLTIP, EXPAND_LABEL, EXPAND_TOOLTIP,
    SHOW_AP_LABEL, SHOW_AP_TOOLTIP, STATUS_ADD_KEY, STATUS_KEYS, STATUS_NONE_YET,
    STATUS_UNCRACKED_HANDSHAKES, STATUS_UNCRACKED_HASHES, exhausted_count_text, handshake_prompt,
    hashline_groups, hashline_prompt, hashline_tooltip, key_badge, key_details, key_summary_text,
    key_text, live_verification_text, pwe_column, pwe_tooltip, sae_prompt, verdict_tooltip,
};
pub use super::vault_models::date::{date_text_at, epoch_sort_key};
pub use super::vault_models::{
    ApState, DatedHashline, HandshakeRow, Key, KeyId, PasswordStatus, SaeCommitRow,
};
pub use std::collections::{BTreeMap, BTreeSet};
pub use wifit3_types::{CaptureType, ToolName};

mod handshakes;
mod launch;
mod models;
mod rows;
mod state;

pub use models::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureDetailView {
    bssid: String,
    ssid: Option<String>,
    state: Option<ApState>,
    handshakes: Vec<HandshakeRow>,
    expanded_by_user: BTreeMap<KeyId, bool>,
    tall_wide: bool,
    unticked: BTreeSet<String>,
    highlighted_group: Option<usize>,
    highlighted_handshake: Option<usize>,
    highlighted_sae: Option<usize>,
    in_array: bool,
    active_campaign: Option<String>,
    now: i64,
    clipboard: Option<String>,
    last_notification: Option<String>,
    pending_delete: Option<Key>,
    pending_launch: Option<LaunchRequest>,
    dwpa_request: Option<HandshakeRow>,
    show_ap_pressed: Option<String>,
}

impl Default for CaptureDetailView {
    fn default() -> Self {
        Self {
            bssid: String::new(),
            ssid: None,
            state: None,
            handshakes: Vec::new(),
            expanded_by_user: BTreeMap::new(),
            tall_wide: false,
            unticked: BTreeSet::new(),
            highlighted_group: None,
            highlighted_handshake: None,
            highlighted_sae: None,
            in_array: false,
            active_campaign: None,
            now: current_epoch(),
            clipboard: None,
            last_notification: None,
            pending_delete: None,
            pending_launch: None,
            dwpa_request: None,
            show_ap_pressed: None,
        }
    }
}

fn exhausted_names(
    group: &[DatedHashline],
    exhausted: &BTreeMap<String, Vec<super::vault_models::ExhaustedWordlist>>,
) -> Vec<String> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    for hashline in group {
        if let Some(items) = exhausted.get(&hashline.id) {
            for item in items {
                let name = item.names.join(" / ");
                names.insert(if name.is_empty() { "unnamed wordlist".to_string() } else { name });
            }
        }
    }
    names.into_iter().collect()
}

fn exhausted_count_text_for_commit(
    commit: &SaeCommitRow,
    exhausted: &BTreeMap<String, Vec<super::vault_models::ExhaustedWordlist>>,
) -> String {
    let Some(items) = exhausted.get(&commit.capture_id) else {
        return String::new();
    };
    if items.is_empty() {
        return String::new();
    }
    format!("{} wordlists exhausted", items.len())
}

#[cfg(test)]
#[path = "capture_detail_tests.rs"]
mod tests;
