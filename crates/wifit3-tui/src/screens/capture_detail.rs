//! Headless Vault capture detail view (`vault/item.py`, `key_row.py`,
//! `handshakes.py`, `hashlines.py`, `sae_commits.py`).
//!
//! Tracks expansion, ticked hashlines, highlighted rows, copy/delete intents
//! and tool-launch requests. Clipboard, crypto and job submission are caller
//! seams; rich markup is rendered as plain text with semantic companions.

use std::collections::{BTreeMap, BTreeSet};

use wifit3_types::{CaptureType, ToolName};

use super::detail_format::{
    COLLAPSE_LABEL, COLLAPSE_TOOLTIP, DWPA_LABEL, DWPA_TOOLTIP, EXPAND_LABEL, EXPAND_TOOLTIP,
    SHOW_AP_LABEL, SHOW_AP_TOOLTIP, STATUS_ADD_KEY, STATUS_KEYS, STATUS_NONE_YET,
    STATUS_UNCRACKED_HANDSHAKES, STATUS_UNCRACKED_HASHES, exhausted_count_text, handshake_prompt,
    hashline_groups, hashline_prompt, hashline_tooltip, key_badge, key_details, key_summary_text,
    key_text, live_verification_text, pwe_tooltip, sae_prompt,
};
use super::vault_models::date::{date_text_at, epoch_sort_key};
use super::vault_models::{
    ApState, DatedHashline, HandshakeRow, Key, KeyId, PasswordStatus, SaeCommitRow,
};

pub const EMPTY_DETAIL_TEXT: &str = "Select an AP to view its captures";
pub const VAULT_DETAIL_TITLE: &str = "Vault Detail";
const HIDDEN_SSID: &str = "‹hidden›";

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

pub fn current_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

impl CaptureDetailView {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_now(&mut self, now: i64) {
        self.now = now;
    }

    pub fn set_tall_wide(&mut self, tall_wide: bool) {
        self.tall_wide = tall_wide;
    }

    pub fn set_show_ap_context(&mut self, in_array: bool, active_campaign: Option<&str>) {
        self.in_array = in_array;
        self.active_campaign = active_campaign.map(str::to_string);
    }

    pub fn load(
        &mut self,
        bssid: &str,
        ssid: Option<&str>,
        state: Option<ApState>,
        handshakes: Vec<HandshakeRow>,
    ) {
        let same_ap = bssid == self.bssid;
        let same_state = state == self.state && handshakes == self.handshakes;
        if !same_ap {
            self.expanded_by_user.clear();
        }
        self.bssid = bssid.to_string();
        self.ssid = ssid.map(str::to_string);
        self.state = state;
        self.handshakes = handshakes;
        if same_ap && same_state {
            return;
        }
        self.unticked.clear();
        self.highlighted_group = None;
        self.highlighted_handshake = None;
        self.highlighted_sae = None;
        self.show_ap_pressed = None;
        self.pending_delete = None;
        self.pending_launch = None;
        self.dwpa_request = None;
    }

    pub fn state(&self) -> Option<&ApState> {
        self.state.as_ref()
    }

    pub fn bssid(&self) -> &str {
        &self.bssid
    }

    pub fn title(&self) -> String {
        match &self.state {
            Some(state) => {
                format!(" {} ({}) ", self.ssid.as_deref().unwrap_or(HIDDEN_SSID), state.bssid)
            }
            None => VAULT_DETAIL_TITLE.to_string(),
        }
    }

    pub fn empty_text(&self) -> &'static str {
        EMPTY_DETAIL_TEXT
    }

    pub fn history_expanded(&self, key: &Key) -> bool {
        self.expanded_by_user.get(&key.id()).copied().unwrap_or(self.tall_wide)
    }

    pub fn toggle_key(&mut self, key_id: &KeyId) {
        let expanded = self.expanded_by_user.get(key_id).copied().unwrap_or(self.tall_wide);
        self.expanded_by_user.insert(key_id.clone(), !expanded);
    }

    pub fn set_key_expanded(&mut self, key_id: KeyId, expanded: bool) {
        self.expanded_by_user.insert(key_id, expanded);
    }

    fn show_columns(&self) -> (bool, bool) {
        let Some(state) = &self.state else {
            return (false, false);
        };
        let clients: BTreeSet<&str> = state.hashlines.iter().map(|h| h.mac_sta.as_str()).collect();
        (clients.len() > 1, state.ssids.len() > 1)
    }

    pub fn ssid_lines(&self) -> Vec<SsidLine> {
        let Some(state) = &self.state else {
            return Vec::new();
        };
        if state.ssids.len() <= 1 {
            let ssid = state
                .ssids
                .first()
                .map(|history| history.displayed_ssid())
                .unwrap_or_else(|| HIDDEN_SSID.to_string());
            return vec![SsidLine { section: "SSID".to_string(), ssid, dates: None }];
        }
        state
            .ssids
            .iter()
            .enumerate()
            .map(|(index, history)| {
                let first = date_text_at(history.first_seen, self.now);
                let last = date_text_at(history.last_seen, self.now);
                let dates = if first == last { first } else { format!("{first} → {last}") };
                SsidLine {
                    section: if index == 0 { "SSID".to_string() } else { String::new() },
                    ssid: history.displayed_ssid(),
                    dates: Some(dates),
                }
            })
            .collect()
    }

    pub fn status_badge(&self) -> Option<StatusBadge> {
        let state = self.state.as_ref()?;
        let status = state.status;
        let chip_text = state
            .status_key
            .as_ref()
            .map(|key| format!("{}: {}", key_badge(key.kind), key_text(key)));
        let chip_style = state.status_key.as_ref().map(|_| status.chip_style());
        let text = match &chip_text {
            Some(chip) => format!("{chip} {}", status.value()),
            None => status.value().to_string(),
        };
        Some(StatusBadge { status, chip_text, chip_style, text })
    }

    pub fn status_text(&self) -> String {
        self.status_badge().map(|badge| badge.text).unwrap_or_default()
    }

    pub fn key_rows(&self) -> Vec<KeyRowView> {
        let Some(state) = &self.state else {
            return Vec::new();
        };
        let total = state.hashlines.len();
        state
            .keys
            .iter()
            .map(|key| {
                let key_id = key.id();
                let status = state.key_statuses.get(&key_id).copied().unwrap_or_default();
                let expanded = self.history_expanded(key);
                let has_history =
                    !key.live_verifications.is_empty() || !key.hashline_ids.is_empty();
                KeyRowView {
                    key_id,
                    kind: key.kind,
                    badge: key_badge(key.kind),
                    status,
                    expanded,
                    has_history,
                    toggle_label: if expanded { COLLAPSE_LABEL } else { EXPAND_LABEL },
                    toggle_tooltip: if expanded { COLLAPSE_TOOLTIP } else { EXPAND_TOOLTIP },
                    summary: key_summary_text(key, status, total),
                    tooltip: key_details(key, status, total),
                    key_text: key_text(key),
                    history: if expanded { self.history_rows(key) } else { Vec::new() },
                }
            })
            .collect()
    }

    fn history_rows(&self, key: &Key) -> Vec<String> {
        let state = match &self.state {
            Some(state) => state,
            None => return Vec::new(),
        };
        let (show_client, show_ssid) = self.show_columns();
        let mut rows: Vec<(Option<i64>, String)> = key
            .live_verifications
            .iter()
            .map(|verification| {
                (
                    Some(verification.at),
                    live_verification_text(
                        verification.at,
                        verification.correct,
                        self.now,
                        show_client,
                    ),
                )
            })
            .collect();
        let matched: Vec<DatedHashline> = state
            .hashlines
            .iter()
            .filter(|hashline| key.hashline_ids.contains(&hashline.id))
            .cloned()
            .collect();
        for group in hashline_groups(&matched) {
            let text = hashline_prompt(&group, self.now, show_client, show_ssid, "", 0);
            rows.push((group[0].first_captured(), text));
        }
        rows.sort_by_key(|row| std::cmp::Reverse(epoch_sort_key(row.0)));
        rows.into_iter().map(|(_, text)| text).collect()
    }

    pub fn copy_key(&mut self, key_id: &KeyId) -> Option<(String, String)> {
        let key = self.state.as_ref()?.keys.iter().find(|key| &key.id() == key_id)?;
        let text = if key.kind == CaptureType::WpsPin && key.value.is_empty() {
            self.clipboard = Some(String::new());
            self.last_notification = Some("PIN is empty".to_string());
            (String::new(), "PIN is empty".to_string())
        } else {
            let text = key_text(key);
            self.clipboard = Some(text.clone());
            self.last_notification = Some("Copied to clipboard".to_string());
            (text, "Copied to clipboard".to_string())
        };
        Some(text)
    }

    pub fn clipboard(&self) -> Option<&str> {
        self.clipboard.as_deref()
    }

    pub fn last_notification(&self) -> Option<&str> {
        self.last_notification.as_deref()
    }

    pub fn delete_key(&mut self, key_id: &KeyId) -> Option<Key> {
        let key = self.state.as_ref()?.keys.iter().find(|key| &key.id() == key_id)?.clone();
        self.pending_delete = Some(key.clone());
        Some(key)
    }

    pub fn pending_delete(&self) -> Option<&Key> {
        self.pending_delete.as_ref()
    }

    pub fn hashline_rows(&self) -> Vec<HashlineRowView> {
        let Some(state) = &self.state else {
            return Vec::new();
        };
        let (show_client, show_ssid) = self.show_columns();
        let groups = hashline_groups(&state.uncracked);
        let ticked: Vec<bool> = groups
            .iter()
            .map(|group| !group.iter().all(|hashline| self.unticked.contains(&hashline.id)))
            .collect();
        let counts: Vec<String> = groups
            .iter()
            .map(|group| exhausted_count_text(group, &state.exhausted_wordlists))
            .collect();
        let width = counts.iter().map(|text| text.chars().count()).max().unwrap_or(0);
        groups
            .iter()
            .zip(ticked.iter())
            .zip(counts.iter())
            .enumerate()
            .map(|(index, ((group, &is_ticked), count))| {
                let mut tooltip = hashline_tooltip(group, group[0].authorized).to_string();
                let names = exhausted_names(group, &state.exhausted_wordlists);
                if !names.is_empty() {
                    let plural = if names.len() == 1 { "wordlist" } else { "wordlists" };
                    tooltip.push_str(&format!(
                        "\n\nExhausted {} {plural}:\n{}",
                        names.len(),
                        names.iter().map(|name| format!("- {name}")).collect::<Vec<_>>().join("\n")
                    ));
                }
                HashlineRowView {
                    group_index: index,
                    text: hashline_prompt(group, self.now, show_client, show_ssid, count, width),
                    tooltip,
                    ticked: is_ticked,
                    ids: group.iter().map(|hashline| hashline.id.clone()).collect(),
                }
            })
            .collect()
    }

    pub fn selected_hashlines(&self) -> Vec<DatedHashline> {
        let Some(state) = &self.state else {
            return Vec::new();
        };
        hashline_groups(&state.uncracked)
            .into_iter()
            .filter(|group| !group.iter().all(|hashline| self.unticked.contains(&hashline.id)))
            .flatten()
            .collect()
    }

    pub fn selected_count_text(&self) -> String {
        let count = self.selected_hashlines().len();
        format!("{count} hashline{} selected", if count == 1 { "" } else { "s" })
    }

    pub fn toggle_hashline_group(&mut self, group_index: usize) {
        let Some(state) = &self.state else {
            return;
        };
        let groups = hashline_groups(&state.uncracked);
        let Some(group) = groups.get(group_index) else {
            return;
        };
        let ids: BTreeSet<String> = group.iter().map(|hashline| hashline.id.clone()).collect();
        if ids.iter().all(|id| self.unticked.contains(id)) {
            for id in &ids {
                self.unticked.remove(id);
            }
        } else {
            for id in &ids {
                self.unticked.insert(id.clone());
            }
        }
    }

    pub fn set_unticked(&mut self, ids: impl IntoIterator<Item = String>) {
        self.unticked = ids.into_iter().collect();
    }

    pub fn highlighted_group(&self) -> Option<usize> {
        self.highlighted_group
    }

    pub fn set_highlighted_group(&mut self, index: Option<usize>) {
        self.highlighted_group = index;
    }

    pub fn handshake_views(&self) -> Vec<HandshakeView> {
        let (total, uncracked) = self.uncracked_handshakes();
        let (show_ssid, show_client) = self.handshake_columns();
        let label_width =
            uncracked.iter().map(|h| h.messages_label.chars().count()).max().unwrap_or(0);
        let _ = total;
        uncracked
            .into_iter()
            .map(|handshake| HandshakeView {
                text: handshake_prompt(&handshake, self.now, show_client, show_ssid, label_width),
                tooltip: super::detail_format::verdict_tooltip(handshake.authorized),
                authorized: handshake.authorized,
            })
            .collect()
    }

    fn uncracked_handshakes(&self) -> (usize, Vec<HandshakeRow>) {
        let psks: Vec<&str> = self
            .state
            .as_ref()
            .map(|state| {
                state
                    .keys
                    .iter()
                    .filter(|key| key.kind == CaptureType::WpaPsk)
                    .map(|key| key.value.as_str())
                    .collect()
            })
            .unwrap_or_default();
        let uncracked = self
            .handshakes
            .iter()
            .filter(|handshake| !psks.iter().any(|psk| handshake.matches_psk(psk)))
            .cloned()
            .collect();
        (self.handshakes.len(), uncracked)
    }

    fn handshake_columns(&self) -> (bool, bool) {
        let clients: BTreeSet<&str> =
            self.handshakes.iter().map(|h| h.client_mac.as_str()).collect();
        let ssids = self.state.as_ref().map(|state| state.ssids.len()).unwrap_or(0);
        (ssids > 1, clients.len() > 1)
    }

    pub fn handshake_counts(&self) -> (usize, usize) {
        let (total, uncracked) = self.uncracked_handshakes();
        (uncracked.len(), total)
    }

    pub fn has_uncracked_handshakes(&self) -> bool {
        self.handshake_counts().0 > 0
    }

    pub fn sae_views(&self) -> Vec<SaeView> {
        let Some(state) = &self.state else {
            return Vec::new();
        };
        let clients: BTreeSet<&str> =
            state.sae_commits.iter().map(|commit| commit.client_mac.as_str()).collect();
        let show_client = clients.len() > 1;
        state
            .sae_commits
            .iter()
            .map(|commit| {
                let count = exhausted_count_text_for_commit(commit, &state.exhausted_wordlists);
                let width = if count.is_empty() { 0 } else { count.chars().count() };
                SaeView {
                    text: sae_prompt(commit, self.now, show_client, &count, width),
                    tooltip: pwe_tooltip(commit),
                    pwe: super::detail_format::pwe_column(commit).0,
                }
            })
            .collect()
    }

    pub fn no_crackable(&self) -> Option<String> {
        let state = self.state.as_ref()?;
        let files = &state.handshake_and_pmkid_files;
        if files.is_empty() || !state.hashlines.is_empty() || !self.handshakes.is_empty() {
            return None;
        }
        let count = files.len();
        let date = date_text_at(Some(files[0].timestamp.get() as i64), self.now);
        Some(format!(
            "{count} capture{}, none crackable ({date})",
            if count == 1 { "" } else { "s" }
        ))
    }

    pub fn cracker_buttons(&self) -> Vec<CrackerButton> {
        let state = self.state.as_ref();
        let visible = state.is_some_and(|state| {
            state.hashline_capture.is_some()
                && state.uncracked.iter().any(|hashline| !hashline.raw.is_empty())
        });
        let disabled = self.selected_hashlines().is_empty();
        [
            (ToolName::CpuCrack, "CPU Crack"),
            (ToolName::Hashcat, "Hashcat"),
            (ToolName::Hashtopolis, "Hashtopolis"),
        ]
        .into_iter()
        .map(|(tool, label)| CrackerButton { tool, label, visible, disabled })
        .collect()
    }

    pub fn press_cracker(&mut self, tool: ToolName) -> Option<LaunchRequest> {
        let button = self.cracker_buttons().into_iter().find(|button| button.tool == tool)?;
        if !button.visible || button.disabled {
            return None;
        }
        let state = self.state.as_ref()?;
        let capture = state.hashline_capture.as_ref()?;
        let _ = capture;
        let request = LaunchRequest {
            tool,
            bssid: state.bssid.clone(),
            hashlines: self.selected_hashlines().iter().map(|h| h.raw.clone()).collect(),
        };
        self.pending_launch = Some(request.clone());
        Some(request)
    }

    pub fn pending_launch(&self) -> Option<&LaunchRequest> {
        self.pending_launch.as_ref()
    }

    pub fn highlighted_handshake(&self) -> Option<&HandshakeRow> {
        self.highlighted_handshake.and_then(|index| self.handshakes.get(index))
    }

    pub fn set_highlighted_handshake(&mut self, index: Option<usize>) {
        self.highlighted_handshake = index;
    }

    pub fn highlighted_sae(&self) -> Option<usize> {
        self.highlighted_sae
    }

    pub fn set_highlighted_sae(&mut self, index: Option<usize>) {
        self.highlighted_sae = index;
    }

    pub fn dwpa_button_label(&self) -> &'static str {
        DWPA_LABEL
    }

    pub fn dwpa_tooltip(&self) -> &'static str {
        DWPA_TOOLTIP
    }

    pub fn press_dwpa(&mut self) -> Option<HandshakeRow> {
        let handshake = self.highlighted_handshake()?.clone();
        self.dwpa_request = Some(handshake.clone());
        Some(handshake)
    }

    pub fn dwpa_request(&self) -> Option<&HandshakeRow> {
        self.dwpa_request.as_ref()
    }

    pub fn show_ap_label(&self) -> &'static str {
        SHOW_AP_LABEL
    }

    pub fn show_ap_available(&self) -> bool {
        self.state.is_some() && self.in_array
    }

    pub fn show_ap_tooltip(&self) -> String {
        match &self.active_campaign {
            Some(active) => format!("Disabled; {active} campaign is active"),
            None => SHOW_AP_TOOLTIP.to_string(),
        }
    }

    pub fn press_show_ap(&mut self) -> Option<String> {
        if !self.show_ap_available() || self.active_campaign.is_some() {
            return None;
        }
        let bssid = self.state.as_ref()?.bssid.clone();
        self.show_ap_pressed = Some(bssid.clone());
        Some(bssid)
    }

    pub fn show_ap_pressed(&self) -> Option<&str> {
        self.show_ap_pressed.as_deref()
    }

    pub fn press_add_key(&self) -> bool {
        self.state.is_some()
    }

    pub fn render_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let Some(state) = &self.state else {
            lines.push(EMPTY_DETAIL_TEXT.to_string());
            return lines;
        };
        lines.push(self.status_text());
        for line in self.ssid_lines() {
            let mut text = format!("{} {}", line.section, line.ssid);
            if let Some(dates) = line.dates {
                text = format!("{text} {dates}");
            }
            lines.push(text.trim().to_string());
        }
        lines.push(format!("{STATUS_KEYS} {STATUS_ADD_KEY}"));
        if state.keys.is_empty() {
            lines.push(STATUS_NONE_YET.to_string());
        }
        for row in self.key_rows() {
            lines.push(format!("{} {} {}", row.toggle_label, row.summary, "Copy Delete"));
            for history in &row.history {
                lines.push(format!("  {history}"));
            }
        }
        if let Some(none) = self.no_crackable() {
            lines.push(none);
        }
        if !state.uncracked.is_empty() {
            lines.push(format!(
                "{STATUS_UNCRACKED_HASHES} ({}/{} hashlines)",
                state.uncracked.len(),
                state.hashlines.len()
            ));
            for row in self.hashline_rows() {
                lines.push(format!("{} {}", if row.ticked { "[x]" } else { "[ ]" }, row.text));
            }
            lines.push(self.selected_count_text());
        }
        if self.has_uncracked_handshakes() {
            let (count, total) = self.handshake_counts();
            lines.push(format!("{STATUS_UNCRACKED_HANDSHAKES} ({count}/{total} captures)"));
            for view in self.handshake_views() {
                lines.push(view.text);
            }
            lines.push(DWPA_LABEL.to_string());
        }
        for view in self.sae_views() {
            lines.push(view.text);
        }
        lines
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
