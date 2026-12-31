#![allow(dead_code)]
//! Headless Vault table: AP grouping, tabs, filtering, badges and row text.
//!
//! Mirrors `ui/screens/vault/table.py`. Rich markup is replaced by plain text
//! plus the semantic [`VaultBadges`] flags; filtering folds case only (baseline
//! also normalizes width and accents) — documented typed differences.

use std::collections::{BTreeMap, BTreeSet};

use wifit3_types::{Bssid, PersistedCapture, displayable_ssid};

use super::table_rows::{
    ApGroup, HIDDEN_SSID, VaultBadges, VaultTableRow, capture_name, has_psk, has_wep_key,
    has_wps_pin, tab_matches,
};
use super::vault_data::{VaultTab, matches_filter};

pub const VAULT_TITLE_PREFIX: &str = "VAULT";

#[derive(Debug, Clone, Default)]
pub struct TableComponents {
    aps: BTreeMap<String, ApGroup>,
    current_tab: VaultTab,
    filter_text: String,
    nicknames: BTreeMap<String, String>,
    stale: BTreeSet<String>,
    selected: Option<String>,
    selected_index: usize,
}

impl TableComponents {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_captures(&mut self, captures: Vec<PersistedCapture>) {
        let mut grouped: BTreeMap<String, ApGroup> = BTreeMap::new();
        for capture in captures {
            let key = capture.bssid.to_string();
            let group =
                grouped.entry(key).or_insert_with(|| ApGroup { ssid: None, captures: Vec::new() });
            if group.ssid.is_none() {
                group.ssid = capture.ssid.clone().filter(|ssid| !ssid.is_empty()).or_else(|| {
                    capture.ssid_bytes.as_ref().map(|bytes| displayable_ssid(bytes.as_bytes()))
                });
            }
            group.captures.push(capture);
        }
        self.aps = grouped;
        if !self.available_tabs().contains(&self.current_tab) {
            self.current_tab = VaultTab::All;
        }
        let shown = self.shown_bssids();
        if let Some(selected) = &self.selected {
            if !shown.contains(selected) {
                self.selected = None;
                self.selected_index = self.selected_index.min(shown.len().saturating_sub(1));
            }
        }
        if self.selected.is_none() && !shown.is_empty() {
            let index = self.selected_index.min(shown.len() - 1);
            self.selected = Some(shown[index].clone());
            self.selected_index = index;
        }
        if shown.is_empty() {
            self.selected_index = 0;
        }
    }

    pub fn set_nickname(&mut self, bssid: &str, nickname: Option<&str>) {
        let key = bssid.to_lowercase();
        match nickname.filter(|value| !value.is_empty()) {
            Some(nickname) => {
                self.nicknames.insert(key, nickname.to_string());
            }
            None => {
                self.nicknames.remove(&key);
            }
        }
    }

    pub fn set_stale(&mut self, bssid: &Bssid, stale: bool) {
        let key = bssid.to_string();
        if stale {
            self.stale.insert(key);
        } else {
            self.stale.remove(&key);
        }
    }

    pub fn set_filter_text(&mut self, query: &str) {
        let trimmed = query.trim();
        if trimmed == self.filter_text {
            return;
        }
        self.filter_text = trimmed.to_string();
        self.selected = None;
        self.selected_index = 0;
        self.select_first();
    }

    pub fn filter_text(&self) -> &str {
        &self.filter_text
    }

    pub fn tab(&self) -> VaultTab {
        self.current_tab
    }

    pub fn set_tab(&mut self, tab: VaultTab) {
        let effective = if self.available_tabs().contains(&tab) { tab } else { VaultTab::All };
        if effective == self.current_tab {
            return;
        }
        self.current_tab = effective;
        self.selected = None;
        self.selected_index = 0;
        self.select_first();
    }

    pub fn available_tabs(&self) -> Vec<VaultTab> {
        let mut tabs = vec![VaultTab::All];
        for tab in VaultTab::ALL.into_iter().skip(1) {
            if self.aps.values().any(|group| tab_matches(tab, &group.captures)) {
                tabs.push(tab);
            }
        }
        tabs
    }

    pub fn title(&self) -> String {
        format!("{VAULT_TITLE_PREFIX} ({} APs)", self.aps.len())
    }

    pub fn ap_count(&self) -> usize {
        self.aps.len()
    }

    fn passes_filter(&self, bssid: &str, group: &ApGroup) -> bool {
        if self.filter_text.is_empty() {
            return true;
        }
        let mut fields: Vec<&str> = vec![
            group.ssid.as_deref().unwrap_or(""),
            bssid,
            self.nicknames.get(&bssid.to_lowercase()).map(String::as_str).unwrap_or(""),
        ];
        fields.extend(group.captures.iter().map(|capture| capture_name(&capture.path)));
        matches_filter(&self.filter_text, &fields)
    }

    pub fn shown_bssids(&self) -> Vec<String> {
        let mut shown: Vec<(&String, &ApGroup)> = self
            .aps
            .iter()
            .filter(|(bssid, group)| self.passes_filter(bssid, group))
            .filter(|(_, group)| tab_matches(self.current_tab, &group.captures))
            .collect();
        shown.sort_by(|(left_bssid, left), (right_bssid, right)| {
            let left_ssid = left.ssid.as_deref().unwrap_or("").to_lowercase();
            let right_ssid = right.ssid.as_deref().unwrap_or("").to_lowercase();
            left_ssid.cmp(&right_ssid).then_with(|| left_bssid.cmp(right_bssid))
        });
        shown.into_iter().map(|(bssid, _)| bssid.clone()).collect()
    }

    fn ssid_counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for group in self.aps.values() {
            *counts.entry(group.ssid.clone().unwrap_or_default()).or_insert(0) += 1;
        }
        counts
    }

    pub fn display_name(&self, bssid: &str, ssid: Option<&str>) -> String {
        let name = ssid.filter(|ssid| !ssid.is_empty()).unwrap_or(HIDDEN_SSID);
        match self.nicknames.get(&bssid.to_lowercase()).filter(|nick| !nick.is_empty()) {
            Some(nickname) => format!("{nickname} ({name})"),
            None => name.to_string(),
        }
    }

    pub fn row(&self, bssid: &str) -> Option<VaultTableRow> {
        let group = self.aps.get(bssid)?;
        let ssid = group.ssid.clone().unwrap_or_default();
        let name = self.display_name(bssid, group.ssid.as_deref());
        let badges = VaultBadges {
            psk: has_psk(&group.captures),
            psk_stale: self.stale.contains(bssid),
            pin: has_wps_pin(&group.captures),
            wep: has_wep_key(&group.captures),
        };
        let duplicate_ssid = self.ssid_counts().get(&ssid).copied().unwrap_or(0) > 1;
        let mut parts = vec![name.clone()];
        parts.extend(badges.labels().iter().map(|label| (*label).to_string()));
        if duplicate_ssid {
            parts.push(bssid.to_string());
        }
        Some(VaultTableRow {
            bssid: Bssid::parse(bssid).ok()?,
            ssid,
            name,
            badges,
            duplicate_ssid,
            text: parts.join(" "),
        })
    }

    pub fn rows(&self) -> Vec<VaultTableRow> {
        self.shown_bssids().iter().filter_map(|bssid| self.row(bssid)).collect()
    }

    pub fn selected_bssid(&self) -> Option<&str> {
        self.selected.as_deref()
    }

    pub fn selected_index(&self) -> usize {
        self.selected_index
    }

    fn select_first(&mut self) {
        let shown = self.shown_bssids();
        self.selected = shown.first().cloned();
        self.selected_index = 0;
    }

    pub fn move_selection(&mut self, action: &str) {
        let shown = self.shown_bssids();
        if shown.is_empty() {
            self.selected = None;
            self.selected_index = 0;
            return;
        }
        let current = self
            .selected
            .as_ref()
            .and_then(|bssid| shown.iter().position(|item| item == bssid))
            .unwrap_or_else(|| self.selected_index.min(shown.len() - 1));
        let next = match action {
            "prev" => current.saturating_sub(1),
            "next" => (current + 1).min(shown.len() - 1),
            "top" => 0,
            "bottom" => shown.len() - 1,
            _ => current,
        };
        self.selected = Some(shown[next].clone());
        self.selected_index = next;
    }

    pub fn refresh(&mut self) {
        let shown = self.shown_bssids();
        if let Some(selected) = &self.selected {
            if let Some(index) = shown.iter().position(|bssid| bssid == selected) {
                self.selected_index = index;
            } else {
                self.selected = shown.first().cloned();
                self.selected_index = 0;
            }
        } else {
            self.selected = shown.first().cloned();
            self.selected_index = 0;
        }
    }
}

#[cfg(test)]
#[path = "table_components_tests.rs"]
mod tests;
