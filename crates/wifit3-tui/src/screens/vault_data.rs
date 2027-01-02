//! Vault grouping, tab availability and text filtering helpers.

use std::collections::BTreeMap;

use wifit3_types::{Bssid, CaptureType, PSK_CAPTURE_TYPES, PersistedCapture};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VaultTab {
    #[default]
    All,
    Psk,
    Wep,
    Pin,
    Handshake,
    Pmkid,
}

impl VaultTab {
    pub const ALL: [Self; 6] =
        [Self::All, Self::Psk, Self::Wep, Self::Pin, Self::Handshake, Self::Pmkid];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Psk => "PSK",
            Self::Wep => "WEP KEY",
            Self::Pin => "WPS PIN",
            Self::Handshake => "HANDSHAKE",
            Self::Pmkid => "PMKID",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultGroup {
    pub bssid: Bssid,
    pub ssid: String,
    pub captures: Vec<PersistedCapture>,
}

fn tab_matches(tab: VaultTab, captures: &[PersistedCapture]) -> bool {
    match tab {
        VaultTab::All => true,
        VaultTab::Psk => captures.iter().any(|capture| {
            PSK_CAPTURE_TYPES.contains(&capture.capture_type) && capture.value.is_some()
        }),
        VaultTab::Wep => captures.iter().any(|capture| capture.capture_type == CaptureType::Wep),
        VaultTab::Pin => captures
            .iter()
            .any(|capture| capture.capture_type == CaptureType::WpsPin && capture.pin.is_some()),
        VaultTab::Handshake => {
            captures.iter().any(|capture| capture.capture_type == CaptureType::Hs)
        }
        VaultTab::Pmkid => {
            captures.iter().any(|capture| capture.capture_type == CaptureType::Pmkid)
        }
    }
}

/// Case-insensitive substring match against any field (baseline ignores width
/// and accents; this headless predicate folds case only).
pub fn matches_filter(query: &str, fields: &[&str]) -> bool {
    let query = query.to_lowercase();
    fields.iter().any(|field| field.to_lowercase().contains(&query))
}

fn sorted_groups(captures: &[PersistedCapture]) -> Vec<VaultGroup> {
    let mut by_bssid: BTreeMap<Bssid, Vec<PersistedCapture>> = BTreeMap::new();
    for capture in captures {
        by_bssid.entry(capture.bssid).or_default().push(capture.clone());
    }
    let mut groups: Vec<VaultGroup> = by_bssid
        .into_iter()
        .map(|(bssid, captures)| {
            let ssid =
                captures
                    .iter()
                    .find_map(|capture| {
                        capture.ssid.clone().filter(|ssid| !ssid.is_empty()).or_else(|| {
                            capture.ssid_bytes.as_ref().map(|bytes| bytes.displayable())
                        })
                    })
                    .unwrap_or_default();
            VaultGroup { bssid, ssid, captures }
        })
        .collect();
    groups.sort_by(|left, right| {
        left.ssid
            .to_lowercase()
            .cmp(&right.ssid.to_lowercase())
            .then_with(|| left.bssid.cmp(&right.bssid))
    });
    groups
}

pub(super) fn available_tabs(captures: &[PersistedCapture]) -> Vec<VaultTab> {
    let groups = sorted_groups(captures);
    let mut tabs = vec![VaultTab::All];
    for tab in VaultTab::ALL.into_iter().skip(1) {
        if groups.iter().any(|group| tab_matches(tab, &group.captures)) {
            tabs.push(tab);
        }
    }
    tabs
}

pub(super) fn visible_groups(
    captures: &[PersistedCapture],
    tab: VaultTab,
    query: &str,
) -> Vec<VaultGroup> {
    let mut shown: Vec<VaultGroup> = sorted_groups(captures)
        .into_iter()
        .filter(|group| tab_matches(tab, &group.captures))
        .filter(|group| {
            if query.is_empty() {
                return true;
            }
            let mut fields: Vec<String> = vec![group.ssid.clone(), group.bssid.to_string()];
            for capture in &group.captures {
                let name = capture.path.rsplit(['/', '\\']).next().unwrap_or(&capture.path);
                fields.push(name.to_string());
            }
            let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
            matches_filter(query, &refs)
        })
        .collect();
    shown.sort_by(|left, right| {
        left.ssid
            .to_lowercase()
            .cmp(&right.ssid.to_lowercase())
            .then_with(|| left.bssid.cmp(&right.bssid))
    });
    shown
}
