// Interim `#![allow(dead_code)]`: these items are not yet referenced by
// non-test code (batch 11.5 wires the vault models through the Vault
// workspace; tracked for the follow-up UI wiring lanes).
#![allow(dead_code)]
//! Local headless models for the Vault detail view (`persist/ap_state.py` + `pcap`).
//!
//! `wifit3-tui` may only depend on `wifit3-types`; these plain structs carry
//! the same fields the baseline `ApState`, `Key`, `DatedHashline` and
//! `FourWayHandshake` expose to the UI. Dates are UTC civil time (baseline uses
//! local time); handshake PSK matching is supplied by the caller.

use std::collections::{BTreeMap, BTreeSet};

use wifit3_types::{AP_RECOVERED_CAPTURE_TYPES, CaptureType, PersistedCapture};

pub type KeyId = (CaptureType, String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum PasswordStatus {
    #[default]
    NotCracked,
    Current,
    NotVerified,
    Stale,
}

impl PasswordStatus {
    pub const ALL: [Self; 4] = [Self::Current, Self::NotVerified, Self::Stale, Self::NotCracked];

    pub const fn value(self) -> &'static str {
        match self {
            Self::Current => "CURRENT PASSWORD",
            Self::NotVerified => "NOT VERIFIED",
            Self::Stale => "STALE PASSWORD",
            Self::NotCracked => "NOT CRACKED",
        }
    }

    pub const fn css_name(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::NotVerified => "not-verified",
            Self::Stale => "stale",
            Self::NotCracked => "not-cracked",
        }
    }

    pub const fn status_color(self) -> &'static str {
        match self {
            Self::Current => "$text-success",
            Self::NotVerified => "$text-warning",
            Self::Stale => "#ffaf00",
            Self::NotCracked => "$text-error",
        }
    }

    pub const fn chip_style(self) -> &'static str {
        match self {
            Self::Current => "black bold on lightgreen",
            Self::NotVerified => "black bold on $warning",
            Self::Stale => "black bold on #ffaf00",
            Self::NotCracked => "",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveVerification {
    pub at: i64,
    pub correct: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub kind: CaptureType,
    pub value: String,
    pub captures: Vec<PersistedCapture>,
    pub hashline_ids: BTreeSet<String>,
    pub live_verifications: Vec<LiveVerification>,
    pub manual_capture_names: BTreeSet<String>,
}

impl Key {
    pub fn new(kind: CaptureType, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
            captures: Vec::new(),
            hashline_ids: BTreeSet::new(),
            live_verifications: Vec::new(),
            manual_capture_names: BTreeSet::new(),
        }
    }

    pub fn id(&self) -> KeyId {
        (self.kind, self.value.clone())
    }

    pub fn is_password(&self) -> bool {
        matches!(self.kind, CaptureType::WpaPsk | CaptureType::Wep)
    }

    pub fn newest_capture(&self) -> Option<&PersistedCapture> {
        self.captures.first()
    }

    pub fn ap_recovered_at(&self) -> Option<i64> {
        self.captures.iter().find_map(|capture| {
            let name = capture.path.rsplit(['/', '\\']).next().unwrap_or(&capture.path);
            (AP_RECOVERED_CAPTURE_TYPES.contains(&capture.capture_type)
                && !self.manual_capture_names.contains(name))
            .then_some(capture.timestamp.get() as i64)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsidHistory {
    pub ssid: String,
    pub ssid_bytes: Option<Vec<u8>>,
    pub first_seen: Option<i64>,
    pub last_seen: Option<i64>,
}

impl SsidHistory {
    pub fn displayed_ssid(&self) -> String {
        match &self.ssid_bytes {
            Some(bytes) => wifit3_types::displayable_ssid(bytes),
            None => self.ssid.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatedHashline {
    pub id: String,
    pub raw: String,
    pub essid: Vec<u8>,
    pub bssid: String,
    pub mac_sta: String,
    pub pair_label: String,
    pub authorized: bool,
    pub captured: Vec<i64>,
}

impl DatedHashline {
    pub fn first_captured(&self) -> Option<i64> {
        self.captured.iter().copied().min()
    }

    pub fn client_text(&self) -> String {
        let mac = &self.mac_sta;
        let tail: String =
            mac.chars().rev().take(5).collect::<Vec<_>>().into_iter().rev().collect();
        format!("…{tail}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExhaustedWordlist {
    pub identity: String,
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaeMethod {
    HuntAndPeck,
    HashToElement,
    Other,
}

impl SaeMethod {
    pub const fn label(self) -> &'static str {
        match self {
            Self::HuntAndPeck => "H&P",
            Self::HashToElement => "H2E",
            Self::Other => "H2E+PK",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaeCommitRow {
    pub capture_id: String,
    pub timestamp: i64,
    pub client_mac: String,
    pub method: SaeMethod,
    pub has_target: bool,
    pub state_search_failed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeRow {
    pub first_seen: i64,
    pub messages_label: String,
    pub client_mac: String,
    pub ssid: String,
    pub hashline_essid: Option<Vec<u8>>,
    pub authorized: bool,
    pub matched_psk: Option<String>,
}

impl HandshakeRow {
    pub fn matches_psk(&self, psk: &str) -> bool {
        self.matched_psk.as_deref() == Some(psk)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApState {
    pub bssid: String,
    pub ssids: Vec<SsidHistory>,
    pub ssid_bytes: Option<Vec<u8>>,
    pub hashlines: Vec<DatedHashline>,
    pub keys: Vec<Key>,
    pub status: PasswordStatus,
    pub status_key: Option<Key>,
    pub key_statuses: BTreeMap<KeyId, PasswordStatus>,
    pub hashline_capture: Option<PersistedCapture>,
    pub uncracked: Vec<DatedHashline>,
    pub exhausted_wordlists: BTreeMap<String, Vec<ExhaustedWordlist>>,
    pub handshake_and_pmkid_files: Vec<PersistedCapture>,
    pub sae_commits: Vec<SaeCommitRow>,
}

pub mod date;

#[cfg(test)]
#[path = "vault_models_tests.rs"]
mod tests;
