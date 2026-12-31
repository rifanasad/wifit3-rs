//! Vault table row model and badge/tab predicates (`table.py` helpers).

use wifit3_types::{Bssid, CaptureType, PSK_CAPTURE_TYPES, PersistedCapture};

use super::vault_data::VaultTab;

pub const HIDDEN_SSID: &str = "‹hidden›";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultBadges {
    pub psk: bool,
    pub psk_stale: bool,
    pub pin: bool,
    pub wep: bool,
}

impl VaultBadges {
    pub fn labels(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.psk {
            out.push("✓PSK");
        }
        if self.pin {
            out.push("✓PIN");
        }
        if self.wep {
            out.push("✓WEP");
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultTableRow {
    pub bssid: Bssid,
    pub ssid: String,
    pub name: String,
    pub badges: VaultBadges,
    pub duplicate_ssid: bool,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ApGroup {
    pub ssid: Option<String>,
    pub captures: Vec<PersistedCapture>,
}

pub(super) fn has_psk(captures: &[PersistedCapture]) -> bool {
    captures.iter().any(|capture| {
        PSK_CAPTURE_TYPES.contains(&capture.capture_type)
            && capture.value.as_deref().is_some_and(|value| !value.is_empty())
    })
}

pub(super) fn has_wep_key(captures: &[PersistedCapture]) -> bool {
    captures.iter().any(|capture| capture.capture_type == CaptureType::Wep)
}

pub(super) fn has_wps_pin(captures: &[PersistedCapture]) -> bool {
    captures
        .iter()
        .any(|capture| capture.capture_type == CaptureType::WpsPin && capture.pin.is_some())
}

fn has_handshake(captures: &[PersistedCapture]) -> bool {
    captures.iter().any(|capture| capture.capture_type == CaptureType::Hs)
}

fn has_pmkid(captures: &[PersistedCapture]) -> bool {
    captures.iter().any(|capture| capture.capture_type == CaptureType::Pmkid)
}

pub(super) fn tab_matches(tab: VaultTab, captures: &[PersistedCapture]) -> bool {
    match tab {
        VaultTab::All => true,
        VaultTab::Psk => has_psk(captures),
        VaultTab::Wep => has_wep_key(captures),
        VaultTab::Pin => has_wps_pin(captures),
        VaultTab::Handshake => has_handshake(captures),
        VaultTab::Pmkid => has_pmkid(captures),
    }
}

pub(super) fn capture_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

#[cfg(test)]
#[path = "table_rows_tests.rs"]
mod tests;
