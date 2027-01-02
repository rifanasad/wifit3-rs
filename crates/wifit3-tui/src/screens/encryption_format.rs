//! ENCRYPT-cell formatting (port of `ui/encryption_format.py`).
//!
//! Renders AccessPoint security info for the UI as plain text plus a semantic
//! [`Actionability`] signal: the baseline's Rich-colour palette (bright_green =
//! attackable today, yellow = interesting but no attack yet, red = out of
//! scope, dim = no attack needed) becomes flags the 11.2 render lane maps to
//! theme roles, so the strings stay diffable. `EncryptionType` itself already
//! lives in [`crate::widgets`]; this module adds the summary facts, the compact
//! AKM/IV formatting and the SAE labels. The baseline's `muted` colour parameter
//! is dropped (typed difference: colour is a render concern).

use wifit3_types::dot11::{SaeCommitStatus, SaePwe};
use wifit3_types::models::handshake_crack::PSK_CAPTURE_AKMS;
use wifit3_types::models::{AccessPoint, eap_only};

use crate::widgets::EncryptionType;

#[cfg(test)]
mod tests;

/// What the cell's colour signalled in the baseline: is this AP worth targeting?
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Actionability {
    /// Attackable today (we have an attack for it).
    Attackable,
    /// Interesting but no attack yet (PRs welcome).
    NoAttackYet,
    /// Out of scope (we don't support cracking this protocol).
    OutOfScope,
    /// No attack needed (OPEN networks) or an unknown raw string.
    Muted,
}

/// Whether a current AKM yields a supported PSK capture; `None` without AKM
/// evidence (`encryption_format.psk_capture_supported`).
pub fn psk_capture_supported(ap: &AccessPoint) -> Option<bool> {
    if !ap.akm_suites.is_empty() {
        return Some(ap.akm_suites.iter().any(|akm| PSK_CAPTURE_AKMS.contains(akm)));
    }
    if !ap.akms.is_empty() {
        return Some(false); // vendor-OUI AKMs only
    }
    let encryption = ap.encryption.to_ascii_uppercase();
    if encryption == "WPA" || encryption.starts_with("WPA-") {
        return Some(false);
    }
    if encryption.starts_with("WPA3") || encryption == "OWE" {
        return Some(false);
    }
    None
}

/// Compact IV count for the ENCRYPT cell: 1234 → "1.2k", 12345 → "12.3k".
pub fn format_iv_count(n: u64) -> String {
    if n < 1_000 {
        return n.to_string();
    }
    if n < 1_000_000 {
        let s = format!("{:.1}k", n as f64 / 1_000.0);
        return s.replace(".0k", "k");
    }
    let s = format!("{:.1}M", n as f64 / 1_000_000.0);
    s.replace(".0M", "M")
}

/// Compact AKM token string for the Scanner view's ENCRYPT column.
pub fn simplified_akms(akms: &[String]) -> String {
    const TOKENS: [(&str, &str); 12] = [
        ("PSK", "PSK"),
        ("PSK-SHA256", "PSK256"),
        ("PSK-SHA384", "PSK384"),
        ("FT-PSK", "FT-PSK"),
        ("FT-PSK-SHA384", "FT-PSK384"),
        ("EAP", "EAP"),
        ("EAP-SHA256", "EAP256"),
        ("FT-EAP", "FT-EAP"),
        ("EAP-SUITE-B", "SUITE-B"),
        ("EAP-SUITE-B-192", "SUITE-B-192"),
        ("FT-EAP-SUITE-B-192", "FT-SUITE-B-192"),
        ("FT-EAP-SHA384", "FT-EAP384"),
    ];
    let mut parts: Vec<String> = Vec::new();
    let mut represented: Vec<&str> = Vec::new();
    for (name, tok) in TOKENS {
        if akms.iter().any(|a| a == name) {
            parts.push(tok.to_string());
            represented.push(name);
        }
    }
    if akms.iter().any(|a| a.contains("SAE")) {
        parts.push("SAE".to_string());
    }
    if akms.iter().any(|a| a == "OWE") {
        parts.push("OWE".to_string());
        represented.push("OWE");
    }
    parts.extend(
        akms.iter()
            .filter(|name| !represented.contains(&name.as_str()) && !name.contains("SAE"))
            .cloned(),
    );
    if parts.is_empty() {
        // Fall back to whatever the parser gave us (unknown / vendor AKMs).
        return akms.join("/");
    }
    parts.join("/")
}

/// SAE Commit status label: "H&P" / "H2E" / "H2E+PK".
pub fn sae_commit_status_label(status: SaeCommitStatus) -> &'static str {
    match status {
        SaeCommitStatus::HuntAndPeck => "H&P",
        SaeCommitStatus::HashToElement => "H2E",
        SaeCommitStatus::HashToElementPublicKey => "H2E+PK",
    }
}

/// SAE PWE label: "H&P" / "H2E" / "H&P+H2E".
pub fn sae_pwe_label(pwe: SaePwe) -> &'static str {
    match pwe {
        SaePwe::HuntAndPeckOnly => "H&P",
        SaePwe::HashToElementOnly => "H2E",
        SaePwe::Both => "H&P+H2E",
    }
}

/// The plain facts behind the ENCRYPT cell, so a table row can be diffed
/// without building markup first (`EncryptionSummary`; the baseline's `type`
/// field is `kind` here — `type` is a Rust keyword).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionSummary {
    pub kind: EncryptionType,
    pub akms: String,
    pub cipher: Option<String>,
    pub wep_ivs: u64,
    pub raw: String,
    pub eap_only: bool,
    pub psk_attackable: bool,
}

impl EncryptionSummary {
    pub fn from_ap(ap: &AccessPoint) -> Self {
        Self {
            kind: EncryptionType::from_ap(ap),
            akms: simplified_akms(&ap.akms),
            cipher: ap.pairwise_cipher.clone(),
            wep_ivs: ap.wep.map_or(0, |wep| wep.unique_ivs),
            raw: ap.encryption.to_ascii_uppercase(),
            eap_only: eap_only(ap),
            psk_attackable: psk_capture_supported(ap) == Some(true),
        }
    }

    /// The dominant actionability signal for this cell — the baseline's colour
    /// rules as semantic flags (WPA3-transition: the green "2" tail outranks
    /// the head; pure WPA3 keys off 802.1X only).
    pub fn actionability(&self) -> Actionability {
        match self.kind {
            EncryptionType::Wpa3Transition => {
                if self.psk_attackable {
                    Actionability::Attackable
                } else if self.eap_only {
                    Actionability::NoAttackYet
                } else {
                    Actionability::OutOfScope
                }
            }
            EncryptionType::Wpa3 => {
                if self.eap_only {
                    Actionability::NoAttackYet
                } else {
                    Actionability::OutOfScope
                }
            }
            EncryptionType::Owe => Actionability::NoAttackYet,
            EncryptionType::Wpa2 => {
                if self.psk_attackable {
                    Actionability::Attackable
                } else {
                    Actionability::NoAttackYet
                }
            }
            EncryptionType::Open => Actionability::Muted,
            // Attackable now (IV capture → replay → crack).
            EncryptionType::Wep => Actionability::Attackable,
            // Legacy WPA1 vendor IE; out of scope for wifit3.
            EncryptionType::Wpa1 => Actionability::OutOfScope,
            EncryptionType::Unknown => Actionability::Muted,
        }
    }

    /// The muted-parens detail suffix, e.g. ` (PSK·CCMP)`; empty when there is
    /// nothing to show. `detailed=false` (scanner) drops the pairwise cipher.
    fn detail(&self, detailed: bool) -> String {
        let mut inner: Vec<&str> = Vec::new();
        if !self.akms.is_empty() {
            inner.push(self.akms.as_str());
        }
        if detailed {
            if let Some(cipher) = self.cipher.as_deref() {
                inner.push(cipher);
            }
        }
        if inner.is_empty() { String::new() } else { format!(" ({})", inner.join("·")) }
    }

    /// Plain text for the ENCRYPT cell (baseline `markup()`, colours dropped —
    /// see [`EncryptionSummary::actionability`] for the signal).
    pub fn cell(&self, detailed: bool) -> String {
        let detail = self.detail(detailed);
        match self.kind {
            // The "2" tail is only green when a crackable PSK is on offer; the
            // "WPA3" head is red for SAE (out of scope), yellow for 802.1X.
            EncryptionType::Wpa3Transition => format!("WPA3→2{detail}"),
            EncryptionType::Wpa3 => format!("WPA3{detail}"),
            EncryptionType::Owe => "OWE".to_string(),
            EncryptionType::Wpa2 => format!("WPA2{detail}"),
            EncryptionType::Open => "OPEN".to_string(),
            EncryptionType::Wep => {
                if detailed {
                    "WEP".to_string()
                } else {
                    format!("WEP·{} IVs", format_iv_count(self.wep_ivs))
                }
            }
            EncryptionType::Wpa1 => {
                if !self.akms.is_empty() {
                    format!("WPA{detail}")
                } else if detailed {
                    "WPA (PSK·TKIP)".to_string()
                } else {
                    "WPA (PSK)".to_string()
                }
            }
            // Unknown: show the raw string.
            EncryptionType::Unknown => self.raw.clone(),
        }
    }
}

/// Plain text for the ENCRYPT cell of one AP (baseline `format_encryption_markup`).
pub fn format_encryption(ap: &AccessPoint, detailed: bool) -> String {
    EncryptionSummary::from_ap(ap).cell(detailed)
}
