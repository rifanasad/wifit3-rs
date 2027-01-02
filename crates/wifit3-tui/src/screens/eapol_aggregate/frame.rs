//! EAPOL input frames and capture-log helpers (plain-text ports).
//!
//! Mirrors the event shapes the baseline watcher emits (`ap_watcher.py`) and the
//! display helpers of `capture_log.py`: per-field tick marks, the short STA tag
//! and the saved-PSK note/badge. Rich markup is rendered as plain text (the
//! project's typed-difference convention); colour lives in the theme role at
//! render time, never in the string.

/// One EAPOL frame the capture detector surfaced, as the aggregator consumes it.
/// Mirrors `EapolFrameSeen` (`watchers/ap_watcher.py`); `replay_hex` is carried
/// for fidelity even though the aggregator never renders it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EapolFrameSeen {
    pub client_mac: String,
    /// 1-4, or 0 when unclassified (group rekey etc.).
    pub msg_num: u8,
    /// Hashcat-relevant per-field flags (`crack.handshake.describe`).
    pub has_nonce: bool,
    pub has_mic: bool,
    pub eapol_complete: bool,
    /// M1 only: the PMKID KDE rides M1's key data; `None` for other messages.
    pub has_pmkid: Option<bool>,
    /// The frame's replay bytes as hex (unused by the aggregator).
    pub replay_hex: String,
}

/// A crackable pair completed for one client (one event per instance). Mirrors
/// `HandshakeCaptured`; `save_result` (persistence) stays with the screen lane
/// and is not modelled here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeCaptured {
    pub client_mac: String,
    /// "M1+M2", "M1+M2+M3+M4", ...
    pub messages_label: String,
    /// M3/M4 in the pair: the AP confirmed the client's PSK.
    pub authorized: bool,
}

/// The `✓`/`✗` tick mark (`capture_log._tick`).
pub fn tick_mark(ok: bool) -> &'static str {
    if ok { "✓" } else { "✗" }
}

/// A STA MAC trimmed to its last 3 octets (`…44:55:66`): enough to tell clients
/// apart in the log without spending 17 chars per line. `…` when empty.
pub fn short_sta(mac: &str) -> String {
    if mac.is_empty() {
        return "…".to_string();
    }
    let chars: Vec<char> = mac.chars().collect();
    let start = chars.len().saturating_sub(8);
    format!("…{}", chars[start..].iter().collect::<String>())
}

/// The per-field `label✓/✗` fragments for one EAPOL frame
/// (`capture_log._eapol_fields`). Which fields show is message-specific:
/// hashcat wants an ANonce from M1/M3 and SNonce + MIC + complete EAPOL from
/// the M2/M4 keystone, so exactly those are ticked.
pub fn eapol_fields(ev: &EapolFrameSeen) -> Vec<String> {
    let eapol = || format!("EAPOL{}", tick_mark(ev.eapol_complete));
    let mut fields = Vec::new();
    match ev.msg_num {
        // ANonce donor, no MIC by design; PMKID rides M1's key data, so a ✓
        // here pre-explains the "PMKID captured" banner that follows.
        1 => {
            fields.push(format!("ANonce{}", tick_mark(ev.has_nonce)));
            if let Some(pmkid) = ev.has_pmkid {
                fields.push(format!("PMKID{}", tick_mark(pmkid)));
            }
        }
        // Keystone: SNonce + MIC + complete EAPOL.
        2 => {
            fields.push(format!("SNonce{}", tick_mark(ev.has_nonce)));
            fields.push(format!("MIC{}", tick_mark(ev.has_mic)));
            fields.push(eapol());
        }
        // ANonce donor (its own MIC/EAPOL unused by hashcat).
        3 => {
            fields.push(format!("ANonce{}", tick_mark(ev.has_nonce)));
            fields.push(format!("MIC{}", tick_mark(ev.has_mic)));
        }
        // Conditional keystone: needs an echoed (non-zero) SNonce.
        4 => {
            fields.push(format!("SNonce{}", tick_mark(ev.has_nonce)));
            fields.push(format!("MIC{}", tick_mark(ev.has_mic)));
            fields.push(eapol());
        }
        // Unclassified (group rekey etc.): label only.
        _ => {}
    }
    fields
}

/// `✓ saved PSK matches` / `✗ saved PSK doesn't match` for a new capture;
/// empty when there was no saved PSK to check
/// (`capture_log.saved_psk_markup`, plain text).
pub fn saved_psk_note(matches_saved_psk: Option<bool>) -> &'static str {
    match matches_saved_psk {
        None => "",
        Some(true) => " ✓ saved PSK matches",
        Some(false) => " ✗ saved PSK doesn't match",
    }
}

/// The badge a screen passes to [`super::EapolAggregator::on_handshake`]
/// (`capture_log.saved_psk_badge`).
pub fn saved_psk_badge(matches_saved_psk: Option<bool>) -> Option<String> {
    match matches_saved_psk {
        None => None,
        Some(true) => Some("Saved PSK Still Works (see vault)".to_string()),
        Some(false) => Some("No Saved PSKs Work (password changed)".to_string()),
    }
}
