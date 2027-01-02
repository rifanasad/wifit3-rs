//! The passive-capture headline state machine (port of `focus_model.py:307-423`:
//! `_psk_badge`, `_wep_badge`, `status_headlines`).
//!
//! Typed differences: the baseline reads globals (`Campaign.active`,
//! `Config.is_silenced`, `Config.captures_dir`) and the vault directly; this
//! model takes them as one [`HeadlineInputs`] the screen lane builds, and the
//! active campaign's own headlines win outright when supplied. Colour is a
//! render-lane concern — the lines are plain text.

use wifit3_types::AccessPoint;
use wifit3_types::dot11::SAE_AKM_SUITES;
use wifit3_types::models::handshake_crack::pmkid_crackable;
use wifit3_types::models::{CaptureType, eap_only, is_mediatek_sae, no_passphrase};

use super::encryption_format::psk_capture_supported;
use super::focus_model::count_handshakes;
use super::focus_status::{grouped, wep_key_hex_and_ascii};
use super::vault_models::PasswordStatus;

#[cfg(test)]
mod tests;

/// One vault key the badges can fall back to (baseline `state.status_key`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyView {
    pub capture_type: CaptureType,
    pub value: String,
}

/// The vault's per-AP state as the headlines read it (baseline
/// `vault.ap_state(ap.bssid)`): password status, its fallback key and the
/// crackable SAE Commit count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApStateView {
    pub status: PasswordStatus,
    pub status_key: Option<KeyView>,
    pub crackable_sae_commits: usize,
}

/// Everything the state machine reads besides the AccessPoint (baseline
/// globals + vault): the screen lane maps its runtime into this view.
#[derive(Debug, Clone, Default)]
pub struct HeadlineInputs<'a> {
    /// `Campaign.active.status_headlines(vault)` — supplied headlines win.
    pub active_headlines: Option<Vec<String>>,
    /// `Config.is_silenced(ap.bssid)`.
    pub silenced: bool,
    /// `Config.captures_dir`.
    pub captures_dir: &'a str,
    /// `vault.known_psk(ap)`.
    pub known_psk: Option<String>,
    pub ap_state: ApStateView,
}

/// The PSK badge (baseline `_psk_badge`, focus_model.py:307-316): the known
/// PSK when verified-or-current, the stale vault key's value with its status
/// when nothing better exists.
fn psk_badge(psk: Option<&str>, state: &ApStateView) -> Option<String> {
    let key = state.status_key.as_ref();
    let Some(psk) = psk else {
        let stale_psk_key = state.status == PasswordStatus::Stale
            && key.is_some_and(|k| k.capture_type == CaptureType::WpaPsk);
        return stale_psk_key
            .then(|| format!("PSK: {} {}", key.expect("checked").value, state.status.value()));
    };
    if state.status == PasswordStatus::NotVerified && key.is_some_and(|k| k.value == psk) {
        return Some(format!("PSK: {psk} NOT VERIFIED"));
    }
    Some(format!("✓ PSK: {psk}"))
}

/// The WEP key badge (baseline `_wep_badge`, focus_model.py:319-329): a
/// freshly recovered key or a CURRENT-status vault key, else the NOT
/// VERIFIED / mismatched-status variants.
fn wep_badge(recovered: Option<&[u8]>, state: &ApStateView) -> Option<String> {
    let key = state.status_key.as_ref();
    if recovered.is_none() && !key.is_some_and(|k| k.capture_type == CaptureType::Wep) {
        return None;
    }
    let hex = match recovered {
        Some(bytes) => bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        None => key.expect("checked").value.clone(),
    };
    let text = wep_key_hex_and_ascii(&hex);
    if recovered.is_some() || state.status == PasswordStatus::Current {
        Some(format!("✓ WEP key: {text}"))
    } else if state.status == PasswordStatus::NotVerified {
        Some(format!("WEP key: {text} NOT VERIFIED"))
    } else {
        Some(format!("WEP key: {text} {}", state.status.value()))
    }
}

/// The Campaign headline: up to 3 plain-text lines of current activity
/// (`status_headlines`, focus_model.py:332-423), passive-capture path —
/// enterprise/OWE first, then recovered credentials, silenced, and the
/// listening/capturing/captured states.
pub fn status_headlines(ap: &AccessPoint, inputs: &HeadlineInputs<'_>) -> Vec<String> {
    if let Some(headlines) = &inputs.active_headlines {
        return headlines.clone();
    }
    let enc = ap.encryption.to_ascii_uppercase();
    let wep = enc == "WEP";

    // 802.1X/Enterprise (incl. FILS): login attacks not yet supported;
    // checked before any stale PSK or old 4-way can surface a misleading line.
    if eap_only(ap) {
        if ap.wpa3 && ap.transition_mode {
            return vec!["● WPA3/Enterprise transition: not yet supported".to_string()];
        }
        if ap.wpa3 {
            return vec!["● WPA3/Enterprise: not yet supported".to_string()];
        }
        let wpa_label = if ap.rsn_valid { "WPA2" } else { "WPA" };
        return vec![format!("● {wpa_label}/Enterprise: not yet supported")];
    }
    if no_passphrase(ap) {
        return vec!["● OWE (Enhanced Open): Diffie-Hellman key, nothing to crack".to_string()];
    }

    let unsupported = !ap.akm_suites.is_empty() && psk_capture_supported(ap) == Some(false);
    let mediatek_sae = is_mediatek_sae(ap) && unsupported;
    let crackable = inputs.ap_state.crackable_sae_commits;

    // 4. Recovered credentials, when idle: WEP key / PSK (WPS- or
    // handshake-derived).
    if let Some(badge) = wep_badge(ap.wep_key.as_deref(), &inputs.ap_state) {
        return vec![badge, "● Listening for WEP IVs".to_string()];
    }
    if let Some(badge) = psk_badge(inputs.known_psk.as_deref(), &inputs.ap_state) {
        let tail = if mediatek_sae && crackable > 0 {
            format!("● Crackable SAE Commit ×{crackable}")
        } else if mediatek_sae {
            "● Listening for an SAE Commit".to_string()
        } else if unsupported {
            "● Not yet supported: no crack path for this AKM".to_string()
        } else {
            "● Listening for handshake + PMKID".to_string()
        };
        return vec![badge, tail];
    }
    if inputs.silenced {
        return vec![
            "● Silenced".to_string(),
            "campaigns off, handshakes ignored · press s to resume".to_string(),
        ];
    }

    // 4-5. Passive capture state: captured / partial / listening.
    if wep {
        let n_ivs = ap.wep.map_or(0, |wep_stats| wep_stats.unique_ivs);
        if n_ivs > 0 {
            return vec![
                "● Listening for WEP IVs".to_string(),
                format!("{} captured · press Replay to generate more", grouped(n_ivs as usize)),
            ];
        }
        return vec!["● Listening for WEP IVs".to_string()];
    }
    if mediatek_sae {
        if crackable > 0 {
            return vec![
                format!("✓ Crackable SAE Commit ×{crackable}"),
                format!("saved to {}", inputs.captures_dir),
            ];
        }
        if !ap.sae_commits.is_empty() && !ap.is_hidden() {
            return vec![
                "SAE Commit not crackable".to_string(),
                "not vulnerable to SAEnguine".to_string(),
            ];
        }
        return vec![
            "● Listening for an SAE Commit".to_string(),
            "passive: press SAEnguine to harvest".to_string(),
        ];
    }
    if ap.wpa3 && !ap.transition_mode && ap.akm_suites.iter().any(|s| SAE_AKM_SUITES.contains(s)) {
        return vec!["● WPA3/SAE: passive capture not applicable".to_string()];
    }
    if unsupported {
        return vec!["● Not yet supported: no crack path for this AKM".to_string()];
    }

    let counts = count_handshakes(ap);
    let n_pmkid =
        ap.handshakes.values().filter(|hs| hs.pmkid.is_some() && pmkid_crackable(hs)).count();
    if counts.complete > 0 || n_pmkid > 0 {
        let mut bits = Vec::new();
        if counts.complete > 0 {
            bits.push(format!("handshake ×{}", counts.complete));
        }
        if n_pmkid > 0 {
            bits.push(format!("PMKID ×{n_pmkid}"));
        }
        return vec![
            format!("✓ Captured {}", bits.join(" · ")),
            format!("saved to {}", inputs.captures_dir),
        ];
    }
    if counts.partial > 0 {
        let breakdown: Vec<String> =
            counts.msg_counts.iter().map(|(msg, n)| format!("M{msg}×{n}")).collect();
        return vec![
            "◌ Capturing handshake".to_string(),
            format!("{}: deauth a client to force a re-handshake", breakdown.join(" · ")),
        ];
    }
    if enc == "OPEN" || enc.is_empty() {
        return vec!["● Open network: no handshake to capture".to_string()];
    }
    vec![
        "● Listening for handshake + PMKID".to_string(),
        "passive: deauth a client to force a handshake".to_string(),
    ]
}
