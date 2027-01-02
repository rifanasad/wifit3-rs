//! Focus status-line composers (port of `focus_model.py:148-219` +
//! `261-287`): the fake-auth value, the WEP footer, the observed EAP-method
//! and SAE lines, the PMF posture value and the dashboard footer.
//!
//! Plain text throughout: the baseline's `[dim]`/`[green]`/… wrappers are
//! dropped per the typed-difference convention (colour is a render-lane
//! concern). The EAP method label comes from an injected labeler — the
//! baseline's `method_name` lives in `wifit3-protocol`, which this crate does
//! not depend on (the screen lane wires it).

use wifit3_types::AccessPoint;
use wifit3_types::dot11::{PmfPosture, SAE_AKM_SUITES};

use super::encryption_format::{format_encryption, sae_commit_status_label, sae_pwe_label};
use super::focus_model::is_wep;

#[cfg(test)]
mod tests;

/// Baseline `CRACK_READY_THRESHOLD` (`crack/wep.py:73`): the distinct-IV
/// count at which a WEP sample set is crack-ready.
pub const CRACK_READY_THRESHOLD: usize = 10_000;

/// The fake-auth phases of a running campaign (baseline `fa.state` strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FakeAuthPhase {
    /// `fa.state == "associated"`
    Associated,
    /// `fa.state == "authenticating"`
    Authenticating,
    /// `fa.state == "failed"`
    Failed,
    /// Anything else reads as idle.
    #[default]
    Other,
}

/// The fake-auth progress a screen observes for its campaign
/// (baseline `campaign.fake_auth`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FakeAuthProgress {
    pub phase: FakeAuthPhase,
    pub next_reauth_at: Option<f64>,
    pub fail_reason: Option<String>,
}

/// Which fake-auth situation the line describes (baseline: `campaign is None`
/// → Off; `campaign.fake_auth is None` → Idle; else the phase).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FakeAuth<'a> {
    /// No campaign on this AP.
    Off,
    /// A campaign is active but has no fake-auth state yet.
    Idle,
    /// A campaign's fake-auth progress.
    Running(&'a FakeAuthProgress),
}

/// Just the fake-auth status value (no 'Fake-Auth:' label)
/// (`fakeauth_value_markup`, focus_model.py:148-165). `compact` drops the
/// re-auth countdown (baseline `wep_status_lines` uses the compact form).
pub fn fakeauth_value(auth: FakeAuth<'_>, now: f64, compact: bool) -> String {
    match auth {
        FakeAuth::Off => "Off".to_string(),
        FakeAuth::Idle => "Idle".to_string(),
        FakeAuth::Running(progress) => match progress.phase {
            FakeAuthPhase::Associated => {
                let mut text = "✓ Associated".to_string();
                if let Some(at) = progress.next_reauth_at.filter(|_| !compact) {
                    let secs = ((at - now) as i64).max(0);
                    text.push_str(&format!(" (re-auth in {secs}s)"));
                }
                text
            }
            FakeAuthPhase::Authenticating => "Associating…".to_string(),
            FakeAuthPhase::Failed => {
                format!("Failed: {}", progress.fail_reason.as_deref().unwrap_or("unknown"))
            }
            FakeAuthPhase::Other => "Idle".to_string(),
        },
    }
}

/// Comma-grouped count (baseline `f"{samples:,}"`).
pub(super) fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// The WEP status footer (v2) (`wep_status_lines`, focus_model.py:168-180).
/// Typed difference: the sample count is injected (the baseline reads
/// `array.wep_store.crack_sample_count`); `fakeauth` is `None` when no
/// campaign is active (the footer then has no Fake-Auth line).
pub fn wep_status_lines(samples: usize, fakeauth: Option<FakeAuth<'_>>) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(auth) = fakeauth {
        lines.push(format!("Fake-Auth: {}", fakeauth_value(auth, 0.0, true)));
    }
    let n = grouped(samples);
    // /10k tags the crack threshold (distinct from the gross "wep iv" rate).
    let ivs = if samples >= CRACK_READY_THRESHOLD {
        n
    } else {
        format!("{n}/{}k", CRACK_READY_THRESHOLD / 1000)
    };
    lines.push(format!("Usable IVs: {ivs}"));
    lines
}

/// Identity, Notification, Nak: EAP framing, not the authentication method
/// (focus_model.py:183-184).
const EAP_FRAMING_TYPES: [u8; 3] = [1, 2, 3];

/// Observed EAP methods for the Focus footer, or `None` before any
/// EAPOL-Type-0 (`eap_methods_markup`, focus_model.py:187-194). Framing types
/// are excluded when a real method was seen; the labeler supplies
/// `method_name` (typed difference: injected, not a crate dependency).
pub fn eap_methods(
    ap: &AccessPoint,
    method_label: impl Fn(u8) -> Option<String>,
) -> Option<String> {
    let seen = &ap.observed_eap_methods;
    if seen.is_empty() {
        return None;
    }
    let mut types: Vec<u8> =
        seen.iter().copied().filter(|t| !EAP_FRAMING_TYPES.contains(t)).collect();
    if types.is_empty() {
        types = seen.iter().copied().collect();
    }
    types.sort_unstable();
    let labels: Vec<String> =
        types.iter().map(|t| method_label(*t).unwrap_or_else(|| format!("type {t}"))).collect();
    Some(format!("EAP: {}", labels.join(" · ")))
}

/// The SAE PWE derivation an SAE AP advertises, then the Commit statuses
/// seen, for the Focus status lines; `None` for an AP without an SAE AKM
/// (`sae_markup`, focus_model.py:197-206).
pub fn sae_status(ap: &AccessPoint) -> Option<String> {
    if !ap.akm_suites.iter().any(|suite| SAE_AKM_SUITES.contains(suite)) {
        return None;
    }
    let mut text = format!("PWE: {}", sae_pwe_label(ap.sae_pwe));
    if !ap.observed_sae_methods.is_empty() {
        // The BTreeSet iterates in Commit-status order (baseline: sorted).
        let seen: Vec<&str> =
            ap.observed_sae_methods.iter().map(|status| sae_commit_status_label(*status)).collect();
        text.push_str(&format!(" (seen {})", seen.join("/")));
    }
    Some(text)
}

/// PMF status for the Focus footer, off the 802.11w posture
/// (`pmf_status_markup`, focus_model.py:209-219); colour is render-lane.
pub fn pmf_status(ap: &AccessPoint) -> &'static str {
    match ap.pmf_posture() {
        PmfPosture::Required => "Required",
        PmfPosture::Invalid => "Invalid",
        PmfPosture::Optional => "Optional",
        PmfPosture::Disabled => "Disabled",
    }
}

/// A recovered WEP key as `<hex> = "<ascii>"`
/// (`encryption_format.wep_key_hex_and_ascii`, plain text).
pub fn wep_key_hex_and_ascii(key_hex: &str) -> String {
    match crate::screens::detail_format::wep_key_ascii(key_hex) {
        Some(ascii) => format!("{key_hex} = \"{ascii}\""),
        None => key_hex.to_string(),
    }
}

/// The dashboard footer lines for this target (`status_under_dash`,
/// focus_model.py:261-287). Typed differences: the active campaign's own
/// footer is an input (`active_dash`; the baseline reads `Campaign.active`),
/// the WEP sample count is injected, and the EAP labeler is injected.
pub fn status_under_dash(
    ap: &AccessPoint,
    active_dash: Option<Vec<String>>,
    samples: usize,
    method_label: impl Fn(u8) -> Option<String>,
) -> Vec<String> {
    if let Some(dash) = active_dash {
        return dash;
    }
    if is_wep(ap) {
        return wep_status_lines(samples, None);
    }
    let mut lines = vec![format!("Encryption: {}", format_encryption(ap, true))];
    let mut parts = Vec::new();
    // RSN (WPA2/3): PMF is meaningful.
    if (!ap.akms.is_empty() && ap.rsn_valid) || ap.wpa3 {
        parts.push(format!("PMF: {}", pmf_status(ap)));
    }
    if ap.wps {
        let lock = if ap.wps_locked { "🔒" } else { "🔓" };
        let ver =
            ap.wps_version.as_deref().map(|version| format!("{version} ")).unwrap_or_default();
        parts.push(format!("WPS: {ver}{lock}"));
    }
    if let Some(eap) = eap_methods(ap, method_label) {
        parts.push(eap);
    }
    if !parts.is_empty() {
        lines.push(parts.join("  ·  "));
    }
    if let Some(sae) = sae_status(ap) {
        lines.push(sae);
    }
    lines
}
