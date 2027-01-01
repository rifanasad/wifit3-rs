//! PMKID harvest tree builders (port of `ui/pmkid_log.py`).
//!
//! Rich-markup rendering for the active PMKID harvest, as a 4-way-handshake-style
//! tree. Built from per-line fragments (a `Harvesting PMKID from <essid>` header,
//! the auth/assoc/M1 action branches, and the terminal verdict) so the SAME
//! builders serve two emit modes: composed into one list for an atomic dump, and
//! called one-at-a-time on live progress events once the harvest becomes a
//! campaign. Pure + UI-free (testable without a terminal); the screen owns side
//! effects (save, log).
//!
//! Field ticks (`PMKID✓/✗`) reuse the 4-way handshake's glyphs; the heavy `╳` is
//! reserved for the terminal give-up connector (`treelog.leaf_fail`). The
//! baseline's module-level functions live here as [`PmkidLog`] associated
//! functions (typed difference: namespacing without crate-root pollution);
//! [`PmkidFail`] mirrors `wifit3-audit`'s enum 1:1 so the screen lane can map
//! without a new crate dependency.

/// Why a PMKID harvest failed (mirrors `campaigns/pmkid.py` `PmkidFail`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PmkidFail {
    /// AP only associates protected (802.11w) clients.
    PmfRequired,
    /// AP advertises contradictory MFPC/MFPR bits.
    PmfInvalid,
    /// AP offers no PSK AKM to harvest (e.g. SAE-only).
    NoPskAkm,
    /// M1 arrived but carried no PMKID KDE.
    NoKde,
    /// Never got an M1 (AP stayed silent).
    NoResponse,
}

impl PmkidFail {
    /// The wire/DB spelling, identical to `wifit3-audit`'s `PmkidFail::as_str`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PmfRequired => "pmf_required",
            Self::PmfInvalid => "pmf_invalid",
            Self::NoPskAkm => "no_psk_akm",
            Self::NoKde => "no_kde",
            Self::NoResponse => "no_response",
        }
    }
}

const M1_DIR: &str = "AP→Client";
const REQ_DIR: &str = "Client→AP";
const HARVESTED: &str = "✓ PMKID Harvested";

/// Reasons reached only AFTER we transmit Auth+Assoc, so their tree echoes
/// those branches. PMF / NO_PSK bail before any TX → header + leaf only.
fn after_tx(reason: Option<PmkidFail>) -> bool {
    matches!(reason, Some(PmkidFail::NoResponse) | Some(PmkidFail::NoKde))
}

/// The terminal give-up line (bold-orange `└─╳` leaf), plain text.
fn fail_leaf(reason: Option<PmkidFail>) -> String {
    let (head, why) = match reason {
        Some(PmkidFail::NoKde) => ("No PMKID in M1", "AP does not send PMKID in M1"),
        Some(PmkidFail::NoResponse) => ("M1 never received", "AP did not respond"),
        Some(PmkidFail::PmfRequired) => ("PMF Required", "AP only associates protected clients"),
        Some(PmkidFail::PmfInvalid) => ("PMF Invalid", "contradicting required/capable flags"),
        Some(PmkidFail::NoPskAkm) => ("No PSK", "e.g. SAE-only"),
        None => ("Harvest failed", ""),
    };
    if why.is_empty() { format!(" └─╳ {head}") } else { format!(" └─╳ {head} ({why})") }
}

/// The harvest-tree builders (baseline `pmkid_log.py` module functions).
pub struct PmkidLog;

impl PmkidLog {
    pub fn header(essid: &str) -> String {
        format!("Harvesting PMKID from {essid}")
    }

    pub fn auth_req() -> String {
        format!(" ├─► Auth request ({REQ_DIR})")
    }

    pub fn assoc_req() -> String {
        format!(" ├─► Assoc. request ({REQ_DIR})")
    }

    pub fn m1(has_pmkid: bool) -> String {
        format!(
            " ├─► M1 Message ({M1_DIR}) PMKID{}",
            crate::screens::eapol_aggregate::tick_mark(has_pmkid)
        )
    }

    /// The terminal success line(s) only: the `✓ PMKID Harvested` badge closed by
    /// the `saved/exists: …` leaf (or the badge alone as the closing leaf when
    /// `save_hint` is None). Emitted on its own once progress streams live.
    pub fn verdict_success(save_hint: Option<&str>, psk_badge: Option<&str>) -> Vec<String> {
        if let Some(hint) = save_hint {
            let mut lines = vec![format!(" ├─► {HARVESTED}")];
            if let Some(badge) = psk_badge {
                lines.push(format!(" ├─► {badge}"));
            }
            lines.push(format!(" └─► {hint}"));
            lines
        } else {
            vec![format!(" └─► {HARVESTED}")]
        }
    }

    /// The terminal give-up line only. Emitted on its own once the auth/assoc/M1
    /// branches stream live.
    pub fn verdict_failure(reason: Option<PmkidFail>) -> Vec<String> {
        vec![fail_leaf(reason)]
    }

    /// Header → auth → assoc → `M1 … PMKID✓` → the success verdict. Atomic-dump
    /// form; the streaming path emits `header` + branches + `verdict_success`
    /// separately.
    pub fn render_success(essid: &str, save_hint: Option<&str>) -> Vec<String> {
        let mut lines =
            vec![Self::header(essid), Self::auth_req(), Self::assoc_req(), Self::m1(true)];
        lines.extend(Self::verdict_success(save_hint, None));
        lines
    }

    /// Header, the auth/assoc branches (only for reasons reached after TX), an
    /// `M1 … PMKID✗` branch (NO_KDE only, its M1 arrived KDE-less), then the
    /// failure verdict. Atomic-dump form.
    pub fn render_failure(essid: &str, reason: Option<PmkidFail>) -> Vec<String> {
        let mut lines = vec![Self::header(essid)];
        if after_tx(reason) {
            lines.push(Self::auth_req());
            lines.push(Self::assoc_req());
        }
        if reason == Some(PmkidFail::NoKde) {
            lines.push(Self::m1(false));
        }
        lines.extend(Self::verdict_failure(reason));
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builders_match_baseline_fragments() {
        assert_eq!(PmkidLog::header("cafe"), "Harvesting PMKID from cafe");
        assert_eq!(PmkidLog::auth_req(), " ├─► Auth request (Client→AP)");
        assert_eq!(PmkidLog::assoc_req(), " ├─► Assoc. request (Client→AP)");
        assert_eq!(PmkidLog::m1(true), " ├─► M1 Message (AP→Client) PMKID✓");
        assert_eq!(PmkidLog::m1(false), " ├─► M1 Message (AP→Client) PMKID✗");
    }

    #[test]
    fn fail_strings_match_the_audit_enum() {
        assert_eq!(PmkidFail::PmfRequired.as_str(), "pmf_required");
        assert_eq!(PmkidFail::PmfInvalid.as_str(), "pmf_invalid");
        assert_eq!(PmkidFail::NoPskAkm.as_str(), "no_psk_akm");
        assert_eq!(PmkidFail::NoKde.as_str(), "no_kde");
        assert_eq!(PmkidFail::NoResponse.as_str(), "no_response");
    }

    #[test]
    fn render_success_closes_with_save_leaf() {
        assert_eq!(
            PmkidLog::render_success("cafe", Some("saved: pmkid/cafe-01")),
            vec![
                "Harvesting PMKID from cafe".to_string(),
                " ├─► Auth request (Client→AP)".to_string(),
                " ├─► Assoc. request (Client→AP)".to_string(),
                " ├─► M1 Message (AP→Client) PMKID✓".to_string(),
                " ├─► ✓ PMKID Harvested".to_string(),
                " └─► saved: pmkid/cafe-01".to_string(),
            ]
        );
        // no save hint: the badge alone closes the tree
        assert_eq!(
            PmkidLog::render_success("cafe", None),
            vec![
                "Harvesting PMKID from cafe".to_string(),
                " ├─► Auth request (Client→AP)".to_string(),
                " ├─► Assoc. request (Client→AP)".to_string(),
                " ├─► M1 Message (AP→Client) PMKID✓".to_string(),
                " └─► ✓ PMKID Harvested".to_string(),
            ]
        );
    }

    #[test]
    fn verdict_success_streams_badge_and_psk_branches() {
        assert_eq!(
            PmkidLog::verdict_success(
                Some("exists: pmkid/cafe-01"),
                Some("Saved PSK Still Works (see vault)")
            ),
            vec![
                " ├─► ✓ PMKID Harvested".to_string(),
                " ├─► Saved PSK Still Works (see vault)".to_string(),
                " └─► exists: pmkid/cafe-01".to_string(),
            ]
        );
    }

    #[test]
    fn render_failure_echoes_tx_branches_only_after_tx() {
        // NO_KDE: auth+assoc echoed, M1 branch present (KDE-less)
        assert_eq!(
            PmkidLog::render_failure("cafe", Some(PmkidFail::NoKde)),
            vec![
                "Harvesting PMKID from cafe".to_string(),
                " ├─► Auth request (Client→AP)".to_string(),
                " ├─► Assoc. request (Client→AP)".to_string(),
                " ├─► M1 Message (AP→Client) PMKID✗".to_string(),
                " └─╳ No PMKID in M1 (AP does not send PMKID in M1)".to_string(),
            ]
        );
        // NO_RESPONSE: auth+assoc echoed, no M1 branch
        assert_eq!(
            PmkidLog::render_failure("cafe", Some(PmkidFail::NoResponse)),
            vec![
                "Harvesting PMKID from cafe".to_string(),
                " ├─► Auth request (Client→AP)".to_string(),
                " ├─► Assoc. request (Client→AP)".to_string(),
                " └─╳ M1 never received (AP did not respond)".to_string(),
            ]
        );
        // PMF_REQUIRED: bails before any TX → header + leaf only
        assert_eq!(
            PmkidLog::render_failure("cafe", Some(PmkidFail::PmfRequired)),
            vec![
                "Harvesting PMKID from cafe".to_string(),
                " └─╳ PMF Required (AP only associates protected clients)".to_string(),
            ]
        );
        // None reason: generic give-up leaf
        assert_eq!(PmkidLog::verdict_failure(None), vec![" └─╳ Harvest failed".to_string()]);
    }
}
