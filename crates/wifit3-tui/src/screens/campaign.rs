//! Focus campaign descriptors: hotkeys, visibility and eligibility rules.
//!
//! Mirrors the baseline `Campaign.visible` / `ineligible_reason` checks that
//! gate the Focus screen's attack buttons without requiring a live radio.

use wifit3_types::{
    AKM_PSK, AccessPoint, ENTERPRISE_AKM_SUITES, PSK_AKM_SUITES, PmfPosture, SAE_AKM_SUITES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Campaign {
    Wep,
    Deauth,
    Pmkid,
    WpsPin,
    WpsPbc,
    EvilTwin,
    Enterprise,
    Portal,
    Decloak,
}

impl Campaign {
    pub const ALL: [Self; 9] = [
        Self::Wep,
        Self::Deauth,
        Self::Pmkid,
        Self::WpsPin,
        Self::WpsPbc,
        Self::EvilTwin,
        Self::Enterprise,
        Self::Portal,
        Self::Decloak,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::Wep => "wep",
            Self::Deauth => "deauth",
            Self::Pmkid => "pmkid",
            Self::WpsPin => "wps-pin",
            Self::WpsPbc => "wps-pbc",
            Self::EvilTwin => "eviltwin",
            Self::Enterprise => "enterprise",
            Self::Portal => "portal",
            Self::Decloak => "decloak",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|campaign| campaign.id() == id)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Wep => "ARP Replay",
            Self::Deauth => "AutoDeauth",
            Self::Pmkid => "PMKID",
            Self::WpsPin => "WPS PIN",
            Self::WpsPbc => "WPS PBC",
            Self::EvilTwin => "EvilTwin",
            Self::Enterprise => "Enterprise",
            Self::Portal => "Portal",
            Self::Decloak => "Decloak",
        }
    }

    pub fn hotkey(self) -> char {
        match self {
            Self::Wep => 'r',
            Self::Deauth => 'D',
            Self::Pmkid => 'p',
            Self::WpsPin => 'i',
            Self::WpsPbc => 'w',
            Self::EvilTwin => 'e',
            Self::Enterprise => 'E',
            Self::Portal => 'o',
            Self::Decloak => 'h',
        }
    }

    pub fn visible(self, ap: &AccessPoint) -> bool {
        let enc = ap.encryption.to_ascii_uppercase();
        match self {
            Self::Wep => enc == "WEP",
            Self::Deauth => ap.akm_suites.iter().any(|suite| PSK_AKM_SUITES.contains(suite)),
            Self::Pmkid => {
                let harvestable = ap.akm_suites.contains(&AKM_PSK) && ap.rsn_valid;
                let unconfirmed = ap.akm_suites.is_empty()
                    && (ap.encryption.is_empty() || ap.encryption == "Unknown");
                harvestable || unconfirmed
            }
            Self::WpsPin | Self::WpsPbc => enc != "WEP" && ap.wps,
            Self::EvilTwin | Self::Portal => {
                ap.ssid.as_deref().is_some_and(|ssid| !ssid.is_empty()) && !ap.akm_suites.is_empty()
            }
            Self::Enterprise => {
                ap.ssid.as_deref().is_some_and(|ssid| !ssid.is_empty())
                    && ap.akm_suites.iter().any(|suite| ENTERPRISE_AKM_SUITES.contains(suite))
            }
            Self::Decloak => ap.is_hidden(),
        }
    }

    pub fn ineligible_reason(self, ap: &AccessPoint) -> Option<&'static str> {
        let hidden = "hidden SSID: can't associate";
        match self {
            Self::Wep => ap.is_hidden().then_some(hidden),
            Self::Deauth => (pmf_required_or_invalid(ap) && ap.last_beacon_frame.is_none())
                .then_some("PMF required or invalid: CSA needs a captured beacon"),
            Self::Pmkid => {
                if ap.is_hidden() {
                    Some(hidden)
                } else if ap.akm_suites.contains(&AKM_PSK) {
                    None
                } else {
                    Some("encryption not confirmed yet (no beacon RSN)")
                }
            }
            Self::WpsPin => {
                if ap.is_hidden() {
                    Some(hidden)
                } else if ap.wps_locked {
                    Some("WPS locked")
                } else {
                    None
                }
            }
            Self::WpsPbc => ap.is_hidden().then_some(hidden),
            Self::EvilTwin | Self::Portal => {
                let passphrase = ap
                    .akm_suites
                    .iter()
                    .any(|suite| PSK_AKM_SUITES.contains(suite) || SAE_AKM_SUITES.contains(suite));
                if !passphrase {
                    Some("Needs a PSK or SAE network")
                } else if !ap.rsn_valid {
                    Some("Needs a WPA2/WPA3 network")
                } else if ap.last_beacon_frame.is_none() {
                    Some("no beacon captured yet")
                } else {
                    None
                }
            }
            Self::Enterprise => {
                let enterprise =
                    ap.akm_suites.iter().any(|suite| ENTERPRISE_AKM_SUITES.contains(suite));
                if !enterprise {
                    Some("Needs an enterprise (802.1X) network")
                } else if !ap.rsn_valid {
                    Some("Needs a WPA2/WPA3 network")
                } else if ap.last_beacon_frame.is_none() {
                    Some("no beacon captured yet")
                } else {
                    None
                }
            }
            Self::Decloak => None,
        }
    }
}

/// PMF Required or Invalid posture (baseline `ap.pmf_posture in
/// (PmfPosture.REQUIRED, PmfPosture.INVALID)`); shared by the Deauth
/// eligibility rule and the focus `deauth_blocked` predicate.
pub fn pmf_required_or_invalid(ap: &AccessPoint) -> bool {
    matches!(ap.pmf_posture(), PmfPosture::Required | PmfPosture::Invalid)
}
