//! Typed modal outputs for the Focus campaign launch flows.
//!
//! Each struct mirrors the baseline dataclass the corresponding Textual modal
//! dismisses with (`WpsInput`, `EvilTwinInput`, `EnterpriseInput`,
//! `PortalInput`, `DecloakInput`). The interface is a [`HostIface`] name
//! (`host_iface: String`) rather than a live driver object so the campaign
//! controller can resolve it later through its own pool.

#[derive(Debug, Clone, PartialEq)]
pub struct WpsSettings {
    pub relentless: bool,
    pub attempt_delay: f64,
    pub max_lock_wait: f64,
}

impl Default for WpsSettings {
    fn default() -> Self {
        Self { relentless: false, attempt_delay: 0.0, max_lock_wait: 360.0 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PuntMode {
    Deauth,
    Csa,
    Btm,
}

impl PuntMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deauth => "deauth",
            Self::Csa => "csa",
            Self::Btm => "btm",
        }
    }
}

/// Default modes for an AP: CSA alone when robust frames are blocked (PMF
/// required or invalid), otherwise all three in deauth, csa, btm order.
pub fn default_punt_modes(ap: &wifit3_types::AccessPoint) -> Vec<PuntMode> {
    use wifit3_types::PmfPosture;
    if matches!(ap.pmf_posture(), PmfPosture::Required | PmfPosture::Invalid) {
        vec![PuntMode::Csa]
    } else {
        vec![PuntMode::Deauth, PuntMode::Csa, PuntMode::Btm]
    }
}

/// Decoy channel for a CSA: the AP's own band, never the channel it is on.
pub fn csa_target_channel(ap_channel: u8) -> u8 {
    if ap_channel > 14 {
        if ap_channel == 36 { 40 } else { 36 }
    } else if ap_channel == 1 {
        6
    } else {
        1
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct EvilTwinInput {
    pub twin_iface: Option<String>,
    pub punt_iface: Option<String>,
    pub twin_channel: u8,
    pub twin_bssid: String,
    pub punt_modes: Vec<PuntMode>,
    pub csa_channel: Option<u8>,
    pub punt_period_sec: Option<f64>,
    pub punt_once: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EnterpriseInput {
    pub host_iface: Option<String>,
    pub host_channel: u8,
    pub host_bssid: String,
    pub inner_strategy: String,
    pub strategy: String,
}

impl EnterpriseInput {
    pub fn new(
        host_iface: Option<String>,
        host_channel: u8,
        host_bssid: String,
        inner_strategy: &str,
    ) -> Self {
        Self {
            host_iface,
            host_channel,
            host_bssid,
            inner_strategy: inner_strategy.to_string(),
            strategy: "peap".to_string(),
        }
    }
}

pub const DEFAULT_PORTAL_TITLE: &str = "Sign in to Wi-Fi";
pub const DEFAULT_PORTAL_MESSAGE: &str = "Enter the Wi-Fi password to continue.";
pub const DEFAULT_PORTAL_BUTTON_TEXT: &str = "Connect";

#[derive(Debug, Clone, PartialEq)]
pub struct PortalInput {
    pub host_iface: Option<String>,
    pub host_channel: u8,
    pub host_bssid: String,
    pub title: String,
    pub message: String,
    pub button_text: String,
    pub redirect_url: String,
    pub portal_dir: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecloakInput {
    pub candidate_ssids: Vec<String>,
    pub use_directed_probe: bool,
    pub use_broadcast_probe: bool,
    pub use_authassoc_probe: bool,
}

impl Default for DecloakInput {
    fn default() -> Self {
        Self {
            candidate_ssids: Vec::new(),
            use_directed_probe: true,
            use_broadcast_probe: false,
            use_authassoc_probe: false,
        }
    }
}

/// What a campaign start carries; the baseline `CampaignControls.start`
/// takes these as keyword arguments, one per campaign constructor.
#[derive(Debug, Clone, PartialEq)]
pub enum CampaignInput {
    None,
    Wps(WpsSettings),
    EvilTwin(EvilTwinInput),
    Enterprise(EnterpriseInput),
    Portal(PortalInput),
    Decloak(DecloakInput),
    Verify { key_type: wifit3_types::CaptureType, value: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifit3_types::{AccessPoint, Bssid};

    fn ap(channel: u8, pmf_capable: bool, pmf_required: bool) -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse("00:00:00:00:00:01").expect("bssid"));
        ap.channel = channel.into();
        ap.pmf_capable = pmf_capable;
        ap.pmf_required = pmf_required;
        ap
    }

    #[test]
    fn default_punt_modes_blocks_robust_frames_under_pmf() {
        assert_eq!(
            default_punt_modes(&ap(6, false, false)),
            vec![PuntMode::Deauth, PuntMode::Csa, PuntMode::Btm]
        );
        assert_eq!(default_punt_modes(&ap(6, true, true)), vec![PuntMode::Csa]);
        assert_eq!(default_punt_modes(&ap(6, false, true)), vec![PuntMode::Csa]);
        assert_eq!(
            default_punt_modes(&ap(6, true, false)),
            vec![PuntMode::Deauth, PuntMode::Csa, PuntMode::Btm]
        );
    }

    #[test]
    fn csa_target_channel_picks_decoy_in_same_band() {
        assert_eq!(csa_target_channel(1), 6);
        assert_eq!(csa_target_channel(6), 1);
        assert_eq!(csa_target_channel(36), 40);
        assert_eq!(csa_target_channel(40), 36);
        assert_eq!(csa_target_channel(149), 36);
    }

    #[test]
    fn declarative_defaults_match_baseline() {
        let decloak = DecloakInput::default();
        assert!(decloak.use_directed_probe);
        assert!(!decloak.use_broadcast_probe);
        assert!(!decloak.use_authassoc_probe);
        let wps = WpsSettings::default();
        assert!(!wps.relentless);
        assert_eq!(wps.attempt_delay, 0.0);
        assert_eq!(wps.max_lock_wait, 360.0);
        assert_eq!(PuntMode::Deauth.as_str(), "deauth");
    }
}
