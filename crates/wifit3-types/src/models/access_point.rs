//! Scan-registry access-point model, mirrored from `wifit3.models.access_point`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::dot11::{
    AKM_OWE, ChannelSwitchAnnouncement, ENTERPRISE_AKM_SUITES, PmfPosture, SAE_AKM_SUITES,
    SaeCommit, SaeCommitStatus, SaePwe,
};
use crate::models::handshake::EapolHandshake;
use crate::models::identity::{ApIdentity, IdKey, IdSource};
use crate::newtypes::{Bssid, Channel, MacAddress, SsidBytes, Timestamp};

pub const MEDIATEK_CHIPSET: &str = "MediaTek";

/// WEP IV counter for one AP: unique IVs seen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WepStats {
    pub unique_ivs: u64,
}

impl WepStats {
    pub const fn new() -> Self {
        Self { unique_ivs: 0 }
    }
}

/// Kind of a saved capture artifact, one member per on-disk file kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CaptureType {
    Hs,
    Pmkid,
    Sae,
    Wep,
    WpsPin,
    WpsPbc,
    WpaPsk,
}

/// Plan §22.4 type name.
pub type CaptureKind = CaptureType;

impl CaptureType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hs => "HS",
            Self::Pmkid => "PMKID",
            Self::Sae => "SAE",
            Self::Wep => "WEP",
            Self::WpsPin => "WPS_PIN",
            Self::WpsPbc => "WPS_PBC",
            Self::WpaPsk => "WPA_PSK",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "HS" => Some(Self::Hs),
            "PMKID" => Some(Self::Pmkid),
            "SAE" => Some(Self::Sae),
            "WEP" => Some(Self::Wep),
            "WPS_PIN" => Some(Self::WpsPin),
            "WPS_PBC" => Some(Self::WpsPbc),
            "WPA_PSK" => Some(Self::WpaPsk),
            _ => None,
        }
    }
}

impl std::fmt::Display for CaptureType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub const WPS_CAPTURE_TYPES: [CaptureType; 2] = [CaptureType::WpsPin, CaptureType::WpsPbc];
pub const HASHLINE_CAPTURE_TYPES: [CaptureType; 2] = [CaptureType::Hs, CaptureType::Pmkid];
pub const PSK_CAPTURE_TYPES: [CaptureType; 3] =
    [CaptureType::WpaPsk, CaptureType::WpsPin, CaptureType::WpsPbc];
pub const AP_RECOVERED_CAPTURE_TYPES: [CaptureType; 3] =
    [CaptureType::Wep, CaptureType::WpsPin, CaptureType::WpsPbc];

/// Display label for a stored credential kind (`WPS PIN 12345670`).
pub const fn credential_name(kind: CaptureType) -> Option<&'static str> {
    match kind {
        CaptureType::WpaPsk => Some("PSK"),
        CaptureType::WpsPin => Some("WPS PIN"),
        CaptureType::Wep => Some("WEP key"),
        _ => None,
    }
}

/// One previously-saved capture artifact found under `captures/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedCapture {
    pub capture_type: CaptureType,
    pub timestamp: Timestamp,
    pub path: String,
    pub bssid: Bssid,
    pub value: Option<String>,
    pub ssid: Option<String>,
    pub pin: Option<String>,
    pub ssid_bytes: Option<SsidBytes>,
}

impl PersistedCapture {
    pub const fn kind(&self) -> CaptureType {
        self.capture_type
    }
}

/// Access point observed by the scanner.
#[derive(Debug, Clone)]
pub struct AccessPoint {
    pub bssid: Bssid,
    pub ssid: Option<String>,
    /// The SSID element as sent; hashlines and frames use this, not `ssid`.
    pub ssid_bytes: Option<SsidBytes>,
    /// What the UI shows: `displayable_ssid(ssid_bytes)`.
    pub ssid_displayable: Option<String>,
    /// NUL count of a hidden beacon's SSID element.
    pub hidden_ssid_len: Option<usize>,
    pub channel: Channel,
    pub encryption: String,
    pub akms: Vec<String>,
    pub akm_suites: Vec<u8>,
    pub rsn_valid: bool,
    pub vendor_akm_offered: bool,
    pub pairwise_cipher: Option<String>,
    pub beacons: u64,
    pub last_seen: f64,
    pub wpa3: bool,
    pub transition_mode: bool,
    pub sae_pwe: SaePwe,
    pub pmf_capable: bool,
    pub pmf_required: bool,
    pub beacon_protection: bool,
    pub channel_switch: Option<ChannelSwitchAnnouncement>,
    pub observed_eap_methods: BTreeSet<u8>,
    pub observed_sae_methods: BTreeSet<SaeCommitStatus>,
    pub chipset: Option<String>,
    pub wps: bool,
    pub wps_locked: bool,
    pub wps_version: Option<String>,
    pub wps_config_methods: u16,
    pub wps_device_password_id: Option<u16>,
    pub identity: ApIdentity,
    pub wps_selected_registrar: bool,
    pub last_beacon_frame: Option<Vec<u8>>,
    pub last_beacon_time: f64,
    pub rsn_ie: Option<Vec<u8>>,
    pub decloak_method: Option<String>,
    pub decloak_reveal_frame: Option<Vec<u8>>,
    pub siblings: Vec<Bssid>,
    pub handshakes: BTreeMap<MacAddress, EapolHandshake>,
    pub sae_commits: BTreeMap<String, SaeCommit>,
    pub wep: Option<WepStats>,
    pub wep_key: Option<Vec<u8>>,
    pub wps_pbc_psk: Option<String>,
    pub wps_pin: Option<String>,
    pub wps_pin_psk: Option<String>,
    pub signal_by_card: BTreeMap<String, i32>,
    pub signal_history: BTreeMap<String, VecDeque<i32>>,
}

fn epoch_seconds_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

impl AccessPoint {
    pub fn new(bssid: Bssid) -> Self {
        Self {
            bssid,
            ssid: None,
            ssid_bytes: None,
            ssid_displayable: None,
            hidden_ssid_len: None,
            channel: Channel::new(1),
            encryption: "Unknown".to_string(),
            akms: Vec::new(),
            akm_suites: Vec::new(),
            rsn_valid: false,
            vendor_akm_offered: false,
            pairwise_cipher: None,
            beacons: 0,
            last_seen: epoch_seconds_now(),
            wpa3: false,
            transition_mode: false,
            sae_pwe: SaePwe::HuntAndPeckOnly,
            pmf_capable: false,
            pmf_required: false,
            beacon_protection: false,
            channel_switch: None,
            observed_eap_methods: BTreeSet::new(),
            observed_sae_methods: BTreeSet::new(),
            chipset: None,
            wps: false,
            wps_locked: false,
            wps_version: None,
            wps_config_methods: 0,
            wps_device_password_id: None,
            identity: ApIdentity::new(),
            wps_selected_registrar: false,
            last_beacon_frame: None,
            last_beacon_time: 0.0,
            rsn_ie: None,
            decloak_method: None,
            decloak_reveal_frame: None,
            siblings: Vec::new(),
            handshakes: BTreeMap::new(),
            sae_commits: BTreeMap::new(),
            wep: None,
            wep_key: None,
            wps_pbc_psk: None,
            wps_pin: None,
            wps_pin_psk: None,
            signal_by_card: BTreeMap::new(),
            signal_history: BTreeMap::new(),
        }
    }

    /// Mirror Python `__post_init__` SSID derivation:
    /// - absent bytes are derived from a non-empty `ssid` as UTF-8;
    /// - absent display text is derived from present bytes (including empty bytes).
    pub fn finalize_ssid(&mut self) {
        if self.ssid_bytes.is_none() {
            self.ssid_bytes = self
                .ssid
                .as_deref()
                .filter(|ssid| !ssid.is_empty())
                .map(|ssid| SsidBytes::new(ssid.as_bytes()));
        }
        if self.ssid_displayable.is_none() {
            self.ssid_displayable = self.ssid_bytes.as_ref().map(SsidBytes::displayable);
        }
    }

    /// Seed the OUI manufacturer source when no OUI evidence exists yet.
    ///
    /// The caller supplies the lookup result so this crate does not depend on
    /// `wifit3-fingerprint`; `vendor` is expected to be the raw or canonical
    /// vendor (canonicalisation happens here like the baseline).
    pub fn seed_oui_vendor(&mut self, vendor: Option<&str>) {
        let Some(vendor) = vendor else { return };
        if self.identity.get_source_value(IdKey::Manufacturer, IdSource::Oui).is_some() {
            return;
        }
        self.identity.set(IdSource::Oui, IdKey::Manufacturer, Some(vendor));
    }

    pub fn with_ssid(mut self, ssid: Option<&str>) -> Self {
        self.ssid = ssid.map(str::to_string);
        self.finalize_ssid();
        self
    }

    pub fn with_ssid_bytes(mut self, bytes: Option<SsidBytes>) -> Self {
        self.ssid_bytes = bytes;
        self.finalize_ssid();
        self
    }

    pub fn with_oui_vendor(mut self, vendor: Option<&str>) -> Self {
        self.seed_oui_vendor(vendor);
        self
    }

    /// Strongest smoothed RSSI across cards; -100 when no card has reported yet.
    pub fn signal(&self) -> i32 {
        self.signal_by_card.values().copied().max().unwrap_or(-100)
    }

    pub fn wps_pbc_active(&self) -> bool {
        self.wps && self.wps_selected_registrar && self.wps_device_password_id == Some(0x0004)
    }

    pub fn is_hidden(&self) -> bool {
        self.ssid_bytes.is_none()
    }

    pub fn pmf_posture(&self) -> PmfPosture {
        PmfPosture::from_bits(self.pmf_capable, self.pmf_required)
    }

    pub fn set_wep_key(&mut self, key: Option<Vec<u8>>) {
        self.wep_key = key;
    }
}

/// True when every advertised AKM is 802.1X/EAP or FILS.
pub fn eap_only(ap: &AccessPoint) -> bool {
    !ap.akm_suites.is_empty()
        && !ap.vendor_akm_offered
        && ap.akm_suites.iter().all(|suite| ENTERPRISE_AKM_SUITES.contains(suite))
}

/// True when every advertised AKM is 802.1X/EAP, FILS or OWE.
pub fn no_passphrase(ap: &AccessPoint) -> bool {
    !ap.akm_suites.is_empty()
        && !ap.vendor_akm_offered
        && ap
            .akm_suites
            .iter()
            .all(|suite| ENTERPRISE_AKM_SUITES.contains(suite) || *suite == AKM_OWE)
}

/// True when the AP is WPA3/SAE and has a MediaTek chipset.
pub fn is_mediatek_sae(ap: &AccessPoint) -> bool {
    ap.chipset.as_deref() == Some(MEDIATEK_CHIPSET)
        && ap.akm_suites.iter().any(|suite| SAE_AKM_SUITES.contains(suite))
}
