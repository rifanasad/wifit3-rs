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

pub fn epoch_sort_key(epoch: Option<i64>) -> (bool, i64) {
    (epoch.is_some(), epoch.unwrap_or(0))
}

pub const MONTHS: [&str; 12] =
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Days since 1970-01-01 to `(year, month, day)` (Howard Hinnant's civil calendar).
pub fn civil_date(epoch: i64) -> (i64, u32, u32) {
    let days = epoch.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

pub fn year_day(epoch: i64) -> i64 {
    let (year, _, day) = civil_date(epoch);
    let start = days_from_civil(year, 1, 1);
    epoch.div_euclid(86_400) - start + day as i64 - 1
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month as i64 - 3 } else { month as i64 + 9 };
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn clock_hhmm(epoch: i64) -> String {
    let secs = epoch.rem_euclid(86_400);
    format!("{:02}:{:02}", secs / 3600, (secs % 3600) / 60)
}

/// `today  19:37`, `Oct 22 19:37`, `Oct 22 2025`; `no date` for None (UTC civil).
pub fn date_text_at(epoch: Option<i64>, now: i64) -> String {
    let Some(epoch) = epoch else {
        return "no date".to_string();
    };
    let (year, month, day) = civil_date(epoch);
    let (now_year, _, _) = civil_date(now);
    if year != now_year {
        return format!("{} {day:02} {year}", MONTHS[month as usize - 1]);
    }
    if year_day(epoch) == year_day(now) {
        return format!("today  {}", clock_hhmm(epoch));
    }
    format!("{} {day:02} {}", MONTHS[month as usize - 1], clock_hhmm(epoch))
}

pub fn date_text(epoch: Option<i64>) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    date_text_at(epoch, now)
}
