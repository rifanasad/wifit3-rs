//! Scanner filter predicates and shared channel formatting.

use wifit3_types::AccessPoint;

/// Security bucket per AP, mirroring the baseline `EncryptionType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncryptionType {
    Open,
    Wep,
    Wpa1,
    Wpa2,
    Wpa3Transition,
    Wpa3,
    Owe,
    Unknown,
}

impl EncryptionType {
    /// Bucket an AP, letting RSN evidence win over the legacy `encryption` string.
    pub fn from_ap(ap: &AccessPoint) -> Self {
        if ap.wpa3 && ap.transition_mode {
            return Self::Wpa3Transition;
        }
        if ap.wpa3 {
            return Self::Wpa3;
        }
        if ap.akms.iter().any(|akm| akm == "OWE") {
            return Self::Owe;
        }
        let enc = ap.encryption.to_ascii_uppercase();
        if enc == "WPA" || enc.starts_with("WPA-") {
            return Self::Wpa1;
        }
        if !ap.akms.is_empty() {
            return Self::Wpa2;
        }
        if enc.is_empty() || enc == "OPEN" || enc == "UNKNOWN" {
            return Self::Open;
        }
        if enc == "WEP" {
            return Self::Wep;
        }
        Self::Unknown
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::Wep => "WEP",
            Self::Wpa1 => "WPA",
            Self::Wpa2 => "WPA2",
            Self::Wpa3Transition => "WPA3_TRANSITION",
            Self::Wpa3 => "WPA3",
            Self::Owe => "OWE",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// ENCRYPT dropdown choices; `Wpa` merges WPA1 + WPA2 like the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EncryptionFilter {
    #[default]
    All,
    Open,
    Wep,
    Wpa,
    Wpa3Transition,
    Wpa3,
}

impl EncryptionFilter {
    pub const ALL: [Self; 6] =
        [Self::All, Self::Open, Self::Wep, Self::Wpa, Self::Wpa3Transition, Self::Wpa3];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Open => "Open",
            Self::Wep => "WEP",
            Self::Wpa => "WPA/2",
            Self::Wpa3Transition => "WPA3→2",
            Self::Wpa3 => "WPA3",
        }
    }

    pub fn matches(self, ap: &AccessPoint) -> bool {
        if self == Self::All {
            return true;
        }
        let kind = EncryptionType::from_ap(ap);
        match self {
            Self::All => true,
            Self::Open => kind == EncryptionType::Open,
            Self::Wep => kind == EncryptionType::Wep,
            Self::Wpa => matches!(kind, EncryptionType::Wpa1 | EncryptionType::Wpa2),
            Self::Wpa3Transition => kind == EncryptionType::Wpa3Transition,
            Self::Wpa3 => kind == EncryptionType::Wpa3,
        }
    }

    pub fn next(self) -> Self {
        let index = Self::ALL.iter().position(|item| *item == self).unwrap_or(0);
        Self::ALL[(index + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let index = Self::ALL.iter().position(|item| *item == self).unwrap_or(0);
        Self::ALL[(index + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

/// Scanner filter state (text, encryption bucket, silenced and min signal).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScanFilter {
    pub text: String,
    pub encryption: EncryptionFilter,
    pub hide_silenced: bool,
    pub min_signal: Option<i32>,
}

impl ScanFilter {
    /// Predicate used by the scanner rows. `ssid_override` lets a hidden AP be
    /// matched by its guessed name just like the baseline.
    pub fn matches(
        &self,
        ap: &AccessPoint,
        silenced: bool,
        nickname: Option<&str>,
        ssid_override: Option<&str>,
    ) -> bool {
        if self.hide_silenced && silenced {
            return false;
        }
        if !self.encryption.matches(ap) {
            return false;
        }
        if let Some(floor) = self.min_signal {
            if ap.signal() <= floor {
                return false;
            }
        }
        if self.text.is_empty() {
            return true;
        }
        let ssid = ssid_override
            .map(str::to_owned)
            .or_else(|| ap.ssid.clone())
            .or_else(|| ap.ssid_displayable.clone())
            .unwrap_or_default();
        let names = format!("{} {}", nickname.unwrap_or(""), ssid);
        text_matches(&self.text, &ap.bssid.to_string(), Some(&names))
    }
}

fn token_matches(token: &str, bssid: &str, ssid: &str) -> bool {
    if token.chars().count() == 1 {
        return ssid.contains(token);
    }
    bssid.contains(token) || ssid.contains(token)
}

/// Whitespace tokens AND-matched case-insensitively; a single-char token hits
/// the SSID/name fields only (baseline rule).
pub fn text_matches(query: &str, bssid: &str, ssid: Option<&str>) -> bool {
    let bssid = bssid.to_lowercase();
    let ssid = ssid.unwrap_or("").to_lowercase();
    query.to_lowercase().split_whitespace().all(|token| token_matches(token, &bssid, &ssid))
}

/// Whether `channel` is a DFS channel (5 GHz, 52..=144).
pub fn is_dfs_channel(channel: u8) -> bool {
    matches!(channel, 52..=64 | 100..=144)
}

/// Channel label shown in the channel filter dialog.
pub fn format_channel_label(channel: u8) -> String {
    let band = if channel <= 14 {
        "2.4 GHz"
    } else if is_dfs_channel(channel) {
        "DFS"
    } else {
        "5 GHz"
    };
    format!("CH {channel:>3}   ({band})")
}
