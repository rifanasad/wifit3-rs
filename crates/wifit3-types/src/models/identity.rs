//! Access-point identity evidence resolution, mirrored from `wifit3.models.identity`.

use std::collections::BTreeMap;

use crate::error::{Result, Wifit3Error};

const DUMMY_STRINGS: &[&str] = &[
    "0",
    "00000000",
    "12345",
    "123456",
    "12345678",
    "1.0",
    "n/a",
    "na",
    "none",
    "default",
    "unknown",
    "null",
    "undefined",
    "generic",
    "string",
    "wi-fi protected setup router",
    "wifi protected setup router",
    "wps router",
    "ralink wireless access point",
    "ralink wireless ap",
    "ralinkaps",
    "realtek wireless access point",
    "realtek wireless ap",
];

const SILICON_ODMS: &[&str] = &[
    "Ralink",
    "Realtek",
    "Celeno",
    "Broadcom",
    "MediaTek",
    "Qualcomm Atheros",
];

/// Origin of identity evidence, ordered by priority (M1 over beacon over OUI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdSource {
    WscM1 = 1,
    WscBeacon = 2,
    Oui = 3,
}

impl IdSource {
    pub const PRIORITY: [Self; 3] = [Self::WscM1, Self::WscBeacon, Self::Oui];

    pub const fn label(self) -> &'static str {
        match self {
            Self::WscM1 => "WSC M1",
            Self::WscBeacon => "WSC Beacon",
            Self::Oui => "IEEE OUI",
        }
    }
}

/// Standardized identity attribute keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdKey {
    Manufacturer,
    ModelName,
    ModelNumber,
    DeviceName,
    DeviceType,
    SerialNumber,
}

/// Strip whitespace/NULs and reject baseline placeholder strings.
pub fn clean_text(value: Option<&str>) -> Option<String> {
    let value = value?;
    let cleaned = value.trim().trim_matches('\0');
    if cleaned.is_empty() || cleaned.chars().all(|c| c == '?') {
        return None;
    }
    if DUMMY_STRINGS.contains(&cleaned.to_lowercase().as_str()) {
        return None;
    }
    Some(cleaned.to_string())
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    for (index, _) in haystack.match_indices(needle) {
        let end = index + needle.len();
        let start_ok = match haystack[..index].chars().next_back() {
            Some(c) => !is_word_char(c),
            None => true,
        };
        let end_ok = match haystack[end..].chars().next() {
            Some(c) => !is_word_char(c),
            None => true,
        };
        if start_ok && end_ok {
            return true;
        }
    }
    false
}

fn canonical_match(lower: &str) -> Option<&'static str> {
    if contains_word(lower, "asus") || contains_word(lower, "asustek") {
        return Some("ASUS");
    }
    if contains_word(lower, "netgear") {
        return Some("Netgear");
    }
    if ["tp-link", "tp link", "tplink"].iter().any(|n| contains_word(lower, n)) {
        return Some("TP-Link");
    }
    if contains_word(lower, "cisco") {
        return Some("Cisco");
    }
    if contains_word(lower, "linksys") {
        return Some("Linksys");
    }
    if ["d-link", "d link", "dlink"].iter().any(|n| contains_word(lower, n)) {
        return Some("D-Link");
    }
    if contains_word(lower, "belkin") {
        return Some("Belkin");
    }
    if contains_word(lower, "kaon") {
        return Some("Kaon");
    }
    if contains_word(lower, "mikrotik") || contains_word(lower, "routerboard") {
        return Some("MikroTik");
    }
    if contains_word(lower, "ubiquiti") {
        return Some("Ubiquiti");
    }
    if contains_word(lower, "technicolor") {
        return Some("Technicolor");
    }
    if contains_word(lower, "avm") || lower.contains("audiovisuelles marketing") {
        return Some("AVM");
    }
    if contains_word(lower, "amv") || lower.contains("amv audio") {
        return Some("AMV");
    }
    if contains_word(lower, "epson") {
        return Some("Epson");
    }
    if contains_word(lower, "apple") {
        return Some("Apple");
    }
    if contains_word(lower, "ralink") {
        return Some("Ralink");
    }
    if contains_word(lower, "nokia") {
        return Some("Nokia");
    }
    if contains_word(lower, "hp")
        || ["hewlett-packard", "hewlett packard", "hewlettpackard"]
            .iter()
            .any(|n| contains_word(lower, n))
    {
        return Some("HP");
    }
    if contains_word(lower, "commscope") {
        return Some("CommScope");
    }
    if contains_word(lower, "jensen") {
        return Some("Jensen");
    }
    None
}

/// Canonical vendor name for a WSC/beacon/OUI vendor string.
pub fn canonical_vendor(name: Option<&str>) -> Option<String> {
    let cleaned = clean_text(name)?;
    let lower = cleaned.to_lowercase();
    Some(canonical_match(&lower).unwrap_or(cleaned.as_str()).to_string())
}

fn is_silicon_odm(value: &str) -> bool {
    SILICON_ODMS.contains(&value)
}

/// Optional attribute bundle used when initializing/updating identity evidence.
#[derive(Debug, Clone, Default)]
pub struct IdentityAttrs {
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub device_name: Option<String>,
    pub serial_number: Option<String>,
    pub device_type: Option<String>,
}

impl IdentityAttrs {
    pub fn is_empty(&self) -> bool {
        self.manufacturer.is_none()
            && self.model_name.is_none()
            && self.model_number.is_none()
            && self.device_name.is_none()
            && self.serial_number.is_none()
            && self.device_type.is_none()
    }
}

/// Multi-source identity evidence store for an access point.
#[derive(Debug, Clone, Default)]
pub struct ApIdentity {
    evidence: BTreeMap<(IdKey, IdSource), String>,
}

impl ApIdentity {
    pub const fn new() -> Self {
        Self { evidence: BTreeMap::new() }
    }

    pub fn try_new(source: Option<IdSource>, attrs: &IdentityAttrs) -> Result<Self> {
        let mut identity = Self::new();
        if !attrs.is_empty() {
            let source = source.ok_or_else(|| {
                Wifit3Error::Message(
                    "IdSource must be specified when initializing ApIdentity with attributes"
                        .to_string(),
                )
            })?;
            identity.update(source, attrs);
        }
        Ok(identity)
    }

    /// Store cleaned evidence for a source and key. `None`/dummy values are ignored.
    pub fn set(&mut self, source: IdSource, key: IdKey, value: Option<&str>) {
        let Some(cleaned) = clean_text(value) else { return };
        let cleaned = if key == IdKey::Manufacturer {
            canonical_vendor(Some(&cleaned)).unwrap_or(cleaned)
        } else {
            cleaned
        };
        self.evidence.insert((key, source), cleaned);
    }

    pub fn update(&mut self, source: IdSource, attrs: &IdentityAttrs) {
        let pairs = [
            (IdKey::Manufacturer, attrs.manufacturer.as_deref()),
            (IdKey::ModelName, attrs.model_name.as_deref()),
            (IdKey::ModelNumber, attrs.model_number.as_deref()),
            (IdKey::DeviceName, attrs.device_name.as_deref()),
            (IdKey::SerialNumber, attrs.serial_number.as_deref()),
            (IdKey::DeviceType, attrs.device_type.as_deref()),
        ];
        for (key, value) in pairs {
            if value.is_some() {
                self.set(source, key, value);
            }
        }
    }

    pub fn get(&self, key: IdKey) -> (Option<&str>, Option<IdSource>) {
        for source in IdSource::PRIORITY {
            if let Some(value) = self.evidence.get(&(key, source)) {
                return (Some(value.as_str()), Some(source));
            }
        }
        (None, None)
    }

    pub fn get_source_value(&self, key: IdKey, source: IdSource) -> Option<&str> {
        self.evidence.get(&(key, source)).map(String::as_str)
    }

    pub fn has_source(&self, source: IdSource) -> bool {
        self.evidence.keys().any(|(_, item_source)| *item_source == source)
    }

    pub fn manufacturer(&self) -> Option<&str> {
        let (value, _) = self.get(IdKey::Manufacturer);
        let value = value?;
        if is_silicon_odm(value) {
            let oui = self.get_source_value(IdKey::Manufacturer, IdSource::Oui);
            if let Some(oui) = oui.filter(|oui| !is_silicon_odm(oui)) {
                return Some(oui);
            }
        }
        Some(value)
    }

    pub fn manufacturer_source(&self) -> Option<IdSource> {
        let (value, source) = self.get(IdKey::Manufacturer);
        if let Some(value) = value {
            if is_silicon_odm(value) {
                let oui = self.get_source_value(IdKey::Manufacturer, IdSource::Oui);
                if oui.is_some_and(|oui| !is_silicon_odm(oui)) {
                    return Some(IdSource::Oui);
                }
            }
        }
        source
    }

    pub fn model_name(&self) -> Option<&str> {
        self.get(IdKey::ModelName).0
    }

    pub fn model_number(&self) -> Option<&str> {
        self.get(IdKey::ModelNumber).0
    }

    pub fn device_name(&self) -> Option<&str> {
        self.get(IdKey::DeviceName).0
    }

    pub fn serial_number(&self) -> Option<&str> {
        self.get(IdKey::SerialNumber).0
    }

    pub fn device_type(&self) -> Option<&str> {
        self.get(IdKey::DeviceType).0
    }

    fn valid_model(&self, value: Option<&str>) -> bool {
        let Some(value) = value else { return false };
        if self
            .manufacturer()
            .is_some_and(|m| value.trim().to_lowercase() == m.trim().to_lowercase())
        {
            return false;
        }
        true
    }

    pub fn model(&self) -> Option<&str> {
        if self.valid_model(self.model_name()) {
            return self.model_name();
        }
        if self.valid_model(self.model_number()) {
            return self.model_number();
        }
        if self.valid_model(self.device_name()) {
            return self.device_name();
        }
        None
    }

    pub fn model_source(&self) -> Option<IdSource> {
        if self.valid_model(self.model_name()) {
            return self.get(IdKey::ModelName).1;
        }
        if self.valid_model(self.model_number()) {
            return self.get(IdKey::ModelNumber).1;
        }
        if self.valid_model(self.device_name()) {
            return self.get(IdKey::DeviceName).1;
        }
        None
    }

    fn name_summary(&self) -> String {
        let manufacturer = match self.manufacturer() {
            Some(value) => value,
            None => return self.model().unwrap_or("").to_string(),
        };
        let model = match self.model() {
            Some(value) => value,
            None => return manufacturer.to_string(),
        };
        let mfr_lower = manufacturer.to_lowercase();
        let model_lower = model.to_lowercase();
        let first_word = mfr_lower.split_whitespace().next().unwrap_or(&mfr_lower);
        if model_lower.contains(&mfr_lower) || model_lower.starts_with(first_word) {
            model.to_string()
        } else {
            format!("{manufacturer} {model}")
        }
    }

    pub fn summary(&self) -> String {
        let base = self.name_summary();
        match self.device_type() {
            Some(device_type) if !device_type.is_empty() => {
                format!("{base} ({device_type})").trim().to_string()
            }
            _ => base,
        }
    }
}

/// Client-side fingerprint result (emoji + display label).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientIdentity {
    pub emoji: String,
    pub label: String,
}

impl ClientIdentity {
    pub fn new(emoji: impl Into<String>, label: impl Into<String>) -> Self {
        Self { emoji: emoji.into(), label: label.into() }
    }
}
