//! MAC/OUI fingerprinting backed by the embedded vendor dataset.
//!
//! Mirrors `wifit3.id.common` / `wifit3.id.vendors` / `wifit3.models.identity`:
//! longest-prefix lookup (9, 7, 6 hex chars) and canonical vendor normalisation.

pub mod client;
pub mod frame;
mod generated_data;
pub mod product;
pub mod scan;
pub mod ssid;

pub use client::{fingerprint, fingerprint_client};
pub use generated_data::*;
pub use product::{
    CHIP_MAKER_VIDS, OUI_VENDOR_PATTERNS, display_name, oui_vendor_pattern, resolve_product,
};
pub use ssid::strip_suffix;

use std::collections::HashMap;
use std::sync::OnceLock;

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

const PREFIX_LENGTHS: [usize; 3] = [9, 7, 6];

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

/// Ordered canonical-vendor rules: (word-bounded needles, substring needles, canonical name).
const CANONICAL_RULES: &[(&[&str], &[&str], &str)] = &[
    (&["asus", "asustek"], &[], "ASUS"),
    (&["netgear"], &[], "Netgear"),
    (&["tp-link", "tp link", "tplink"], &[], "TP-Link"),
    (&["cisco"], &[], "Cisco"),
    (&["linksys"], &[], "Linksys"),
    (&["d-link", "d link", "dlink"], &[], "D-Link"),
    (&["belkin"], &[], "Belkin"),
    (&["kaon"], &[], "Kaon"),
    (&["mikrotik", "routerboard", "routerboard.com"], &[], "MikroTik"),
    (&["ubiquiti"], &[], "Ubiquiti"),
    (&["technicolor"], &[], "Technicolor"),
    (&["avm"], &["audiovisuelles marketing"], "AVM"),
    (&["amv"], &["amv audio"], "AMV"),
    (&["epson"], &[], "Epson"),
    (&["apple"], &[], "Apple"),
    (&["ralink"], &[], "Ralink"),
    (&["nokia"], &[], "Nokia"),
    (&["hewlett-packard", "hewlett packard", "hewlettpackard", "hp"], &[], "HP"),
    (&["commscope"], &[], "CommScope"),
    (&["jensen"], &[], "Jensen"),
];

/// In-memory index over the embedded `oui-vendors.tsv` dataset.
#[derive(Debug)]
pub struct OuiIndex {
    entries: HashMap<&'static str, &'static str>,
}

impl OuiIndex {
    fn parse(tsv: &'static str) -> Self {
        let mut entries = HashMap::new();
        for line in tsv.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((key, vendor)) = line.split_once('\t') {
                entries.insert(key, vendor);
            }
        }
        Self { entries }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, key: &str) -> Option<&'static str> {
        self.entries.get(key).copied()
    }

    pub fn values(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.entries.values().copied()
    }

    /// Longest-prefix-first lookup: 9 hex chars (MA-S), then 7 (MA-M), then 6 (OUI).
    pub fn lookup_mac(&self, mac: &str) -> Option<&'static str> {
        let hex: Vec<u8> = mac
            .bytes()
            .filter(|b| *b != b':' && *b != b'-')
            .map(|b| b.to_ascii_uppercase())
            .collect();
        for len in PREFIX_LENGTHS {
            if hex.len() < len {
                continue;
            }
            let key = match std::str::from_utf8(&hex[..len]) {
                Ok(key) => key,
                Err(_) => continue,
            };
            if let Some(vendor) = self.get(key) {
                return Some(vendor);
            }
        }
        None
    }
}

pub fn oui_index() -> &'static OuiIndex {
    static INDEX: OnceLock<OuiIndex> = OnceLock::new();
    INDEX.get_or_init(|| {
        let text = std::str::from_utf8(OUI_ASSET.bytes).expect("OUI dataset is UTF-8");
        OuiIndex::parse(text)
    })
}

/// Strip colons/hyphens and uppercase, matching `wifit3.id.common.hex_mac`.
pub fn hex_mac(mac: &str) -> String {
    mac.chars().filter(|c| *c != ':' && *c != '-').collect::<String>().to_uppercase()
}

/// Raw vendor name from the IEEE OUI registry, or `None` when unknown.
pub fn lookup_oui(mac: &str) -> Option<&'static str> {
    oui_index().lookup_mac(mac)
}

/// Every vendor name in the embedded table.
pub fn oui_vendors() -> impl Iterator<Item = &'static str> + 'static {
    oui_index().values()
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_word(lower: &str, needle: &str) -> bool {
    let hay = lower.as_bytes();
    let pat = needle.as_bytes();
    if pat.is_empty() || hay.len() < pat.len() {
        return false;
    }
    let mut i = 0;
    while i + pat.len() <= hay.len() {
        let end = i + pat.len();
        let start_ok = i == 0 || !is_word_byte(hay[i - 1]);
        let end_ok = end == hay.len() || !is_word_byte(hay[end]);
        if start_ok && end_ok && &hay[i..end] == pat {
            return true;
        }
        i += 1;
    }
    false
}

fn clean_text(value: &str) -> Option<&str> {
    let cleaned = value.trim().trim_matches('\0');
    if cleaned.is_empty() || cleaned.chars().all(|c| c == '?') {
        return None;
    }
    let lower = cleaned.to_ascii_lowercase();
    if DUMMY_STRINGS.contains(&lower.as_str()) {
        return None;
    }
    Some(cleaned)
}

/// Canonical vendor name for a WSC/beacon/OUI vendor string.
pub fn canonical_vendor(name: &str) -> Option<&str> {
    let cleaned = clean_text(name)?;
    let lower = cleaned.to_ascii_lowercase();
    for rule in CANONICAL_RULES {
        let (words, subs, canonical) = *rule;
        let word_hit = words.iter().any(|needle| contains_word(&lower, needle));
        let sub_hit = subs.iter().any(|needle| lower.contains(*needle));
        if word_hit || sub_hit {
            return Some(canonical);
        }
    }
    Some(cleaned)
}

/// Canonical vendor name for a MAC address, or `None` when the OUI is unknown.
pub fn vendor_for_mac(mac: &str) -> Option<&'static str> {
    canonical_vendor(lookup_oui(mac)?)
}

/// Structural verification of the embedded OUI dataset.
pub fn self_check() -> Result<(), String> {
    let index = oui_index();
    if index.len() != OUI_ENTRY_COUNT || OUI_ENTRY_COUNT != 58_688 {
        return Err(format!("OUI index has {} entries; want {OUI_ENTRY_COUNT}", index.len()));
    }
    if OUI_ASSET.bytes.len() != OUI_ASSET.size || OUI_ASSET.sha256.len() != 64 {
        return Err("OUI asset metadata mismatch".to_string());
    }
    if lookup_oui("00:00:0C:00:00:00") != Some("Cisco") {
        return Err("OUI index lookup self-check failed".to_string());
    }
    if OUI_LICENSE.is_empty() {
        return Err("OUI licence string is empty".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_dataset_loads_with_expected_count() {
        assert!(self_check().is_ok(), "{:?}", self_check());
        assert_eq!(oui_index().len(), 58_688);
        assert!(!oui_index().is_empty());
    }

    #[test]
    fn real_dataset_lookups_cover_6_7_and_9_hex_keys() {
        assert_eq!(lookup_oui("00:00:0C:11:22:33"), Some("Cisco"));
        assert_eq!(lookup_oui("00-1a-2b-00-00-00"), Some("Ayecom Technology"));
        assert_eq!(lookup_oui("fc:61:79:00:00:00"), Some("Zhuhai Anjubao Electronics Technology"));
        assert_eq!(lookup_oui("001BC5000000"), Some("Converging"));
        assert_eq!(lookup_oui("de:ad:be:ef:00:00"), None);
        assert_eq!(lookup_oui("aa:bb"), None);
        assert_eq!(lookup_oui(""), None);
    }

    #[test]
    fn longest_prefix_wins() {
        let tsv = "AABBCC\tSix\nAABBCC1\tSeven\nAABBCC123\tNine\n";
        let index = OuiIndex::parse(tsv);
        assert_eq!(index.len(), 3);
        assert_eq!(index.get("AABBCC"), Some("Six"));
        assert_eq!(index.lookup_mac("aa:bb:cc:12:34:56"), Some("Nine"));
        assert_eq!(index.lookup_mac("aa-bb-cc-1d-ee-ff"), Some("Seven"));
        assert_eq!(index.lookup_mac("aabbccddeeff"), Some("Six"));
        assert_eq!(index.lookup_mac("aa:bb"), None);
    }

    #[test]
    fn canonical_vendor_rules_match_baseline() {
        let cases = [
            ("ASUSTek COMPUTER", Some("ASUS")),
            ("TP-Link Technologies", Some("TP-Link")),
            ("D-Link International", Some("D-Link")),
            ("Cisco Meraki", Some("Cisco")),
            ("Hewlett Packard", Some("HP")),
            ("Routerboard.com", Some("MikroTik")),
            ("Xerox", Some("Xerox")),
            ("unknown", None),
            ("  ???  ", None),
            ("", None),
        ];
        for (input, expected) in cases {
            assert_eq!(canonical_vendor(input), expected, "input {input:?}");
        }
    }

    #[test]
    fn vendor_for_mac_applies_canonicalisation() {
        assert_eq!(vendor_for_mac("00:00:0c:11:22:33"), Some("Cisco"));
        assert_eq!(vendor_for_mac("00:1a:2b:00:00:00"), Some("Ayecom Technology"));
        assert_eq!(vendor_for_mac("de:ad:be:ef:00:00"), None);
        assert_eq!(OUI_ASSET.kind, "dataset");
        assert_eq!(OUI_ASSET.bytes.len(), OUI_ASSET.size);
    }
}
