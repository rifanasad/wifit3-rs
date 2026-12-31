//! Client vendor category fingerprinting, mirrored from `wifit3.id.client`.

use wifit3_types::ClientIdentity;

use crate::{hex_mac, lookup_oui};

const RING_OUIS: &[&str] = &[
    "00b463", "187f88", "242bd6", "343ea4", "50e467", "54e019", "5c475e", "649a63", "90486c",
    "9c7613", "ac9fc3", "c4dbad", "cc3bfb",
];
const ROKU_OUIS: &[&str] = &[
    "000d4b", "080581", "105932", "20efbd", "345e08", "5006f5", "544ef0", "6092c8", "7c67ab",
    "84eaed", "88dea9", "8ac72e", "8c4962", "9cf1d4", "a8b57c", "ac3a7a", "acae19", "b0a737",
    "b0ee7b", "b83e59", "b8a175", "bcd7d4", "c83a6b", "cc6da0", "d04d2c", "d4bedc", "d4e22f",
    "d83134", "dc3a5e", "ec9b75", "f8b22c",
];
const SONOS_OUIS: &[&str] = &[
    "000e58", "347e5c", "38420b", "48a6b8", "542a1b", "5caafd", "60f620", "74ca60", "7828ca",
    "804af2", "949f3e", "b8e937", "c43875", "eabea7", "f0f6c1", "f85c24",
];
const NEST_OUIS: &[&str] = &["18b430", "641666"];
const IROBOT_OUIS: &[&str] = &["4cb9ea", "501479", "acf473"];
// DC:44:27:1 is a 28-bit allotment; the first 24 bits are shared across vendors.
const TESLA_OUIS: &[&str] =
    &["0c298f", "4cfcaa", "54f8f0", "90e643", "98ed5c", "d44f14", "dc44271"];

pub const GENERIC_EMOJI: &str = " ";
const PREFIX_LENGTHS: [usize; 3] = [9, 7, 6];

/// Fingerprint rule pattern: how a rule matches a lowercased vendor name.
/// Mirrors the baseline `_RULES` semantics (word match, exact, prefix, the
/// HP-printer special case) without pulling in a regex engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulePattern {
    Word(&'static str),
    AnyWord(&'static [&'static str]),
    Exact(&'static str),
    StartsWith(&'static str),
    HpPrinter,
}

/// One fingerprint rule, exposed read-only for the rule-scan generator tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleSpec {
    pub emoji: &'static str,
    pub pattern: Option<RulePattern>,
    pub ouis: Option<&'static [&'static str]>,
    pub label: Option<&'static str>,
}

const RULES: &[RuleSpec] = &[
    RuleSpec { emoji: "📦", pattern: Some(RulePattern::Word("amazon")), ouis: None, label: None },
    RuleSpec { emoji: "🍎", pattern: Some(RulePattern::Word("apple")), ouis: None, label: None },
    RuleSpec { emoji: "🤖", pattern: Some(RulePattern::Word("google")), ouis: None, label: None },
    RuleSpec {
        emoji: "🪟",
        pattern: Some(RulePattern::Word("microsoft")),
        ouis: None,
        label: None,
    },
    RuleSpec {
        emoji: "🍓",
        pattern: Some(RulePattern::Word("raspberry pi")),
        ouis: None,
        label: None,
    },
    RuleSpec {
        emoji: "🔵", pattern: Some(RulePattern::Word("samsung")), ouis: None, label: None
    },
    RuleSpec { emoji: "🔊", pattern: None, ouis: Some(SONOS_OUIS), label: Some("Sonos speaker") },
    RuleSpec {
        emoji: "🔊",
        pattern: Some(RulePattern::Exact("bose")),
        ouis: None,
        label: Some("Bose speaker"),
    },
    RuleSpec {
        emoji: "🔊",
        pattern: Some(RulePattern::Word("sennheiser")),
        ouis: None,
        label: Some("Sennheiser speaker"),
    },
    RuleSpec {
        emoji: "🎮",
        pattern: Some(RulePattern::Word("sony interactive entertainment")),
        ouis: None,
        label: Some("PlayStation"),
    },
    RuleSpec {
        emoji: "🎮",
        pattern: Some(RulePattern::Word("nintendo")),
        ouis: None,
        label: Some("Nintendo console"),
    },
    RuleSpec {
        emoji: "🥽",
        pattern: Some(RulePattern::Word("oculus")),
        ouis: None,
        label: Some("Oculus VR"),
    },
    RuleSpec { emoji: "🔔", pattern: None, ouis: Some(RING_OUIS), label: None },
    RuleSpec {
        emoji: "🧹", pattern: None, ouis: Some(IROBOT_OUIS), label: Some("iRobot vacuum")
    },
    RuleSpec { emoji: "🏠", pattern: None, ouis: Some(NEST_OUIS), label: Some("Nest device") },
    RuleSpec {
        emoji: "🏠",
        pattern: Some(RulePattern::AnyWord(&["tuya", "smart innovation"])),
        ouis: None,
        label: None,
    },
    RuleSpec {
        emoji: "💡",
        pattern: Some(RulePattern::AnyWord(&["ge lighting", "signify", "lutron"])),
        ouis: None,
        label: None,
    },
    RuleSpec {
        emoji: "📱",
        pattern: Some(RulePattern::Word("xiaomi mobile")),
        ouis: None,
        label: Some("Xiaomi phone"),
    },
    RuleSpec {
        emoji: "📱",
        pattern: Some(RulePattern::Word("motorola mobility")),
        ouis: None,
        label: Some("Motorola phone"),
    },
    RuleSpec {
        emoji: "📑",
        pattern: Some(RulePattern::HpPrinter),
        ouis: None,
        label: Some("HP printer"),
    },
    RuleSpec {
        emoji: "📑",
        pattern: Some(RulePattern::Word("canon")),
        ouis: None,
        label: Some("Canon printer"),
    },
    RuleSpec {
        emoji: "📑",
        pattern: Some(RulePattern::Word("brother")),
        ouis: None,
        label: Some("Brother printer"),
    },
    RuleSpec {
        emoji: "📑",
        pattern: Some(RulePattern::StartsWith("seiko epson")),
        ouis: None,
        label: Some("Epson printer"),
    },
    RuleSpec {
        emoji: "🛜",
        pattern: Some(RulePattern::Word("comcast")),
        ouis: None,
        label: Some("Comcast router"),
    },
    RuleSpec {
        emoji: "🛜",
        pattern: Some(RulePattern::Word("vantiva")),
        ouis: None,
        label: Some("Vantiva router"),
    },
    RuleSpec {
        emoji: "🛜",
        pattern: Some(RulePattern::Word("asustek")),
        ouis: None,
        label: Some("ASUS router"),
    },
    RuleSpec {
        emoji: "🛜",
        pattern: Some(RulePattern::AnyWord(&["commscope", "arris"])),
        ouis: None,
        label: Some("ARRIS router"),
    },
    RuleSpec {
        emoji: "🛜",
        pattern: Some(RulePattern::AnyWord(&[
            "arcadyan", "ubiquiti", "tp-link", "netgear", "linksys", "aruba", "eero",
        ])),
        ouis: None,
        label: None,
    },
    RuleSpec {
        emoji: "🔒",
        pattern: Some(RulePattern::Word("assa abloy")),
        ouis: None,
        label: Some("Assa Abloy device"),
    },
    RuleSpec {
        emoji: "📹",
        pattern: Some(RulePattern::Word("wyze labs")),
        ouis: None,
        label: Some("Wyze device"),
    },
    RuleSpec {
        emoji: "🚨",
        pattern: Some(RulePattern::Word("simplisafe")),
        ouis: None,
        label: Some("SimpliSafe device"),
    },
    RuleSpec { emoji: "📺", pattern: None, ouis: Some(ROKU_OUIS), label: Some("Roku") },
    RuleSpec {
        emoji: "📺",
        pattern: Some(RulePattern::Word("vizio")),
        ouis: None,
        label: Some("Vizio TV"),
    },
    RuleSpec { emoji: "🚘", pattern: None, ouis: Some(TESLA_OUIS), label: Some("Tesla vehicle") },
    RuleSpec {
        emoji: "⌚",
        pattern: Some(RulePattern::AnyWord(&["garmin", "fitbit"])),
        ouis: None,
        label: None,
    },
    RuleSpec {
        emoji: "🚲",
        pattern: Some(RulePattern::Word("peloton")),
        ouis: None,
        label: Some("Peleton bike"),
    },
    RuleSpec {
        emoji: "🌄",
        pattern: Some(RulePattern::Word("aura home")),
        ouis: None,
        label: Some("Aura photo frame"),
    },
];

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    for (index, _) in haystack.match_indices(needle) {
        let end = index + needle.len();
        let start_ok = haystack[..index].chars().next_back().is_none_or(|c| !is_word_char(c));
        let end_ok = haystack[end..].chars().next().is_none_or(|c| !is_word_char(c));
        if start_ok && end_ok {
            return true;
        }
    }
    false
}

fn pattern_matches(pattern: RulePattern, vendor_lower: &str) -> bool {
    match pattern {
        RulePattern::Word(needle) => contains_word(vendor_lower, needle),
        RulePattern::AnyWord(needles) => {
            needles.iter().any(|needle| contains_word(vendor_lower, needle))
        }
        RulePattern::Exact(value) => vendor_lower == value,
        RulePattern::StartsWith(value) => vendor_lower.starts_with(value),
        RulePattern::HpPrinter => {
            contains_word(vendor_lower, "hewlett packard")
                || vendor_lower == "hp"
                || vendor_lower
                    .strip_prefix("hp ")
                    .and_then(|rest| rest.chars().next())
                    .is_some_and(|c| c != 't')
        }
    }
}

fn matches_oui(ouis: &[&str], raw_mac: &str) -> bool {
    PREFIX_LENGTHS
        .iter()
        .any(|&length| raw_mac.get(..length).is_some_and(|prefix| ouis.contains(&prefix)))
}

fn rule_matches(rule: &RuleSpec, raw_mac: &str, vendor_lower: Option<&str>) -> bool {
    if rule.ouis.is_some_and(|ouis| matches_oui(ouis, raw_mac)) {
        return true;
    }
    match (rule.pattern, vendor_lower) {
        (Some(pattern), Some(vendor)) => pattern_matches(pattern, vendor),
        _ => false,
    }
}

/// Emoji and label for the device owning `mac`'s OUI, or `None` when unknown.
pub fn fingerprint(mac: &str) -> Option<ClientIdentity> {
    let raw_mac = hex_mac(mac).to_lowercase();
    let vendor = lookup_oui(mac);
    let vendor_lower = vendor.map(str::to_lowercase);
    for rule in RULES {
        if rule_matches(rule, &raw_mac, vendor_lower.as_deref()) {
            let label = match rule.label {
                Some(label) => label.to_string(),
                None => format!("{} device", vendor.unwrap_or("None")),
            };
            return Some(ClientIdentity::new(rule.emoji, label));
        }
    }
    vendor.map(|vendor| ClientIdentity::new(GENERIC_EMOJI, format!("{vendor} device")))
}

/// Baseline alias for [`fingerprint`].
pub fn fingerprint_client(mac: &str) -> Option<ClientIdentity> {
    fingerprint(mac)
}

/// Every rule emoji followed by the generic fallback, for width/selector invariants.
pub fn rule_emojis() -> impl Iterator<Item = &'static str> {
    RULES.iter().map(|rule| rule.emoji).chain(std::iter::once(GENERIC_EMOJI))
}

/// The fingerprint rules in declaration order, read-only.
pub fn client_rules() -> &'static [RuleSpec] {
    RULES
}

/// Whether `pattern` matches the lowercased vendor name, exactly as
/// [`fingerprint`] evaluates it. Exposed so tooling scans the same rules the
/// classifier uses instead of re-implementing the matcher.
pub fn rule_pattern_matches(pattern: RulePattern, vendor_lower: &str) -> bool {
    pattern_matches(pattern, vendor_lower)
}
