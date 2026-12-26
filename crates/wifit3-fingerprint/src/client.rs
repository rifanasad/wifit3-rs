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
const TESLA_OUIS: &[&str] = &["0c298f", "4cfcaa", "54f8f0", "90e643", "98ed5c", "d44f14", "dc44271"];

const GENERIC_EMOJI: &str = " ";
const PREFIX_LENGTHS: [usize; 3] = [9, 7, 6];

#[derive(Clone, Copy)]
enum Pattern {
    Word(&'static str),
    AnyWord(&'static [&'static str]),
    Exact(&'static str),
    StartsWith(&'static str),
    HpPrinter,
}

#[derive(Clone, Copy)]
struct Rule {
    emoji: &'static str,
    pattern: Option<Pattern>,
    ouis: Option<&'static [&'static str]>,
    label: Option<&'static str>,
}

const RULES: &[Rule] = &[
    Rule { emoji: "📦", pattern: Some(Pattern::Word("amazon")), ouis: None, label: None },
    Rule { emoji: "🍎", pattern: Some(Pattern::Word("apple")), ouis: None, label: None },
    Rule { emoji: "🤖", pattern: Some(Pattern::Word("google")), ouis: None, label: None },
    Rule { emoji: "🪟", pattern: Some(Pattern::Word("microsoft")), ouis: None, label: None },
    Rule { emoji: "🍓", pattern: Some(Pattern::Word("raspberry pi")), ouis: None, label: None },
    Rule { emoji: "🔵", pattern: Some(Pattern::Word("samsung")), ouis: None, label: None },
    Rule {
        emoji: "🔊",
        pattern: None,
        ouis: Some(SONOS_OUIS),
        label: Some("Sonos speaker"),
    },
    Rule {
        emoji: "🔊",
        pattern: Some(Pattern::Exact("bose")),
        ouis: None,
        label: Some("Bose speaker"),
    },
    Rule {
        emoji: "🔊",
        pattern: Some(Pattern::Word("sennheiser")),
        ouis: None,
        label: Some("Sennheiser speaker"),
    },
    Rule {
        emoji: "🎮",
        pattern: Some(Pattern::Word("sony interactive entertainment")),
        ouis: None,
        label: Some("PlayStation"),
    },
    Rule {
        emoji: "🎮",
        pattern: Some(Pattern::Word("nintendo")),
        ouis: None,
        label: Some("Nintendo console"),
    },
    Rule {
        emoji: "🥽",
        pattern: Some(Pattern::Word("oculus")),
        ouis: None,
        label: Some("Oculus VR"),
    },
    Rule { emoji: "🔔", pattern: None, ouis: Some(RING_OUIS), label: None },
    Rule {
        emoji: "🧹",
        pattern: None,
        ouis: Some(IROBOT_OUIS),
        label: Some("iRobot vacuum"),
    },
    Rule {
        emoji: "🏠",
        pattern: None,
        ouis: Some(NEST_OUIS),
        label: Some("Nest device"),
    },
    Rule {
        emoji: "🏠",
        pattern: Some(Pattern::AnyWord(&["tuya", "smart innovation"])),
        ouis: None,
        label: None,
    },
    Rule {
        emoji: "💡",
        pattern: Some(Pattern::AnyWord(&["ge lighting", "signify", "lutron"])),
        ouis: None,
        label: None,
    },
    Rule {
        emoji: "📱",
        pattern: Some(Pattern::Word("xiaomi mobile")),
        ouis: None,
        label: Some("Xiaomi phone"),
    },
    Rule {
        emoji: "📱",
        pattern: Some(Pattern::Word("motorola mobility")),
        ouis: None,
        label: Some("Motorola phone"),
    },
    Rule {
        emoji: "📑",
        pattern: Some(Pattern::HpPrinter),
        ouis: None,
        label: Some("HP printer"),
    },
    Rule {
        emoji: "📑",
        pattern: Some(Pattern::Word("canon")),
        ouis: None,
        label: Some("Canon printer"),
    },
    Rule {
        emoji: "📑",
        pattern: Some(Pattern::Word("brother")),
        ouis: None,
        label: Some("Brother printer"),
    },
    Rule {
        emoji: "📑",
        pattern: Some(Pattern::StartsWith("seiko epson")),
        ouis: None,
        label: Some("Epson printer"),
    },
    Rule {
        emoji: "🛜",
        pattern: Some(Pattern::Word("comcast")),
        ouis: None,
        label: Some("Comcast router"),
    },
    Rule {
        emoji: "🛜",
        pattern: Some(Pattern::Word("vantiva")),
        ouis: None,
        label: Some("Vantiva router"),
    },
    Rule {
        emoji: "🛜",
        pattern: Some(Pattern::Word("asustek")),
        ouis: None,
        label: Some("ASUS router"),
    },
    Rule {
        emoji: "🛜",
        pattern: Some(Pattern::AnyWord(&["commscope", "arris"])),
        ouis: None,
        label: Some("ARRIS router"),
    },
    Rule {
        emoji: "🛜",
        pattern: Some(Pattern::AnyWord(&[
            "arcadyan",
            "ubiquiti",
            "tp-link",
            "netgear",
            "linksys",
            "aruba",
            "eero",
        ])),
        ouis: None,
        label: None,
    },
    Rule {
        emoji: "🔒",
        pattern: Some(Pattern::Word("assa abloy")),
        ouis: None,
        label: Some("Assa Abloy device"),
    },
    Rule {
        emoji: "📹",
        pattern: Some(Pattern::Word("wyze labs")),
        ouis: None,
        label: Some("Wyze device"),
    },
    Rule {
        emoji: "🚨",
        pattern: Some(Pattern::Word("simplisafe")),
        ouis: None,
        label: Some("SimpliSafe device"),
    },
    Rule { emoji: "📺", pattern: None, ouis: Some(ROKU_OUIS), label: Some("Roku") },
    Rule {
        emoji: "📺",
        pattern: Some(Pattern::Word("vizio")),
        ouis: None,
        label: Some("Vizio TV"),
    },
    Rule {
        emoji: "🚘",
        pattern: None,
        ouis: Some(TESLA_OUIS),
        label: Some("Tesla vehicle"),
    },
    Rule {
        emoji: "⌚",
        pattern: Some(Pattern::AnyWord(&["garmin", "fitbit"])),
        ouis: None,
        label: None,
    },
    Rule {
        emoji: "🚲",
        pattern: Some(Pattern::Word("peloton")),
        ouis: None,
        label: Some("Peleton bike"),
    },
    Rule {
        emoji: "🌄",
        pattern: Some(Pattern::Word("aura home")),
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

fn pattern_matches(pattern: Pattern, vendor_lower: &str) -> bool {
    match pattern {
        Pattern::Word(needle) => contains_word(vendor_lower, needle),
        Pattern::AnyWord(needles) => needles.iter().any(|needle| contains_word(vendor_lower, needle)),
        Pattern::Exact(value) => vendor_lower == value,
        Pattern::StartsWith(value) => vendor_lower.starts_with(value),
        Pattern::HpPrinter => {
            contains_word(vendor_lower, "hewlett packard")
                || vendor_lower == "hp"
                || vendor_lower.strip_prefix("hp ").and_then(|rest| rest.chars().next())
                    .is_some_and(|c| c != 't')
        }
    }
}

fn matches_oui(ouis: &[&str], raw_mac: &str) -> bool {
    PREFIX_LENGTHS
        .iter()
        .any(|&length| raw_mac.get(..length).is_some_and(|prefix| ouis.contains(&prefix)))
}

fn rule_matches(rule: &Rule, raw_mac: &str, vendor_lower: Option<&str>) -> bool {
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
