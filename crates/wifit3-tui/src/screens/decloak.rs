//! Decloak candidate generation, timing math and wordlist helpers.
//!
//! Mirrors the pure functions in `focus_v2/decloak_modal.py` and
//! `campaigns/decloak.py` (`candidates_from_sibling`, `strip_suffix`,
//! `sendable_ssids`, `seconds_per_ssid`, `eta_text`) plus byte-level wordlist
//! counting/head that keep file I/O out of the modal.

use super::campaign_inputs::DecloakInput;

pub const SSID_MAX_OCTETS: usize = 32;
pub const PROBE_RESPONSE_WAIT_S: f64 = 0.15;
pub const ASSOC_TIMEOUT_S: f64 = 1.0;
pub const TRUNCATE_SECONDS: [u64; 3] = [300, 1200, 3600];

const SIBLING_SUFFIXES: [&str; 77] = [
    "",
    "-Guest",
    "_Guest",
    " Guest",
    "-guest",
    "_guest",
    " guest",
    "-GUEST",
    "_GUEST",
    " GUEST",
    "-Visitor",
    "_Visitor",
    " Visitor",
    "-IoT",
    "_IoT",
    " IoT",
    "-iot",
    "_iot",
    " iot",
    "-IOT",
    "_IOT",
    " IOT",
    "-Smart",
    "_Smart",
    " Smart",
    "-2.4G",
    "_2.4G",
    " 2.4G",
    "-2.4GHz",
    "_2.4GHz",
    " 2.4GHz",
    "-2G",
    "_2G",
    " 2G",
    "-2",
    "_2",
    " 2",
    "2",
    "-5G",
    "_5G",
    " 5G",
    "-5GHz",
    "_5GHz",
    " 5GHz",
    "-5",
    "_5",
    "-Guest-2.4G",
    "_Guest_2G",
    "-Guest 2G",
    "-Guest-2.4G",
    "-Guest-5G",
    "_Guest_5G",
    "-Guest 5G",
    "-Guest-5G",
    "-5G-GUEST",
    "_5G-GUEST",
    "-2.4G-GUEST",
    "_2.4G-GUEST",
    "-5G_Guest",
    "_5G_Guest",
    "-2.4G_Guest",
    "_2.4G_Guest",
    "-EXT",
    "_EXT",
    " EXT",
    "-Ext",
    "_Ext",
    " Ext",
    "-ext",
    "_ext",
    " ext",
    "-EXT2G",
    "_EXT2G",
    "-EXT5G",
    "_EXT5G",
    "-RE",
    "_RE",
];

/// Suffix tags from `[\s_-]+(?:(?:2[._]?4|5|6)(?:g(?:hz)?)?|guest|visitor|iot|smart)$`,
/// longest first so the greedy regex alternation matches the same tail.
const TAGS: [&str; 19] = [
    "2.4ghz", "2_4ghz", "24ghz", "2.4g", "2_4g", "24g", "5ghz", "6ghz", "guest", "visitor",
    "smart", "iot", "2.4", "2_4", "5g", "6g", "24", "5", "6",
];

fn is_sep(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r' | '_' | '-')
}

fn strip_once(ssid: &str) -> Option<usize> {
    let lower = ssid.to_ascii_lowercase();
    let tag_len = TAGS.iter().find(|tag| lower.ends_with(*tag))?.len();
    let before = &ssid[..ssid.len() - tag_len];
    let trimmed = before.trim_end_matches(is_sep);
    if trimmed.len() == before.len() {
        return None;
    }
    Some(trimmed.len())
}

/// `strip_suffix`: drop trailing band/type tags with their separator, repeatedly.
pub fn strip_suffix(ssid: &str) -> String {
    let mut current = ssid.to_string();
    while let Some(cut) = strip_once(&current) {
        current.truncate(cut);
    }
    current
}

/// `sibling_ssid` plus every sibling suffix appended to its stripped base.
pub fn candidates_from_sibling(sibling_ssid: &str) -> Vec<String> {
    if sibling_ssid.is_empty() {
        return Vec::new();
    }
    let base_ssid = strip_suffix(sibling_ssid);
    let mut candidates = vec![sibling_ssid.to_string()];
    for suffix in SIBLING_SUFFIXES {
        let candidate = format!("{base_ssid}{suffix}").trim_end().to_string();
        if !candidate.is_empty()
            && !candidates.contains(&candidate)
            && candidate.len() <= SSID_MAX_OCTETS
        {
            candidates.push(candidate);
        }
    }
    candidates
}

/// `sendable_ssids`: drop blanks, duplicates and names over 32 UTF-8 octets.
pub fn sendable_ssids(names: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for name in names {
        if name.trim().is_empty() || out.contains(name) || name.len() > SSID_MAX_OCTETS {
            continue;
        }
        out.push(name.clone());
    }
    out
}

/// Remembered SSID first, then sibling guesses for `base_ssid`.
pub fn candidates_from_base(base_ssid: &str, remembered: &str) -> Vec<String> {
    let mut names = vec![remembered.to_string()];
    names.extend(candidates_from_sibling(base_ssid));
    sendable_ssids(&names)
}

/// Seconds of airtime one SSID costs across the enabled methods; 0 when none.
pub fn seconds_per_ssid(methods: &DecloakInput) -> f64 {
    PROBE_RESPONSE_WAIT_S * f64::from(methods.use_directed_probe as u8)
        + PROBE_RESPONSE_WAIT_S * f64::from(methods.use_broadcast_probe as u8)
        + ASSOC_TIMEOUT_S * f64::from(methods.use_authassoc_probe as u8)
}

/// `_eta_text`: days/hours/minutes/seconds with one decimal where used.
pub fn eta_text(seconds: f64) -> String {
    if seconds >= 172800.0 {
        format!("{:.1} d", seconds / 86400.0)
    } else if seconds >= 3600.0 {
        format!("{:.1} h", seconds / 3600.0)
    } else if seconds >= 60.0 {
        format!("{:.0} min", seconds / 60.0)
    } else {
        format!("{:.0}s", seconds)
    }
}

/// `line_count` over raw bytes.
pub fn line_count_bytes(bytes: &[u8]) -> usize {
    let newlines = bytes.iter().filter(|&&byte| byte == b'\n').count();
    let trailing = bytes.last().is_some_and(|&byte| byte != b'\n');
    newlines + usize::from(trailing)
}

/// `wordlist_head`: first `limit` non-blank UTF-8 lines, invalid UTF-8 skipped.
pub fn wordlist_head_bytes(bytes: &[u8], limit: usize) -> Vec<String> {
    if limit == 0 {
        return Vec::new();
    }
    let mut names = Vec::new();
    for raw in bytes.split(|&byte| byte == b'\n') {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        let Ok(name) = std::str::from_utf8(raw) else {
            continue;
        };
        if name.trim().is_empty() {
            continue;
        }
        names.push(name.to_string());
        if names.len() >= limit {
            break;
        }
    }
    names
}

/// Baseline `Path.name`: final path component.
pub fn basename(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_suffix_repeats_until_stable() {
        assert_eq!(strip_suffix("MyRouter-Guest 5G"), "MyRouter");
        assert_eq!(strip_suffix("MyRouter"), "MyRouter");
        assert_eq!(strip_suffix("MyRouter_2.4GHz"), "MyRouter");
        assert_eq!(strip_suffix("MyRouter-iot-5G"), "MyRouter");
        assert_eq!(strip_suffix("Net 6"), "Net");
        assert_eq!(strip_suffix("Net2"), "Net2");
    }

    #[test]
    fn sibling_candidates_dedupe_and_respect_32_octets() {
        assert!(candidates_from_sibling("").is_empty());
        let names = candidates_from_sibling("Alpha-Guest");
        assert_eq!(names[0], "Alpha-Guest");
        assert!(names.contains(&"Alpha".to_string()));
        assert!(names.contains(&"Alpha-2.4G".to_string()));
        assert!(names.iter().all(|name| name.len() <= SSID_MAX_OCTETS));
        let long = candidates_from_sibling(&"x".repeat(40));
        assert_eq!(long, vec!["x".repeat(40)]);
    }

    #[test]
    fn sendable_and_base_candidates_follow_baseline() {
        let names = vec![
            "".to_string(),
            "  ".to_string(),
            "Alpha".to_string(),
            "Alpha".to_string(),
            "y".repeat(33),
        ];
        assert_eq!(sendable_ssids(&names), vec!["Alpha".to_string()]);
        let base = candidates_from_base("Alpha", "Alpha5G");
        assert_eq!(base[0], "Alpha5G");
        assert!(base.contains(&"Alpha".to_string()));
        let base = candidates_from_base("Alpha", "");
        assert_eq!(base[0], "Alpha");
    }

    #[test]
    fn seconds_eta_and_truncate_constants() {
        let mut methods = DecloakInput::default();
        assert_eq!(seconds_per_ssid(&methods), 0.15);
        methods.use_broadcast_probe = true;
        assert!((seconds_per_ssid(&methods) - 0.30).abs() < 1e-9);
        methods.use_authassoc_probe = true;
        assert!((seconds_per_ssid(&methods) - 1.30).abs() < 1e-9);
        methods.use_directed_probe = false;
        assert!((seconds_per_ssid(&methods) - 1.15).abs() < 1e-9);
        let none = DecloakInput {
            use_directed_probe: false,
            use_broadcast_probe: false,
            use_authassoc_probe: false,
            ..DecloakInput::default()
        };
        assert_eq!(seconds_per_ssid(&none), 0.0);
        assert_eq!(eta_text(4.0), "4s");
        assert_eq!(eta_text(180.0), "3 min");
        assert_eq!(eta_text(5400.0), "1.5 h");
        assert_eq!(eta_text(172800.0), "2.0 d");
        assert_eq!(TRUNCATE_SECONDS, [300, 1200, 3600]);
    }

    #[test]
    fn wordlist_count_and_head_handle_bytes() {
        assert_eq!(line_count_bytes(b""), 0);
        assert_eq!(line_count_bytes(b"a\nb\n"), 2);
        assert_eq!(line_count_bytes(b"a\nb"), 2);
        let bytes = b"one\r\n\n two \n\xff\nthree\nfour\n";
        assert_eq!(wordlist_head_bytes(bytes, 2), vec!["one", " two "]);
        assert_eq!(wordlist_head_bytes(bytes, 0), Vec::<String>::new());
        assert_eq!(basename("/tmp/lists/words.txt"), "words.txt");
        assert_eq!(basename("words.txt"), "words.txt");
    }
}
