//! Shared persistence helpers: filename parsing and legacy payload matching.
//!
//! Mirrors the pure helpers in `wifit3.persist.common` without a regex crate.

pub use wifit3_types::{bssid_to_colon, bssid_to_dashed, safe_ssid};

/// `_SSID_MAX` in the baseline sanitizer.
pub const SSID_MAX: usize = 32;

/// `LEGACY_CAPTURE_RE` capture kinds.
pub const LEGACY_CAPTURE_KINDS: &[&str] =
    &["handshake", "pmkid", "wep_key", "wps_pin", "wps_pbc", "wpa_psk", "sae"];

/// `LEGACY_CAPTURE_RE` extensions.
pub const LEGACY_CAPTURE_EXTENSIONS: &[&str] = &["pcap", "hc22000", "txt", "json"];

/// The WPS PIN campaign's resume file name in `captures/`.
pub fn wps_run_state_name(bssid: &str) -> String {
    format!("wps_{}.run", bssid_to_dashed(bssid))
}

fn valid_dashed_bssid(text: &str) -> bool {
    text.len() == 17
        && text.bytes().enumerate().all(|(index, byte)| {
            if index % 3 == 2 { byte == b'-' } else { byte.is_ascii_hexdigit() }
        })
}

/// Parsed `<ssid>_<bssid-dashed>_<epoch>_<kind>.<ext>` legacy capture name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyCaptureName {
    pub ssid: String,
    pub bssid: String,
    pub epoch: u64,
    pub kind: String,
    pub extension: String,
}

/// Parse a legacy capture filename using the baseline `LEGACY_CAPTURE_RE` grammar.
pub fn parse_legacy_capture_filename(name: &str) -> Option<LegacyCaptureName> {
    let (stem, extension) = name.rsplit_once('.')?;
    if !LEGACY_CAPTURE_EXTENSIONS.contains(&extension) {
        return None;
    }
    let (before_kind, kind) = LEGACY_CAPTURE_KINDS
        .iter()
        .filter_map(|kind| {
            let suffix = format!("_{kind}");
            stem.strip_suffix(&suffix).map(|rest| (rest, *kind))
        })
        .max_by_key(|(_, kind)| kind.len())?;
    let (before_epoch, epoch_text) = before_kind.rsplit_once('_')?;
    if epoch_text.is_empty() || !epoch_text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let epoch = epoch_text.parse::<u64>().ok()?;
    if before_epoch.len() < 18 {
        return None;
    }
    let split = before_epoch.len() - 18;
    if before_epoch.as_bytes()[split] != b'_' {
        return None;
    }
    let ssid = &before_epoch[..split];
    let bssid = &before_epoch[split + 1..];
    if ssid.is_empty() || !valid_dashed_bssid(bssid) {
        return None;
    }
    Some(LegacyCaptureName {
        ssid: ssid.to_string(),
        bssid: bssid.to_string(),
        epoch,
        kind: kind.to_string(),
        extension: extension.to_string(),
    })
}

/// Parse `<ssid>_<bssid-dashed>.hc22000` (`AGGREGATED_HC22000_RE`).
pub fn parse_aggregated_hc22000_filename(name: &str) -> Option<(String, String)> {
    let stem = name.strip_suffix(".hc22000")?;
    if stem.len() < 18 {
        return None;
    }
    let split = stem.len() - 18;
    if stem.as_bytes()[split] != b'_' {
        return None;
    }
    let (ssid, dashed) = (&stem[..split], &stem[split + 1..]);
    if ssid.is_empty() || !valid_dashed_bssid(dashed) {
        return None;
    }
    Some((ssid.to_string(), dashed.to_string()))
}

/// `WEP_KEY_HEX_RE.search(text).group(1)`.
pub fn read_wep_key_hex(text: &str) -> Option<String> {
    let marker = "WEP key (hex):";
    let mut search_from = 0;
    while let Some(offset) = text[search_from..].find(marker) {
        let mut rest = &text[search_from + offset + marker.len()..];
        rest = rest.trim_start_matches(|c: char| c.is_whitespace());
        let digits: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        if !digits.is_empty() {
            return Some(digits);
        }
        search_from += offset + marker.len();
    }
    None
}

/// `WPS_PSK_RE.search(text).group(1)` with the baseline
/// `^PSK:\s*(.+)$` MULTILINE semantics: `\s*` may consume newlines before the
/// capture, while `.+` stops before the next newline. A marker whose trailing
/// text cannot yield a capture lets the search continue at the next line start.
pub fn read_wps_psk(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let marker = b"PSK:";
    let mut line_start = true;
    let mut index = 0;
    while index < bytes.len() {
        if line_start && bytes[index..].starts_with(marker) {
            let rest = &text[index + marker.len()..];
            if let Some(capture) = psk_capture(rest) {
                return Some(capture);
            }
        }
        line_start = bytes[index] == b'\n';
        index += 1;
    }
    None
}

/// The capture of `^PSK:\s*(.+)$` for `rest`, the text after a line-start
/// `PSK:` marker. Python backtracks the greedy `\s*` one character at a time
/// until `.+` finds a non-newline character; the capture then runs to the next
/// newline or the end. All-whitespace tails therefore capture their last
/// non-newline whitespace character, and newline-only tails capture nothing.
fn psk_capture(rest: &str) -> Option<String> {
    let ws_end = rest
        .char_indices()
        .find(|(_, c)| !c.is_whitespace())
        .map_or(rest.len(), |(index, _)| index);
    let mut start = ws_end;
    loop {
        if start < rest.len() {
            let tail = &rest[start..];
            if !tail.starts_with('\n') {
                let end = tail.find('\n').unwrap_or(tail.len());
                return Some(tail[..end].to_string());
            }
        }
        if start == 0 {
            return None;
        }
        start = rest[..start].char_indices().next_back().map(|(index, _)| index).unwrap_or(0);
    }
}

/// `WPS_PIN_RE.search(text).group(1)`.
pub fn read_wps_pin_raw(text: &str) -> Option<String> {
    for line in text.split('\n') {
        if let Some(rest) = line.strip_prefix("PIN:") {
            let value = rest.trim_start_matches([' ', '\t']);
            return Some(value.to_string());
        }
    }
    None
}

/// Read a WPS PIN value, translating the legacy empty-PIN display marker.
pub fn parse_wps_pin(text: &str) -> Option<String> {
    let pin = read_wps_pin_raw(text)?;
    let pin = pin.trim();
    Some(if pin == "<empty>" { String::new() } else { pin.to_string() })
}

/// Read an SSID line for legacy text payloads (`^SSID:[ \t]*(.*)$`).
pub fn read_ssid_line(text: &str) -> Option<String> {
    for line in text.split('\n') {
        if let Some(rest) = line.strip_prefix("SSID:") {
            let value = rest.trim_start_matches([' ', '\t']);
            return Some(value.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_capture_and_aggregated_names_match_baseline() {
        let parsed =
            parse_legacy_capture_filename("HomeNet_00-11-22-33-44-55_1725000000_handshake.hc22000")
                .expect("legacy");
        assert_eq!(parsed.ssid, "HomeNet");
        assert_eq!(parsed.bssid, "00-11-22-33-44-55");
        assert_eq!(parsed.epoch, 1_725_000_000);
        assert_eq!(parsed.kind, "handshake");
        assert_eq!(parsed.extension, "hc22000");
        assert!(parse_legacy_capture_filename("invalid_name.txt").is_none());

        let aggregated =
            parse_aggregated_hc22000_filename("HomeNet_00-11-22-33-44-55.hc22000").expect("agg");
        assert_eq!(aggregated.0, "HomeNet");
        assert_eq!(aggregated.1, "00-11-22-33-44-55");
        assert!(
            parse_aggregated_hc22000_filename("HomeNet_00-11-22-33-44-55_123_handshake.hc22000")
                .is_none()
        );
        assert!(parse_aggregated_hc22000_filename("HomeNet_00-11-22-33-44-55.txt").is_none());
    }

    #[test]
    fn legacy_payload_markers_match_baseline() {
        let wep = "SSID: Test\nWEP key (hex): 0123456789ABCDEF\n";
        assert_eq!(read_wep_key_hex(wep).as_deref(), Some("0123456789ABCDEF"));
        let wps = "SSID: Test\nBSSID: 00:11:22:33:44:55\nPSK: secretpass123\nPIN: 12345670\n";
        assert_eq!(read_wps_psk(wps).as_deref(), Some("secretpass123"));
        assert_eq!(parse_wps_pin(wps).as_deref(), Some("12345670"));
        assert_eq!(parse_wps_pin("PIN: <empty>\n").as_deref(), Some(""));
        assert_eq!(parse_wps_pin("PIN: \n").as_deref(), Some(""));
        assert_eq!(read_wps_psk("PSK: \n").as_deref(), Some(" "));
        assert_eq!(read_wps_psk("PSK:   ").as_deref(), Some(" "));
        assert_eq!(read_wps_psk("PSK:\nfoo").as_deref(), Some("foo"));
        assert_eq!(read_wps_psk("PSK:\n"), None);
        assert_eq!(read_wps_psk("PSK: abc\r\n").as_deref(), Some("abc\r"));
        assert_eq!(read_ssid_line("SSID: Café\r\n").as_deref(), Some("Café\r"));
    }

    #[test]
    fn naming_helpers_match_baseline() {
        assert_eq!(safe_ssid(Some("With Spaces & Special!")), "With_Spaces___Special_");
        assert_eq!(safe_ssid(None), "hidden");
        assert_eq!(bssid_to_dashed("00:11:22:AA:BB:CC"), "00-11-22-aa-bb-cc");
        assert_eq!(bssid_to_colon("00-11-22-AA-BB-CC"), "00:11:22:aa:bb:cc");
        assert_eq!(wps_run_state_name("AA:BB:CC:DD:EE:FF"), "wps_aa-bb-cc-dd-ee-ff.run");
    }
}
