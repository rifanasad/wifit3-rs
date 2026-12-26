//! Filename-safe and display text helpers mirrored from `wifit3.persist.common`,
//! `wifit3.dot11.ie.ssid_text` and `wifit3.text.displayable_ssid`.

use crate::gbk_table::GBK_TABLE;
use crate::unicode_table::{CP1252_TABLE, NONPRINTABLE_RANGES};

const SSID_MAX: usize = 32;

/// Sanitize an SSID for filesystem path safety.
///
/// Every character outside `[A-Za-z0-9_-]` becomes `_`, the result is truncated to
/// 32 characters, and an empty result becomes `hidden`.
pub fn safe_ssid(ssid: Option<&str>) -> String {
    let base: String = ssid
        .unwrap_or("")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .take(SSID_MAX)
        .collect();
    if base.is_empty() { "hidden".to_string() } else { base }
}

/// `aa:bb:cc:dd:ee:ff` -> `aa-bb-cc-dd-ee-ff`.
pub fn bssid_to_dashed(bssid: &str) -> String {
    bssid.replace(':', "-").to_lowercase()
}

/// `aa-bb-cc-dd-ee-ff` -> `aa:bb:cc:dd:ee:ff`.
pub fn bssid_to_colon(dashed: &str) -> String {
    dashed.replace('-', ":").to_lowercase()
}

/// Python-compatible `str.isprintable()` using the generated Unicode ranges.
pub fn is_printable(character: char) -> bool {
    let code = character as u32;
    match NONPRINTABLE_RANGES.binary_search_by(|&(start, end)| {
        if code < start {
            std::cmp::Ordering::Greater
        } else if code > end {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    }) {
        Ok(_) => false,
        Err(_) => true,
    }
}

fn push_hex_byte(out: &mut String, byte: u8) {
    use std::fmt::Write;
    let _ = write!(out, "\\x{byte:02x}");
}

fn push_char_code(out: &mut String, character: char) {
    if is_printable(character) {
        out.push(character);
    } else {
        use std::fmt::Write;
        let _ = write!(out, "\\x{:02x}", character as u32);
    }
}

/// Decode UTF-8 the way Python's `errors="ignore"` does: skip invalid bytes.
fn decode_utf8_ignore(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(error) => {
                let valid_up_to = error.valid_up_to();
                if let Ok(valid) = std::str::from_utf8(&rest[..valid_up_to]) {
                    out.push_str(valid);
                }
                let skip = error.error_len().unwrap_or(rest.len() - valid_up_to);
                rest = &rest[valid_up_to + skip..];
            }
        }
    }
    out
}

/// `wifit3.dot11.ie.ssid_text`: UTF-8 with undecodable bytes dropped, and each
/// non-printable character rendered as `\xNN` of its UTF-8 bytes, or `\xNN` per
/// raw byte when nothing decodes.
pub fn ssid_text(bytes: &[u8]) -> String {
    let text = decode_utf8_ignore(bytes);
    if text.is_empty() {
        let mut out = String::new();
        for &byte in bytes {
            push_hex_byte(&mut out, byte);
        }
        return out;
    }
    let mut out = String::new();
    let mut buf = [0u8; 4];
    for character in text.chars() {
        if is_printable(character) {
            out.push(character);
        } else {
            let encoded = character.encode_utf8(&mut buf);
            for &byte in encoded.as_bytes() {
                push_hex_byte(&mut out, byte);
            }
        }
    }
    out
}

fn is_gb2312_pairs(bytes: &[u8]) -> bool {
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] < 0x80 {
            index += 1;
        } else if index + 1 < bytes.len()
            && (0xa1..=0xfe).contains(&bytes[index])
            && (0xa1..=0xfe).contains(&bytes[index + 1])
        {
            index += 2;
        } else {
            return false;
        }
    }
    true
}

fn gbk_code(lead: u8, trail: u8) -> Option<char> {
    if !(0xa1..=0xf7).contains(&lead) || !(0xa1..=0xfe).contains(&trail) {
        return None;
    }
    let index = usize::from(lead - 0xa1) * 94 + usize::from(trail - 0xa1);
    let code = u32::from(*GBK_TABLE.get(index)?);
    if code == 0 { None } else { char::from_u32(code) }
}

fn display_gbk(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte < 0x80 {
            push_char_code(&mut out, byte as char);
            index += 1;
        } else if index + 1 < bytes.len() {
            if let Some(character) = gbk_code(byte, bytes[index + 1]) {
                push_char_code(&mut out, character);
                index += 2;
            } else {
                // Python's decoder emits a surrogate for the lead byte and retries
                // the following byte as its own lead.
                push_hex_byte(&mut out, byte);
                index += 1;
            }
        } else {
            push_hex_byte(&mut out, byte);
            index += 1;
        }
    }
    out
}

fn display_cp1252(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &byte in bytes {
        let mapped = CP1252_TABLE[usize::from(byte)];
        if mapped == 0xffff {
            push_hex_byte(&mut out, byte);
        } else if let Some(character) = char::from_u32(u32::from(mapped)) {
            push_char_code(&mut out, character);
        } else {
            push_hex_byte(&mut out, byte);
        }
    }
    out
}

/// `wifit3.text.displayable_ssid`: UTF-8; else GBK when every byte >= 0x80 sits in
/// a GB2312 pair (A1-FE A1-FE); else cp1252. Non-printable characters and bytes
/// the charset has no character for render as `\xNN`.
pub fn displayable_ssid(bytes: &[u8]) -> String {
    if std::str::from_utf8(bytes).is_ok() {
        return ssid_text(bytes);
    }
    if is_gb2312_pairs(bytes) {
        display_gbk(bytes)
    } else {
        display_cp1252(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssid_text_vectors_match_baseline() {
        assert_eq!(ssid_text(b"Caf\xc3\xa9"), "Caf\u{e9}");
        assert_eq!(ssid_text(b"\xd6\xd0\xce\xc4"), "\\xd6\\xd0\\xce\\xc4");
        assert_eq!(ssid_text(b"ab\xc2\x85"), "ab\\xc2\\x85");
        assert_eq!(ssid_text(b"a\x01b\xe9"), "a\\x01b");
        assert_eq!(ssid_text(b""), "");
        assert_eq!(ssid_text(b"\xff\xfe"), "\\xff\\xfe");
        assert_eq!(ssid_text(b"\xffA"), "A");
        assert_eq!(ssid_text(b"\xe2\x82A"), "A");
        assert_eq!(ssid_text(b"\xe2\x82\xac"), "\u{20ac}");
    }

    #[test]
    fn displayable_ssid_vectors_match_baseline() {
        assert_eq!(displayable_ssid(b"Caf\xc3\xa9"), "Caf\u{e9}");
        assert_eq!(displayable_ssid(b"Caf\xe9"), "Caf\u{e9}");
        assert_eq!(displayable_ssid(b"Cr\xe8me"), "Cr\u{e8}me");
        assert_eq!(displayable_ssid(b"\xd6\xd0\xce\xc4"), "\u{4e2d}\u{6587}");
        assert_eq!(displayable_ssid(b"ab\xc2\x85"), "ab\\xc2\\x85");
        assert_eq!(displayable_ssid(b"Caf\x81"), "Caf\\x81");
        assert_eq!(displayable_ssid(b"a\x01b\xe9"), "a\\x01b\u{e9}");
        assert_eq!(displayable_ssid(b""), "");
    }

    #[test]
    fn displayable_ssid_gbk_edge_cases_match_baseline() {
        assert_eq!(displayable_ssid(b"\xf8\xa1"), "\\xf8\\xa1");
        assert_eq!(displayable_ssid(b"\xa2\xab"), "\\xa2\\xab");
        assert_eq!(displayable_ssid(b"\xa2\xab\xa1\xa1"), "\\xa2\\xab\u{3000}");
        assert_eq!(displayable_ssid(b"\xf8\xa1\xa1\xa1"), "\\xf8\u{3000}\\xa1");
        assert_eq!(displayable_ssid(b"\xf8\xa1\xd6\xd0"), "\\xf8\u{2248}\\xd0");
        assert_eq!(displayable_ssid(b"\x80"), "\u{20ac}");
        assert_eq!(displayable_ssid(b"\xa0"), "\\xa0");
    }

    #[test]
    fn printability_matches_python_categories() {
        assert!(is_printable(' '));
        assert!(is_printable('\u{4e2d}'));
        assert!(!is_printable('\u{85}'));
        assert!(!is_printable('\u{a0}'));
        assert!(!is_printable('\u{3000}'));
        assert!(!is_printable('\u{7}'));
    }
}
