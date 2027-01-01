use super::*;
use wifit3_types::CaptureType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualCredential {
    pub kind: CaptureType,
    pub ssid: String,
    pub bssid: String,
    pub value: String,
    pub ssid_bytes: Option<Vec<u8>>,
}

pub fn credential_kinds() -> [(CaptureType, &'static str); 3] {
    [
        (CaptureType::WpaPsk, "WPA PSK"),
        (CaptureType::WpsPin, "WPS PIN"),
        (CaptureType::Wep, "WEP key"),
    ]
}

pub fn placeholder_for(kind: CaptureType) -> &'static str {
    match kind {
        CaptureType::WpaPsk => PLACEHOLDER_WPA_PSK,
        CaptureType::WpsPin => PLACEHOLDER_WPS_PIN,
        CaptureType::Wep => PLACEHOLDER_WEP,
        _ => PLACEHOLDER_WPA_PSK,
    }
}

fn is_hex_digit(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

fn fullmatch_digits(value: &str, widths: &[usize]) -> bool {
    let chars: Vec<char> = value.chars().collect();
    widths.contains(&chars.len()) && chars.iter().all(|ch| ch.is_ascii_digit())
}

fn fullmatch_hex(value: &str, widths: &[usize]) -> bool {
    let bytes = value.as_bytes();
    widths.contains(&bytes.len()) && bytes.iter().all(|byte| is_hex_digit(*byte))
}

fn fullmatch_hex_digits(value: &str, width: usize) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == width && bytes.iter().all(|byte| is_hex_digit(*byte))
}

/// `[0-9a-f]{2}(?::[0-9a-f]{2}){5}` anchored, lowercase only (baseline).
pub fn valid_bssid(bssid: &str) -> bool {
    let parts: Vec<&str> = bssid.split(':').collect();
    parts.len() == 6
        && parts.iter().all(|part| {
            part.len() == 2
                && part.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

fn is_valid_psk(psk: &str) -> bool {
    let bytes: Vec<u8> = if psk.starts_with("$HEX[") && psk.ends_with(']') {
        let inner = &psk[5..psk.len() - 1];
        if inner.len() % 2 == 0 && inner.bytes().all(is_hex_digit) {
            inner
                .as_bytes()
                .chunks(2)
                .map(|pair| {
                    let hi = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
                    let lo = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
                    (hi << 4) | lo
                })
                .collect()
        } else {
            psk.as_bytes().to_vec()
        }
    } else {
        psk.as_bytes().to_vec()
    };
    (8..=63).contains(&bytes.len())
}

/// Why the typed credential can't be saved, or `None` when valid.
pub fn credential_error(
    ssid_bytes: &[u8],
    bssid: &str,
    kind: CaptureType,
    value: &str,
) -> Option<&'static str> {
    if ssid_bytes.is_empty() || ssid_bytes.len() > 32 {
        return Some("SSID must be 1-32 bytes");
    }
    if !valid_bssid(bssid) {
        return Some("Enter a colon-separated BSSID");
    }
    match kind {
        CaptureType::WpaPsk => {
            if !(is_valid_psk(value) || fullmatch_hex_digits(value, 64)) {
                return Some("WPA PSK must be 8-63 bytes or 64 hex digits");
            }
        }
        CaptureType::WpsPin => {
            if !fullmatch_digits(value, &[4, 8]) {
                return Some("WPS PIN must contain 4 or 8 digits");
            }
        }
        CaptureType::Wep => {
            let ascii_len = value.chars().count();
            let ascii = (ascii_len == 5 || ascii_len == 13) && value.is_ascii();
            if !(ascii || fullmatch_hex(value, &[10, 26])) {
                return Some("WEP key must be 5/13 ASCII characters or 10/26 hex digits");
            }
        }
        _ => {}
    }
    None
}
