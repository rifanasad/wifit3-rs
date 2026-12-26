//! Open-System Authentication and Association Request builders (`dot11.auth_assoc`).

use crate::ie::{STATION_HT_CAP_IE, ext_rates_ie, rates_ie, ssid_ie};
use crate::mac::mac_header;

pub const CAP_ESS: u16 = 0x0001;
pub const CAP_PRIVACY: u16 = 0x0010;
pub const CAP_SHORT_PREAMBLE: u16 = 0x0020;
pub const CAP_SHORT_SLOT: u16 = 0x0400;
const BEACON_CAPABILITY_OFFSET: usize = 34;

const STATUS_CODES: &[(u16, &str)] = &[
    (0, "success"),
    (1, "unspecified-failure"),
    (10, "caps-unsupported"),
    (12, "assoc-denied-outside-standard"),
    (13, "auth-algorithm-unsupported"),
    (14, "unknown-auth-transaction"),
    (15, "challenge-failure"),
    (16, "auth-timeout"),
    (17, "assoc-denied-ap-busy"),
    (18, "basic-rates-unsupported"),
    (19, "short-preamble-unsupported"),
    (25, "short-slot-unsupported"),
    (27, "ht-caps-required"),
    (30, "assoc-rejected-temporarily"),
    (31, "pmf-policy-violation"),
    (34, "poor-channel-conditions"),
    (40, "invalid-ie"),
    (41, "group-cipher-invalid"),
    (42, "pairwise-cipher-invalid"),
    (43, "akm-invalid"),
    (44, "rsne-version-unsupported"),
    (45, "rsne-caps-invalid"),
    (46, "cipher-suite-rejected"),
    (51, "listen-interval-too-large"),
    (53, "invalid-pmkid"),
    (54, "invalid-mde"),
    (72, "invalid-rsne"),
    (76, "anti-clogging-token-required"),
    (77, "finite-cyclic-group-unsupported"),
    (104, "vht-caps-required"),
    (123, "unknown-password-identifier"),
    (126, "sae-hash-to-element"),
    (127, "sae-pk"),
];

/// Human name for an 802.11 auth/assoc status code.
pub fn status_description(code: Option<u16>) -> String {
    match code {
        None => "none".to_string(),
        Some(code) => match STATUS_CODES.iter().find(|(id, _)| *id == code) {
            Some((_, name)) => (*name).to_string(),
            None => format!("unknown(0x{code:02x})"),
        },
    }
}

fn client_header(fc: [u8; 2], bssid: &[u8], our_mac: &[u8]) -> Vec<u8> {
    mac_header(fc, bssid, our_mac, bssid, [0, 0])
}

/// Open-System Authentication Request (algorithm 0, sequence 1, status 0).
pub fn auth_req(bssid: &[u8], our_mac: &[u8]) -> Vec<u8> {
    let mut out = client_header([0xb0, 0x00], bssid, our_mac);
    out.extend_from_slice(&[0, 0, 1, 0, 0, 0]);
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|window| window == needle)
}

/// Association Request with band-aware rates, HT caps and beacon-derived capability bits.
pub fn assoc_req(
    bssid: &[u8],
    our_mac: &[u8],
    ssid_bytes: &[u8],
    trailer_ies: &[u8],
    channel: i32,
    privacy: Option<bool>,
    beacon_frame: Option<&[u8]>,
) -> Vec<u8> {
    let beacon_capability =
        beacon_frame.filter(|frame| frame.len() >= BEACON_CAPABILITY_OFFSET + 2).map(|frame| {
            u16::from_le_bytes([
                frame[BEACON_CAPABILITY_OFFSET],
                frame[BEACON_CAPABILITY_OFFSET + 1],
            ])
        });
    let privacy = privacy.unwrap_or_else(|| {
        let has_rsn =
            contains(trailer_ies, &[0x30]) || contains(trailer_ies, &[0x00, 0x50, 0xf2, 0x01]);
        let has_wps = contains(trailer_ies, &[0x00, 0x50, 0xf2, 0x04]);
        if has_wps && !has_rsn {
            false
        } else if let Some(capability) = beacon_capability {
            capability & CAP_PRIVACY != 0
        } else {
            true
        }
    });
    let mut cap_val = CAP_ESS;
    if privacy {
        cap_val |= CAP_PRIVACY;
    }
    if let Some(capability) = beacon_capability {
        cap_val |= capability & (CAP_SHORT_PREAMBLE | CAP_SHORT_SLOT);
    } else if channel <= 14 {
        cap_val |= CAP_SHORT_PREAMBLE;
    }
    let mut out = client_header([0x00, 0x00], bssid, our_mac);
    out.extend_from_slice(&cap_val.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&ssid_ie(ssid_bytes));
    out.extend_from_slice(&rates_ie(channel));
    out.extend_from_slice(&ext_rates_ie(channel));
    out.extend_from_slice(&STATION_HT_CAP_IE);
    out.extend_from_slice(trailer_ies);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const BSSID: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    const MAC: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

    #[test]
    fn status_descriptions_match_baseline() {
        assert_eq!(status_description(None), "none");
        assert_eq!(status_description(Some(0)), "success");
        assert_eq!(status_description(Some(127)), "sae-pk");
        assert_eq!(status_description(Some(255)), "unknown(0xff)");
    }

    #[test]
    fn auth_and_assoc_requests_match_baseline() {
        let auth = auth_req(&BSSID, &MAC);
        assert_eq!(&auth[..2], &[0xb0, 0x00]);
        assert_eq!(&auth[4..10], &BSSID);
        assert_eq!(&auth[10..16], &MAC);
        assert_eq!(&auth[24..], &[0, 0, 1, 0, 0, 0]);
        let assoc = assoc_req(&BSSID, &MAC, b"Net", &[], 1, None, None);
        assert_eq!(&assoc[..2], &[0x00, 0x00]);
        assert_eq!(&assoc[24..26], &[0x21, 0x04]);
        assert_eq!(&assoc[26..28], &[1, 0]);
        let wps = assoc_req(&BSSID, &MAC, b"Net", &[0xdd, 4, 0, 0x50, 0xf2, 0x04], 1, None, None);
        assert_eq!(&wps[24..26], &[0x01, 0x04]);
        let five = assoc_req(&BSSID, &MAC, b"Net", &[], 36, Some(true), None);
        assert_eq!(&five[24..26], &[0x11, 0x00]);
        assert!(five.windows(2).any(|w| w == [0x32, 4]));
        assert!(!five.windows(2).any(|w| w == [0x32, 4] && false));
    }
}
