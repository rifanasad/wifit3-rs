//! 802.11 Deauthentication / Disassociation frame builder (`dot11.deauth`).

use crate::mac::mac_header;
use crate::packet::is_group_mac;

pub const REASON_DEAUTH_LEAVING: u16 = 3;
pub const REASON_4WAY_HANDSHAKE_TIMEOUT: u16 = 15;

const REASON_CODES: &[(u16, &str)] = &[
    (1, "unspecified"),
    (2, "prev-auth-invalid"),
    (3, "deauth-leaving"),
    (4, "disassoc-inactivity"),
    (5, "ap-overloaded"),
    (6, "class2-from-nonauth"),
    (7, "class3-from-nonassoc"),
    (8, "disassoc-leaving"),
    (9, "not-authenticated"),
    (10, "power-cap-unacceptable"),
    (11, "supported-channels-unacceptable"),
    (13, "invalid-ie"),
    (14, "mic-failure"),
    (15, "4way-timeout"),
    (16, "group-key-timeout"),
    (17, "handshake-ie-mismatch"),
    (18, "group-cipher-invalid"),
    (19, "pairwise-cipher-invalid"),
    (20, "akm-invalid"),
    (21, "unsupported-rsne-version"),
    (22, "invalid-rsne-caps"),
    (23, "802.1X-auth-failed"),
    (24, "cipher-suite-rejected"),
    (31, "pmf-policy-violation"),
];

/// Human name for an 802.11 deauth/disassoc reason code.
pub fn reason_description(code: Option<u16>) -> String {
    match code {
        None => "none".to_string(),
        Some(code) => match REASON_CODES.iter().find(|(id, _)| *id == code) {
            Some((_, name)) => (*name).to_string(),
            None => format!("unknown(0x{code:02x})"),
        },
    }
}

/// SIFS + 1 Mbps long-preamble ACK NAV used by injectors.
const DEAUTH_ACK_NAV_US: u16 = 0x013a;

/// Little-endian duration/NAV: zero for a group destination, ACK NAV for unicast.
pub fn deauth_nav_bytes(dest_mac: &str) -> [u8; 2] {
    let nav = if is_group_mac(dest_mac) { 0 } else { DEAUTH_ACK_NAV_US };
    nav.to_le_bytes()
}

/// One 802.11 Deauth (default) or Disassoc MPDU (no FCS).
pub fn build_deauth(
    a1: &[u8],
    a2: &[u8],
    a3: &[u8],
    reason: u16,
    disassoc: bool,
    duration: [u8; 2],
) -> Vec<u8> {
    let subtype: u8 = if disassoc { 0x0a } else { 0x0c };
    let mut out = mac_header([subtype << 4, 0x00], a1, a2, a3, duration);
    out.extend_from_slice(&reason.to_le_bytes());
    out
}

/// A client→AP deauth (default) / disassoc announcing we're leaving the BSS
/// (`wlan.station.build_client_leaving`).
pub fn build_client_leaving(bssid: &[u8], our_mac: &[u8], deauth: bool) -> Vec<u8> {
    build_deauth(
        bssid,
        our_mac,
        bssid,
        if deauth { REASON_DEAUTH_LEAVING } else { 8 },
        !deauth,
        [0, 0],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_descriptions_match_baseline() {
        assert_eq!(reason_description(None), "none");
        assert_eq!(reason_description(Some(3)), "deauth-leaving");
        assert_eq!(reason_description(Some(15)), "4way-timeout");
        assert_eq!(reason_description(Some(99)), "unknown(0x63)");
        assert_eq!(reason_description(Some(0x123)), "unknown(0x123)");
    }

    #[test]
    fn client_leaving_deauth_frame_matches_baseline() {
        // tests/campaigns/test_wps_pbc_recovery.py::test_build_client_leaving_deauth_frame
        let ap = [0x34, 0x21, 0x09, 0x00, 0x01, 0xFF];
        let us = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let frame = build_client_leaving(&ap, &us, true);
        assert_eq!(frame[0], 0xC0); // mgmt, subtype DEAUTH (0x0C << 4)
        assert_eq!(frame[1], 0x00);
        assert_eq!(&frame[4..10], &ap); // addr1 = AP (receiver)
        assert_eq!(&frame[10..16], &us); // addr2 = us (sender)
        assert_eq!(&frame[16..22], &ap); // addr3 = AP (BSSID)
        assert_eq!(u16::from_le_bytes([frame[24], frame[25]]), 3); // reason 3 = STA leaving
        assert_eq!(frame.len(), 26);
    }

    #[test]
    fn client_leaving_disassoc_variant_matches_baseline() {
        // tests/campaigns/test_wps_pbc_recovery.py::test_build_client_leaving_disassoc_variant
        let ap = [0x34, 0x21, 0x09, 0x00, 0x01, 0xFF];
        let us = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
        let frame = build_client_leaving(&ap, &us, false);
        assert_eq!(frame[0], 0xA0); // subtype DISASSOC (0x0A << 4)
        assert_eq!(u16::from_le_bytes([frame[24], frame[25]]), 8); // reason 8 = STA leaving (disassoc)
    }

    #[test]
    fn deauth_frame_and_nav_match_baseline() {
        let a1 = [0xaa, 0, 0, 0, 0, 1];
        let a2 = [0xbb, 0, 0, 0, 0, 2];
        let a3 = [0xaa, 0, 0, 0, 0, 1];
        let frame = build_deauth(&a1, &a2, &a3, 7, false, [0x3a, 0x01]);
        assert_eq!(&frame[..2], &[0xc0, 0x00]);
        assert_eq!(&frame[24..], &[7, 0]);
        assert_eq!(&frame[10..16], &a2);
        let disassoc = build_deauth(&a1, &a2, &a3, 8, true, [0, 0]);
        assert_eq!(&disassoc[..2], &[0xa0, 0x00]);
        assert_eq!(deauth_nav_bytes("ff:ff:ff:ff:ff:ff"), [0, 0]);
        assert_eq!(deauth_nav_bytes("01:00:5e:00:00:01"), [0, 0]);
        assert_eq!(deauth_nav_bytes("aa:bb:cc:dd:ee:ff"), [0x3a, 0x01]);
        assert_eq!(deauth_nav_bytes("bogus"), [0, 0]);
    }
}
