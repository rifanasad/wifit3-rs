//! 802.11 information-element builders and RSN helpers (`dot11.ie`).

use wifit3_types::dot11::{CIPHER_AES_128_CMAC, CIPHER_CCMP, RSN_OUI};
pub use wifit3_types::text::ssid_text;

use crate::rsn::parse_rsn_element;

/// Walk Information Elements (1B tag, 1B len), yielding `(tag_id, body, raw)`.
pub fn iter_information_elements(data: &[u8], start: usize) -> Vec<(u8, &[u8], &[u8])> {
    let n = data.len();
    let mut out = Vec::new();
    let mut i = start;
    while i + 2 <= n {
        let tag_id = data[i];
        let length = usize::from(data[i + 1]);
        let end = i + 2 + length;
        if end > n {
            break;
        }
        out.push((tag_id, &data[i + 2..end], &data[i..end]));
        i = end;
    }
    out
}

pub const SUPPORTED_RATES: [u8; 8] = [0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24];
pub const EXT_SUPPORTED_RATES: [u8; 4] = [0x30, 0x48, 0x60, 0x6c];
pub const SUPPORTED_RATES_5GHZ: [u8; 8] = [0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c];
pub const SAE_H2E_ONLY: u8 = 0x80 | 123;

const RSN_HEAD: [u8; 7] = [0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac];
const RSN_TAIL: [u8; 14] =
    [0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x00];

/// RSN IE (tag 48): version 1, `group_cipher`, CCMP pairwise, PSK AKM, PMF off.
pub fn rsn_ie(group_cipher: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(22);
    out.extend_from_slice(&RSN_HEAD);
    out.push(group_cipher);
    out.extend_from_slice(&RSN_TAIL);
    out
}

/// The generic WPA2-PSK-CCMP fallback RSN IE.
pub fn generic_rsn_ie() -> Vec<u8> {
    rsn_ie(CIPHER_CCMP)
}

pub const TIM_IE: [u8; 6] = [0x05, 0x04, 0x00, 0x01, 0x00, 0x00];
pub const ERP_IE: [u8; 3] = [0x2a, 0x01, 0x00];

const fn ht_cap(prefix: [u8; 6]) -> [u8; 28] {
    let mut out = [0u8; 28];
    let mut i = 0;
    while i < 6 {
        out[i] = prefix[i];
        i += 1;
    }
    out
}

pub const AP_HT_CAP_IE: [u8; 28] = ht_cap([0x2d, 0x1a, 0x0c, 0x00, 0x00, 0xff]);
pub const STATION_HT_CAP_IE: [u8; 28] = ht_cap([0x2d, 0x1a, 0x2d, 0x01, 0x1b, 0xff]);
pub const WMM_PARAMETER_IE: [u8; 26] = [
    0xdd, 0x18, 0x00, 0x50, 0xf2, 0x02, 0x01, 0x01, 0x00, 0x00, 0x03, 0xa4, 0x00, 0x00, 0x27, 0xa4,
    0x00, 0x00, 0x42, 0x43, 0x5e, 0x00, 0x62, 0x32, 0x2f, 0x00,
];

pub const ELEMID_COUNTRY: u8 = 0x07;
pub const COUNTRY_STRING_LEN: usize = 3;
const COUNTRY_MAX_TX_POWER_DBM: u8 = 20;
/// The 802.11 SSID element ceiling (octets); longer names are truncated on
/// the wire. Campaigns gate candidate generation on it (`dot11.SSID_MAX_OCTETS`).
pub const SSID_MAX_OCTETS: usize = 32;
const RSN_CAP_MFPC: u16 = 0x0080;
const BIP_CMAC_128: [u8; 4] = [RSN_OUI[0], RSN_OUI[1], RSN_OUI[2], CIPHER_AES_128_CMAC];

/// SSID IE (tag 0), truncated to the 32-byte spec maximum.
pub fn ssid_ie(ssid_bytes: &[u8]) -> Vec<u8> {
    let s = &ssid_bytes[..ssid_bytes.len().min(SSID_MAX_OCTETS)];
    let mut out = Vec::with_capacity(2 + s.len());
    out.push(0x00);
    out.push(s.len() as u8);
    out.extend_from_slice(s);
    out
}

/// Supported Rates IE (tag 1), band-aware.
pub fn rates_ie(channel: i32) -> Vec<u8> {
    let rates: &[u8] = if channel > 14 { &SUPPORTED_RATES_5GHZ } else { &SUPPORTED_RATES };
    let mut out = Vec::with_capacity(2 + rates.len());
    out.extend_from_slice(&[0x01, rates.len() as u8]);
    out.extend_from_slice(rates);
    out
}

/// Extended Supported Rates IE (tag 50), omitted on 5 GHz.
pub fn ext_rates_ie(channel: i32) -> Vec<u8> {
    if channel > 14 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(6);
    out.extend_from_slice(&[0x32, EXT_SUPPORTED_RATES.len() as u8]);
    out.extend_from_slice(&EXT_SUPPORTED_RATES);
    out
}

/// HT Operation IE (tag 61): 20 MHz primary channel, empty basic MCS set.
pub fn ht_operation_ie(channel: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&[0x3d, 22, channel as u8]);
    out.extend_from_slice(&[0u8; 21]);
    out
}

/// DS Parameter Set IE (tag 3): the operating channel.
pub fn ds_param_ie(channel: i32) -> Vec<u8> {
    vec![0x03, 0x01, channel as u8]
}

/// Country IE (tag 7): country string plus one subband triplet for `channel`.
pub fn country_ie(country_string: &[u8], channel: i32) -> Vec<u8> {
    let mut body = country_string.to_vec();
    body.extend_from_slice(&[channel as u8, 1, COUNTRY_MAX_TX_POWER_DBM]);
    let mut out = vec![ELEMID_COUNTRY, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

/// Channel Switch Announcement IE (tag 37): mode 1 halts TX until the switch.
pub fn csa_ie(new_channel: i32, count: u8) -> Vec<u8> {
    vec![0x25, 0x03, 1, new_channel as u8, count]
}

/// Extended Channel Switch Announcement IE (tag 60): mode 1, operating class, channel, count.
pub fn ecsa_ie(new_channel: i32, operating_class: u8, count: u8) -> Vec<u8> {
    vec![0x3c, 0x04, 1, operating_class, new_channel as u8, count]
}

/// Secondary Channel Offset IE (tag 62): 0 = SCN, 1 = above, 3 = below.
pub fn secondary_channel_offset_ie(offset: u8) -> Vec<u8> {
    vec![0x3e, 0x01, offset]
}

/// Rewrite an RSN IE to a single 00-0F-AC AKM (PSK by default) over the AP's ciphers.
pub fn force_psk_akm(rsn_ie: &[u8], akm: u8, pmf_capable: bool) -> Option<Vec<u8>> {
    if rsn_ie.len() < 2 || rsn_ie[0] != 0x30 {
        return None;
    }
    let end = (2 + usize::from(rsn_ie[1])).min(rsn_ie.len());
    let body = &rsn_ie[2..end];
    if body.len() < 8 {
        return None;
    }
    let pw_count = usize::from(u16::from_le_bytes([body[6], body[7]]));
    let akm_off = 8 + 4 * pw_count;
    if akm_off + 2 > body.len() {
        return None;
    }
    let akm_count = usize::from(u16::from_le_bytes([body[akm_off], body[akm_off + 1]]));
    let akm_end = akm_off + 2 + 4 * akm_count;
    if akm_end > body.len() {
        return None;
    }
    let new_akm = [0x01, 0x00, RSN_OUI[0], RSN_OUI[1], RSN_OUI[2], akm];
    let mut new_body = body[..akm_off].to_vec();
    new_body.extend_from_slice(&new_akm);
    if pmf_capable {
        new_body.extend_from_slice(&RSN_CAP_MFPC.to_le_bytes());
        new_body.extend_from_slice(&[0x00, 0x00]);
        new_body.extend_from_slice(&BIP_CMAC_128);
    } else {
        new_body.extend_from_slice(&[0x00, 0x00]);
    }
    let mut out = vec![0x30, new_body.len() as u8];
    out.extend_from_slice(&new_body);
    Some(out)
}

/// Chipset vendor inferred from a vendor-specific IE OUI.
pub fn chipset_by_oui(oui: &[u8]) -> Option<&'static str> {
    match oui {
        [0x00, 0x10, 0x18] => Some("Broadcom"),
        [0x00, 0x0c, 0x43] | [0x00, 0x0c, 0xe7] => Some("MediaTek"),
        [0x00, 0x03, 0x7f] | [0x8c, 0xfd, 0xf0] => Some("Qualcomm"),
        [0x00, 0xe0, 0x4c] => Some("Realtek"),
        _ => None,
    }
}

/// The first RSN IE's single 00-0F-AC AKM and whether an RSN IE is present without one.
pub fn rsn_akm_selection(data: &[u8], start: usize) -> (Option<u8>, bool) {
    let mut offset = start;
    while offset + 2 <= data.len() {
        let tag_id = data[offset];
        let length = usize::from(data[offset + 1]);
        let end = offset + 2 + length;
        if end > data.len() {
            break;
        }
        let val = &data[offset + 2..end];
        if tag_id == 48 {
            if let Some(rsn) = parse_rsn_element(val) {
                if rsn.akm_suite_count == 1 && rsn.akm_suites.len() == 1 {
                    return (Some(rsn.akm_suites[0]), false);
                }
            }
            return (None, true);
        }
        offset = end;
    }
    (None, offset < data.len() && data[offset] == 48)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builders_match_aircrack_wire_shapes() {
        assert_eq!(rsn_ie(CIPHER_CCMP).len(), 22);
        assert_eq!(generic_rsn_ie()[0], 0x30);
        assert_eq!(ssid_ie(&[b'x'; 40]), {
            let mut expected = vec![0u8, 32];
            expected.extend_from_slice(&[b'x'; 32]);
            expected
        });
        assert_eq!(rates_ie(1), {
            let mut expected = vec![1u8, 8];
            expected.extend_from_slice(&SUPPORTED_RATES);
            expected
        });
        assert_eq!(rates_ie(36), {
            let mut expected = vec![1u8, 8];
            expected.extend_from_slice(&SUPPORTED_RATES_5GHZ);
            expected
        });
        assert!(ext_rates_ie(36).is_empty());
        assert_eq!(csa_ie(14, 0), vec![0x25, 0x03, 0x01, 14, 0x00]);
        assert_eq!(ecsa_ie(6, 81, 0), vec![0x3c, 0x04, 0x01, 81, 6, 0x00]);
        assert_eq!(ht_operation_ie(6).len(), 24);
        assert_eq!(country_ie(b"US ", 6)[..2], [7, 6]);
    }

    #[test]
    fn force_psk_akm_rewrites_caps() {
        let src = [
            0x30, 0x14, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f,
            0xac, 2, 0x80, 0x00,
        ];
        let clean = force_psk_akm(&src, 2, false).expect("clean");
        assert_eq!(clean.len(), 22);
        assert_eq!(&clean[clean.len() - 2..], &[0, 0]);
        let pmf = force_psk_akm(&src, 2, true).expect("pmf");
        assert_eq!(&pmf[pmf.len() - 8..], &[0x80, 0, 0, 0, 0x00, 0x0f, 0xac, 6]);
        assert!(force_psk_akm(&[0x30, 0x02, 0, 0], 2, false).is_none());
    }

    #[test]
    fn force_psk_akm_matches_the_baseline_cases() {
        // SAE + PSK (SAE listed first) → rewritten to a single PSK AKM.
        let sae_first = bytes_from_hex("30180100000fac040100000fac040200000fac08000fac020000");
        assert_eq!(
            force_psk_akm(&sae_first, 2, false).as_deref(),
            Some(bytes_from_hex("30140100000fac040100000fac040100000fac020000").as_slice())
        );

        // Non-PMF target: force single PSK, author clean 0x0000 caps, and
        // never echo the AP's MFP tail (its raw caps / PMKID list /
        // group-mgmt cipher).
        let mfp_tail = bytes_from_hex("30180100000fac040100000fac040100000fac028c00000fac06");
        let out = force_psk_akm(&mfp_tail, 2, false).expect("clean");
        assert_eq!(
            out.as_slice(),
            bytes_from_hex("30140100000fac040100000fac040100000fac020000").as_slice()
        );
        assert!(out.ends_with(&[0x00, 0x00])); // explicit clean RSN caps (no MFP)
        assert!(!out.windows(3).any(|window| window == [0x0f, 0xac, 0x06])); // BIP dropped

        // PMF-capable target (WPA3→WPA2 transition): MFPC=1 (MFPR clear),
        // PMKID-count 0, BIP-CMAC-128 group mgmt.
        let plain = bytes_from_hex("30140100000fac040100000fac040100000fac020000");
        let pmf = force_psk_akm(&plain, 2, true).expect("pmf");
        assert_eq!(pmf[0], 0x30);
        assert_eq!(pmf[1] as usize, pmf.len() - 2); // well-formed RSN IE
        assert!(pmf.windows(6).any(|window| window == [0x01, 0x00, 0x00, 0x0f, 0xac, 0x02]));
        assert!(pmf.ends_with(&[0x00, 0x00, 0x00, 0x0f, 0xac, 0x06])); // caps + PMKID 0 + BIP
        let caps = u16::from_le_bytes([pmf[pmf.len() - 8], pmf[pmf.len() - 7]]);
        assert!(caps & 0x0080 != 0 && caps & 0x0040 == 0); // MFPC set, MFPR clear

        // Not an RSN IE (tag 0xDD).
        assert!(force_psk_akm(b"\xdd\x10rubbish!!", 2, false).is_none());
    }

    fn bytes_from_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn rsn_selection_handles_presence_and_truncation() {
        let ie = [0x30, 0x02, 0x01, 0x00];
        assert_eq!(rsn_akm_selection(&ie, 0), (None, true));
        assert_eq!(rsn_akm_selection(&[0x00, 0x01, b'a', 0x30], 0), (None, true));
        assert_eq!(rsn_akm_selection(&[0x00, 0x01, b'a'], 0), (None, false));
        assert_eq!(iter_information_elements(&[0x00, 0x0a, 1, 2], 0).len(), 0);
    }
}
