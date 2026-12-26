//! RSN and legacy WPA element parsing plus WPA3-Enterprise classification (`dot11.rsn`).

use wifit3_types::dot11::{
    AKM_802_1X, AKM_802_1X_SHA256, AKM_802_1X_SUITE_B_192, AKM_FT_802_1X_SUITE_B_192,
    CIPHER_BIP_GMAC_256, CIPHER_CCMP, CIPHER_CCMP_256, CIPHER_GCMP, CIPHER_GCMP_256,
    ENTERPRISE_AKM_SUITES, RSN_OUI, WPA_OUI,
};

pub const AKM_SELECTOR_OSEN: [u8; 4] = [0x50, 0x6f, 0x9a, 0x01];
pub const AKM_SELECTOR_DPP: [u8; 4] = [0x50, 0x6f, 0x9a, 0x02];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsnElement {
    pub group_cipher_suite: Option<u8>,
    pub pairwise_cipher: Option<String>,
    pub pairwise_cipher_suites: Vec<u8>,
    pub pairwise_cipher_count: u16,
    pub akms: Vec<String>,
    pub akm_suites: Vec<u8>,
    pub akm_suite_count: u16,
    pub vendor_akm_offered: bool,
    pub pmf_capable: bool,
    pub pmf_required: bool,
    pub group_management_cipher_suite: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WpaElement {
    pub pairwise_cipher: Option<String>,
    pub akms: Vec<String>,
    pub akm_suites: Vec<u8>,
    pub vendor_akm_offered: bool,
}

const CIPHER_NAMES: &[(u8, &str)] = &[
    (1, "WEP-40"),
    (2, "TKIP"),
    (4, "CCMP"),
    (5, "WEP-104"),
    (6, "BIP-CMAC-128"),
    (8, "GCMP-128"),
    (9, "GCMP-256"),
    (10, "CCMP-256"),
];

const AKM_NAMES: &[(u8, &str)] = &[
    (1, "EAP"),
    (2, "PSK"),
    (3, "FT-EAP"),
    (4, "FT-PSK"),
    (5, "EAP-SHA256"),
    (6, "PSK-SHA256"),
    (8, "SAE"),
    (9, "FT-SAE"),
    (11, "EAP-SUITE-B"),
    (12, "EAP-SUITE-B-192"),
    (13, "FT-EAP-SUITE-B-192"),
    (14, "FILS-SHA256"),
    (15, "FILS-SHA384"),
    (16, "FT-FILS-SHA256"),
    (17, "FT-FILS-SHA384"),
    (18, "OWE"),
    (19, "FT-PSK-SHA384"),
    (20, "PSK-SHA384"),
    (22, "FT-EAP-SHA384"),
    (23, "EAP-SHA384"),
    (24, "SAE-EXT-KEY"),
    (25, "FT-SAE-EXT-KEY"),
];

/// Lookup a 00-0F-AC cipher suite number.
pub fn cipher_name(suite: u8) -> Option<&'static str> {
    CIPHER_NAMES.iter().find(|(id, _)| *id == suite).map(|(_, name)| *name)
}

/// Lookup a 00-0F-AC AKM suite number.
pub fn akm_name(suite: u8) -> Option<&'static str> {
    AKM_NAMES.iter().find(|(id, _)| *id == suite).map(|(_, name)| *name)
}

fn le16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn suite_hex(suite: &[u8]) -> String {
    suite.iter().map(|b| format!("{b:02x}")).collect()
}

fn suite_name(suite: &[u8]) -> Option<&'static str> {
    if suite.len() != 4 || suite[..3] != RSN_OUI {
        return None;
    }
    cipher_name(suite[3])
}

/// Parse the RSN IE body, or `None` when malformed or truncated.
pub fn parse_rsn_element(tag_data: &[u8]) -> Option<RsnElement> {
    let n = tag_data.len();
    if n < 10 || le16(tag_data, 0)? != 1 {
        return None;
    }
    let group_cipher_suite = if tag_data[2..5] == RSN_OUI { Some(tag_data[5]) } else { None };
    let mut p = 6usize;
    let pairwise_count = le16(tag_data, p)?;
    p += 2;
    if p + 4 * usize::from(pairwise_count) > n {
        return None;
    }
    let mut pairwise: Option<String> = None;
    let mut pairwise_suites = Vec::new();
    for _ in 0..pairwise_count {
        let suite = &tag_data[p..p + 4];
        let name = suite_name(suite);
        if suite[..3] == RSN_OUI {
            pairwise_suites.push(suite[3]);
        }
        if pairwise.is_none() {
            pairwise = name.map(str::to_string);
        }
        p += 4;
    }
    if p + 2 > n {
        return None;
    }
    let akm_count = le16(tag_data, p)?;
    p += 2;
    if p + 4 * usize::from(akm_count) > n {
        return None;
    }
    let mut akms = Vec::new();
    let mut akm_suites = Vec::new();
    let mut vendor_akm_offered = false;
    for _ in 0..akm_count {
        let suite = &tag_data[p..p + 4];
        p += 4;
        let name = if suite[..3] == RSN_OUI {
            let sid = suite[3];
            if !akm_suites.contains(&sid) {
                akm_suites.push(sid);
            }
            akm_name(sid).map_or_else(|| format!("AKM-{}", suite_hex(suite)), str::to_string)
        } else {
            vendor_akm_offered = true;
            if suite == AKM_SELECTOR_OSEN {
                "OSEN".to_string()
            } else if suite == AKM_SELECTOR_DPP {
                "DPP".to_string()
            } else {
                "Vendor".to_string()
            }
        };
        if !akms.contains(&name) {
            akms.push(name);
        }
    }
    let mut pmf_capable = false;
    let mut pmf_required = false;
    let mut group_management_cipher_suite = None;
    if p < n {
        if p + 2 > n {
            return None;
        }
        let rsn_caps = le16(tag_data, p)?;
        pmf_capable = rsn_caps & 0x0080 != 0;
        pmf_required = rsn_caps & 0x0040 != 0;
        p += 2;
        if p < n {
            if p + 2 > n {
                return None;
            }
            let pmkid_count = le16(tag_data, p)?;
            p += 2;
            let pmkid_bytes = 16 * usize::from(pmkid_count);
            if p + pmkid_bytes > n {
                return None;
            }
            p += pmkid_bytes;
            if p < n && p + 4 > n {
                return None;
            }
            if p + 4 <= n && tag_data[p..p + 3] == RSN_OUI {
                group_management_cipher_suite = Some(tag_data[p + 3]);
            }
        }
    }
    Some(RsnElement {
        group_cipher_suite,
        pairwise_cipher: pairwise,
        pairwise_cipher_suites: pairwise_suites,
        pairwise_cipher_count: pairwise_count,
        akms,
        akm_suites,
        akm_suite_count: akm_count,
        vendor_akm_offered,
        pmf_capable,
        pmf_required,
        group_management_cipher_suite,
    })
}

/// Parse a WPA vendor IE body (00-50-F2 type 1 onward), or `None` if malformed.
pub fn parse_wpa_element(tag_data: &[u8]) -> Option<WpaElement> {
    let n = tag_data.len();
    if n < 12 || le16(tag_data, 4)? != 1 {
        return None;
    }
    let pairwise_count = le16(tag_data, 10)?;
    let mut p = 12usize;
    if p + 4 * usize::from(pairwise_count) + 2 > n {
        return None;
    }
    let mut pairwise: Option<String> = None;
    for _ in 0..pairwise_count {
        let suite = &tag_data[p..p + 4];
        if pairwise.is_none() && suite[..3] == WPA_OUI {
            pairwise = cipher_name(suite[3]).map(str::to_string);
        }
        p += 4;
    }
    let akm_count = le16(tag_data, p)?;
    p += 2;
    if p + 4 * usize::from(akm_count) > n {
        return None;
    }
    let mut akms = Vec::new();
    let mut akm_suites = Vec::new();
    let mut vendor_akm_offered = false;
    for _ in 0..akm_count {
        let suite = &tag_data[p..p + 4];
        p += 4;
        let mapped = if suite[..3] == WPA_OUI {
            match suite[3] {
                1 => Some(AKM_802_1X),
                2 => Some(2),
                _ => None,
            }
        } else {
            None
        };
        let name = match mapped {
            Some(akm) => {
                if !akm_suites.contains(&akm) {
                    akm_suites.push(akm);
                }
                akm_name(akm).unwrap_or("Vendor").to_string()
            }
            None => {
                vendor_akm_offered = true;
                "Vendor".to_string()
            }
        };
        if !akms.contains(&name) {
            akms.push(name);
        }
    }
    Some(WpaElement { pairwise_cipher: pairwise, akms, akm_suites, vendor_akm_offered })
}

fn modern_rsn_ciphers(rsn: &RsnElement) -> bool {
    let modern = [CIPHER_CCMP, CIPHER_GCMP, CIPHER_GCMP_256, CIPHER_CCMP_256];
    rsn.group_cipher_suite.is_some_and(|cipher| modern.contains(&cipher))
        && usize::from(rsn.pairwise_cipher_count) == rsn.pairwise_cipher_suites.len()
        && !rsn.pairwise_cipher_suites.is_empty()
        && rsn.pairwise_cipher_suites.iter().all(|cipher| modern.contains(cipher))
}

fn wpa3_enterprise_192_security(rsn: &RsnElement) -> bool {
    rsn.pmf_required
        && rsn.pairwise_cipher_count == 1
        && rsn.pairwise_cipher_suites == [CIPHER_GCMP_256]
        && rsn.group_cipher_suite == Some(CIPHER_GCMP_256)
        && rsn.group_management_cipher_suite == Some(CIPHER_BIP_GMAC_256)
}

fn enterprise_akms_only(rsn: &RsnElement) -> bool {
    usize::from(rsn.akm_suite_count) == rsn.akm_suites.len()
        && !rsn.akm_suites.is_empty()
        && rsn.akm_suites.iter().all(|suite| ENTERPRISE_AKM_SUITES.contains(suite))
}

/// Classify WPA3-Enterprise (and its transition mode) from a parsed RSN element.
pub fn classify_wpa3_enterprise(rsn: &RsnElement, has_wpa: bool) -> (bool, bool) {
    if has_wpa || !rsn.pmf_capable || !enterprise_akms_only(rsn) {
        return (false, false);
    }
    let suites = &rsn.akm_suites;
    if wpa3_enterprise_192_security(rsn) {
        if suites == &[AKM_802_1X_SUITE_B_192] {
            return (true, false);
        }
        let ft_only = suites
            .iter()
            .all(|suite| *suite == AKM_802_1X_SUITE_B_192 || *suite == AKM_FT_802_1X_SUITE_B_192);
        if suites.contains(&AKM_FT_802_1X_SUITE_B_192) && ft_only {
            return (true, false);
        }
    }
    if !modern_rsn_ciphers(rsn) || !suites.contains(&AKM_802_1X_SHA256) {
        return (false, false);
    }
    if suites.contains(&AKM_802_1X) {
        let transition = !rsn.pmf_required;
        return (transition, transition);
    }
    (rsn.pmf_required, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsn_standard_psk_ccmp_parses() {
        let body = [
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
            0x00, 0x0f, 0xac, 0x02, 0x00, 0x00,
        ];
        let rsn = parse_rsn_element(&body).expect("rsn");
        assert_eq!(rsn.group_cipher_suite, Some(CIPHER_CCMP));
        assert_eq!(rsn.pairwise_cipher.as_deref(), Some("CCMP"));
        assert_eq!(rsn.akms, vec!["PSK".to_string()]);
        assert!(!rsn.pmf_capable && !rsn.pmf_required);
        assert!(parse_rsn_element(&body[..9]).is_none());
        assert_eq!(classify_wpa3_enterprise(&rsn, false), (false, false));
    }

    #[test]
    fn wpa_element_parses_tkip_psk() {
        let body = [
            0x00, 0x50, 0xf2, 0x01, 0x01, 0x00, 0x00, 0x50, 0xf2, 0x02, 0x01, 0x00, 0x00, 0x50,
            0xf2, 0x02, 0x01, 0x00, 0x00, 0x50, 0xf2, 0x02,
        ];
        let wpa = parse_wpa_element(&body).expect("wpa");
        assert_eq!(wpa.pairwise_cipher.as_deref(), Some("TKIP"));
        assert_eq!(wpa.akms, vec!["PSK".to_string()]);
        assert!(!wpa.vendor_akm_offered);
        assert!(parse_wpa_element(&body[..11]).is_none());
    }
}
