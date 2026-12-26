//! Decoded Information Elements of a beacon, probe response or (re)association request.

use wifit3_types::dot11::{
    ChannelSwitchAnnouncement, PSK_AKM_SUITES, SAE_AKM_SUITES, SaePwe, WPA_OUI,
};

use crate::ie::{SAE_H2E_ONLY, chipset_by_oui, iter_information_elements, ssid_text};
use crate::rsn::WpaElement;
use crate::rsn::{RsnElement, classify_wpa3_enterprise, parse_rsn_element, parse_wpa_element};
use crate::wsc::element::{WpsElement, parse_wps_element};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elements {
    pub ssid: Option<String>,
    pub ssid_bytes: Option<Vec<u8>>,
    pub channel: Option<u8>,
    pub encryption: String,
    pub rsn: Option<RsnElement>,
    pub rsn_element_raw: Option<Vec<u8>>,
    pub wpa: Option<WpaElement>,
    pub wps: Option<WpsElement>,
    pub chipset: Option<String>,
    pub beacon_protection: bool,
    pub wpa3: bool,
    pub transition_mode: bool,
    pub channel_switch: Option<ChannelSwitchAnnouncement>,
    pub sae_pwe: SaePwe,
}

impl Elements {
    pub fn pairwise_cipher(&self) -> Option<&str> {
        if let Some(rsn) = &self.rsn {
            return rsn.pairwise_cipher.as_deref();
        }
        self.wpa.as_ref().and_then(|wpa| wpa.pairwise_cipher.as_deref())
    }

    pub fn akms(&self) -> Vec<String> {
        if let Some(rsn) = &self.rsn {
            return rsn.akms.clone();
        }
        self.wpa.as_ref().map(|wpa| wpa.akms.clone()).unwrap_or_default()
    }

    pub fn akm_suites(&self) -> Vec<u8> {
        if let Some(rsn) = &self.rsn {
            return rsn.akm_suites.clone();
        }
        self.wpa.as_ref().map(|wpa| wpa.akm_suites.clone()).unwrap_or_default()
    }

    pub fn vendor_akm_offered(&self) -> bool {
        if let Some(rsn) = &self.rsn {
            return rsn.vendor_akm_offered;
        }
        self.wpa.as_ref().is_some_and(|wpa| wpa.vendor_akm_offered)
    }

    pub fn pmf_capable(&self) -> bool {
        self.rsn.as_ref().is_some_and(|rsn| rsn.pmf_capable)
    }

    pub fn pmf_required(&self) -> bool {
        self.rsn.as_ref().is_some_and(|rsn| rsn.pmf_required)
    }
}

fn encryption_label(
    privacy: bool,
    has_rsn: bool,
    has_wpa: bool,
    has_wpa3: bool,
    transition_mode: bool,
    akms: &[String],
    pairwise_cipher: Option<&str>,
) -> String {
    if has_rsn {
        let has_sae = akms.iter().any(|a| a.contains("SAE"));
        let has_psk = akms.iter().any(|a| a.contains("PSK"));
        let enterprise: Vec<&str> = akms
            .iter()
            .filter(|a| a.starts_with("EAP") || a.starts_with("FT-EAP"))
            .map(String::as_str)
            .collect();
        let has_owe = akms.iter().any(|a| a == "OWE");
        let wpa_tag = if transition_mode {
            "WPA2/WPA3"
        } else if has_wpa3 {
            "WPA3"
        } else if has_owe {
            "OWE"
        } else {
            "WPA2"
        };
        let akm_tag: Option<String> = if has_sae && has_psk {
            Some("PSK+SAE".to_string())
        } else if has_sae {
            Some("SAE".to_string())
        } else if has_owe {
            None
        } else if !enterprise.is_empty() && has_psk {
            Some(format!("PSK+{}", enterprise.join("+")))
        } else if !enterprise.is_empty() {
            Some(enterprise.join("+"))
        } else if has_psk {
            Some("PSK".to_string())
        } else if !akms.is_empty() {
            Some(akms.join("+"))
        } else {
            None
        };
        let mut parts = vec![wpa_tag.to_string()];
        if let Some(tag) = akm_tag {
            parts.push(tag);
        }
        if let Some(cipher) = pairwise_cipher {
            parts.push(cipher.to_string());
        }
        return parts.join("-");
    }
    if has_wpa {
        if akms.is_empty() {
            return "WPA-PSK-TKIP".to_string();
        }
        let mut parts = vec!["WPA".to_string(), akms.join("+")];
        if let Some(cipher) = pairwise_cipher {
            parts.push(cipher.to_string());
        }
        return parts.join("-");
    }
    if privacy { "WEP".to_string() } else { "OPEN".to_string() }
}

/// Decode Information Elements; `privacy` is the Capability field's Privacy bit.
pub fn parse_elements(elements: &[u8], privacy: bool) -> Elements {
    let mut ssid: Option<String> = None;
    let mut ssid_bytes: Option<Vec<u8>> = None;
    let mut has_wpa = false;
    let mut has_rsn = false;
    let mut has_wpa3 = false;
    let mut transition_mode = false;
    let mut beacon_protection = false;
    let mut rsn_element: Option<RsnElement> = None;
    let mut rsn_element_raw: Option<Vec<u8>> = None;
    let mut wpa_element: Option<WpaElement> = None;
    let mut chipset: Option<String> = None;
    let mut channel_ds: Option<u8> = None;
    let mut channel_ht: Option<u8> = None;
    let mut channel_vht: Option<u8> = None;
    let mut channel_switch: Option<ChannelSwitchAnnouncement> = None;
    let mut sae_h2e_only_selector = false;
    let mut rsnxe_bodies: Vec<Vec<u8>> = Vec::new();
    let mut seen_ssid = false;
    let mut wps_payloads: Vec<Vec<u8>> = Vec::new();

    for (tag_id, tag_data, raw_elem) in iter_information_elements(elements, 0) {
        match tag_id {
            0 if !seen_ssid => {
                seen_ssid = true;
                if tag_data.len() <= 32 {
                    if tag_data.iter().all(|&b| b == 0) {
                        ssid_bytes = Some(tag_data.to_vec());
                    } else {
                        ssid = Some(ssid_text(tag_data));
                        ssid_bytes = Some(tag_data.to_vec());
                    }
                }
            }
            1 | 50 => {
                if tag_data.contains(&SAE_H2E_ONLY) {
                    sae_h2e_only_selector = true;
                }
            }
            3 => {
                if tag_data.len() == 1 {
                    channel_ds = Some(tag_data[0]);
                }
            }
            61 => {
                if !tag_data.is_empty() {
                    channel_ht = Some(tag_data[0]);
                }
            }
            192 => {
                if tag_data.len() >= 2 {
                    channel_vht = Some(tag_data[1]);
                }
            }
            37 => {
                if tag_data.len() == 3 && channel_switch.is_none() {
                    channel_switch = Some(ChannelSwitchAnnouncement {
                        new_channel: tag_data[1],
                        count: tag_data[2],
                    });
                }
            }
            60 => {
                if tag_data.len() == 4 {
                    channel_switch = Some(ChannelSwitchAnnouncement {
                        new_channel: tag_data[2],
                        count: tag_data[3],
                    });
                }
            }
            127 => {
                if tag_data.len() >= 11 {
                    beacon_protection = tag_data[10] & 0x10 != 0;
                }
            }
            48 => {
                has_rsn = true;
                if let Some(rsn) = parse_rsn_element(tag_data) {
                    rsn_element_raw = Some(raw_elem.to_vec());
                    has_wpa3 = rsn.akm_suites.iter().any(|s| SAE_AKM_SUITES.contains(s));
                    transition_mode =
                        has_wpa3 && rsn.akm_suites.iter().any(|s| PSK_AKM_SUITES.contains(s));
                    rsn_element = Some(rsn);
                } else if rsn_element.is_none() && rsn_element_raw.is_none() {
                    rsn_element_raw = Some(raw_elem.to_vec());
                }
            }
            244 => rsnxe_bodies.push(tag_data.to_vec()),
            221 => {
                if tag_data.len() >= 4 {
                    let oui = &tag_data[..3];
                    let oui_type = tag_data[3];
                    if oui == WPA_OUI {
                        if oui_type == 1 {
                            has_wpa = true;
                            if wpa_element.is_none() {
                                wpa_element = parse_wpa_element(tag_data);
                            }
                        } else if oui_type == 4 {
                            wps_payloads.push(tag_data[4..].to_vec());
                        }
                    } else if chipset.is_none() {
                        chipset = chipset_by_oui(oui).map(str::to_string);
                    }
                }
            }
            _ => {}
        }
    }

    let wps_element = if wps_payloads.is_empty() {
        None
    } else {
        let joined: Vec<u8> = wps_payloads.concat();
        Some(parse_wps_element(&joined))
    };
    if rsn_element.is_none() && wpa_element.is_some() {
        has_rsn = false;
    }
    if let Some(rsn) = &rsn_element {
        let (wpa3_enterprise, enterprise_transition) = classify_wpa3_enterprise(rsn, has_wpa);
        has_wpa3 = has_wpa3 || wpa3_enterprise;
        transition_mode = transition_mode || enterprise_transition;
    }
    let mut sae_pwe = SaePwe::HuntAndPeckOnly;
    if sae_h2e_only_selector {
        sae_pwe = SaePwe::HashToElementOnly;
    } else if rsnxe_bodies.len() == 1 {
        let rsnxe = &rsnxe_bodies[0];
        if !rsnxe.is_empty()
            && rsnxe.len() == usize::from(rsnxe[0] & 0x0f) + 1
            && rsnxe[0] & 0x20 != 0
        {
            sae_pwe = SaePwe::Both;
        }
    }
    let channel = channel_ds.or(channel_ht).or(channel_vht);
    let (akms, pairwise_cipher) = if let Some(rsn) = &rsn_element {
        (rsn.akms.clone(), rsn.pairwise_cipher.clone())
    } else if let Some(wpa) = &wpa_element {
        (wpa.akms.clone(), wpa.pairwise_cipher.clone())
    } else {
        (Vec::new(), None)
    };
    let encryption = encryption_label(
        privacy,
        has_rsn,
        has_wpa,
        has_wpa3,
        transition_mode,
        &akms,
        pairwise_cipher.as_deref(),
    );
    Elements {
        ssid,
        ssid_bytes,
        channel,
        encryption,
        rsn: rsn_element,
        rsn_element_raw,
        wpa: wpa_element,
        wps: wps_element,
        chipset,
        beacon_protection,
        wpa3: has_wpa3,
        transition_mode,
        channel_switch,
        sae_pwe,
    }
}
