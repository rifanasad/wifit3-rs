//! Decoding of the WPS vendor element (`dot11.wsc.element`).

use crate::wsc::attrs::*;
use crate::wsc::identity::{device_type_label, wps_text};
use crate::wsc::tlv::iter_wsc_tlvs;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WpsElement {
    pub locked: bool,
    pub state: Option<u8>,
    pub version: Option<String>,
    pub config_methods: u16,
    pub device_password_id: Option<u16>,
    pub selected_registrar: bool,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub device_name: Option<String>,
    pub device_type: Option<String>,
}

fn wps_version2(vext: &[u8]) -> Option<u8> {
    if vext.len() < 3 || vext[..3] != [0x00, 0x37, 0x2a] {
        return None;
    }
    let mut j = 3usize;
    while j + 2 <= vext.len() {
        let sub_id = vext[j];
        let sub_len = usize::from(vext[j + 1]);
        j += 2;
        if j + sub_len > vext.len() {
            break;
        }
        if sub_id == 0x00 && sub_len >= 1 {
            return Some(vext[j]);
        }
        j += sub_len;
    }
    None
}

fn be16(value: &[u8]) -> u16 {
    u16::from_be_bytes([value[0], value[1]])
}

fn set_text(target: &mut Option<String>, value: &[u8]) {
    let text = wps_text(value);
    if !text.is_empty() {
        *target = Some(text);
    }
}

/// Walk the WPS IE's nested big-endian TLVs and surface the attacker-relevant subset.
pub fn parse_wps_element(data: &[u8]) -> WpsElement {
    let mut element = WpsElement::default();
    let mut version1 = false;
    let mut version2 = 0u8;
    for (attr, val) in iter_wsc_tlvs(data, 0) {
        let ln = val.len();
        match attr {
            ATTR_AP_SETUP_LOCKED if ln >= 1 => element.locked = val[0] == 0x01,
            ATTR_WPS_STATE if ln >= 1 => element.state = Some(val[0]),
            ATTR_CONFIG_METHODS if ln >= 2 => element.config_methods = be16(val),
            ATTR_DEV_PASSWORD_ID if ln >= 2 => element.device_password_id = Some(be16(val)),
            ATTR_SELECTED_REGISTRAR if ln >= 1 => element.selected_registrar = val[0] == 0x01,
            ATTR_MANUFACTURER => set_text(&mut element.manufacturer, val),
            ATTR_MODEL_NAME => set_text(&mut element.model_name, val),
            ATTR_MODEL_NUMBER => set_text(&mut element.model_number, val),
            ATTR_DEV_NAME => set_text(&mut element.device_name, val),
            ATTR_PRIMARY_DEV_TYPE => {
                if let Some(label) = device_type_label(Some(val)) {
                    element.device_type = Some(label.to_string());
                }
            }
            ATTR_VERSION if ln >= 1 => version1 = true,
            ATTR_VENDOR_EXTENSION => {
                if let Some(v2) = wps_version2(val) {
                    version2 = v2;
                }
            }
            _ => {}
        }
    }
    element.version = if version2 >= 0x20 {
        Some("2.0".to_string())
    } else if version1 {
        Some("1.0".to_string())
    } else {
        None
    };
    element
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wsc::tlv::{tlv, tlv_u8, tlv_u16};

    #[test]
    fn wps_element_surfaces_configured_attributes() {
        let mut data = tlv_u8(ATTR_VERSION, 0x10);
        data.extend_from_slice(&tlv_u8(ATTR_AP_SETUP_LOCKED, 1));
        data.extend_from_slice(&tlv_u8(ATTR_WPS_STATE, 2));
        data.extend_from_slice(&tlv(ATTR_MANUFACTURER, b"Acme\x00"));
        data.extend_from_slice(&tlv_u16(ATTR_CONFIG_METHODS, 0x008c));
        data.extend_from_slice(&tlv_u16(ATTR_DEV_PASSWORD_ID, 4));
        data.extend_from_slice(&tlv_u8(ATTR_SELECTED_REGISTRAR, 1));
        data.extend_from_slice(&tlv(ATTR_PRIMARY_DEV_TYPE, &[0, 1, 0, 0x50]));
        let mut vext = vec![0x00, 0x37, 0x2a, 0x00, 0x01, 0x20];
        vext.push(0x00);
        data.extend_from_slice(&tlv(ATTR_VENDOR_EXTENSION, &vext));
        let element = parse_wps_element(&data);
        assert!(element.locked && element.selected_registrar);
        assert_eq!(element.state, Some(2));
        assert_eq!(element.version.as_deref(), Some("2.0"));
        assert_eq!(element.config_methods, 0x008c);
        assert_eq!(element.device_password_id, Some(4));
        assert_eq!(element.manufacturer.as_deref(), Some("Acme"));
        assert_eq!(element.device_type.as_deref(), Some("computer"));
    }
}
