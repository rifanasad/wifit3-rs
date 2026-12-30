//! EAP / 802.1X framing and RX frame parsing for WSC.

use std::collections::BTreeMap;

use wifit3_crypto::{aes128_cbc_decrypt, pkcs5_unpad};

use crate::eapol::LLC_SNAP_EAPOL;
use crate::mac::mac_header;
use crate::wsc::attrs::*;
use crate::wsc::tlv::parse_tlvs;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedEap {
    pub eap_code: u8,
    pub eap_id: u8,
    pub eap_type: u8,
    pub is_identity_request: bool,
    pub is_eap_failure: bool,
    pub wsc_opcode: u8,
    pub wsc_msg_type: u8,
    pub attrs: BTreeMap<u16, Vec<u8>>,
    pub raw_wsc_attrs: Vec<u8>,
}

pub fn eapol_start() -> Vec<u8> {
    vec![DOT1X_VERSION, DOT1X_TYPE_EAPOL_START, 0, 0]
}

fn eapol_eap(eap_code: u8, eap_id: u8, eap_body: &[u8]) -> Vec<u8> {
    let eap_len = u16::try_from(4 + eap_body.len()).unwrap_or(u16::MAX);
    // The 802.1X Packet Body Length is the whole EAP packet, i.e. `len(eap)` —
    // the same value as the EAP Length field (baseline `_eapol_eap`).
    let dot1x_len = eap_len;
    let mut out = Vec::with_capacity(4 + 4 + eap_body.len());
    out.extend_from_slice(&[DOT1X_VERSION, DOT1X_TYPE_EAP_PACKET]);
    out.extend_from_slice(&dot1x_len.to_be_bytes());
    out.extend_from_slice(&[eap_code, eap_id]);
    out.extend_from_slice(&eap_len.to_be_bytes());
    out.extend_from_slice(eap_body);
    out
}

pub fn eap_identity_response(eap_id: u8, identity: &[u8]) -> Vec<u8> {
    let mut body = vec![EAP_TYPE_IDENTITY];
    body.extend_from_slice(identity);
    eapol_eap(EAP_RESPONSE, eap_id, &body)
}

pub fn eap_wsc_response(eap_id: u8, opcode: u8, wsc_attrs: &[u8]) -> Vec<u8> {
    eap_wsc_response_with_flags(eap_id, opcode, 0x00, wsc_attrs)
}

/// EAP-Response carrying a WFA SimpleConfig body with an explicit WSC flags
/// byte: a zero-length fragmented message sets Length + More Fragments and a
/// declared length of 0 (the Broadcom wps_monitor first-fragment probe).
pub fn eap_wsc_response_with_flags(eap_id: u8, opcode: u8, flags: u8, wsc_attrs: &[u8]) -> Vec<u8> {
    let mut body = vec![EAP_TYPE_EXPANDED];
    body.extend_from_slice(&WFA_VENDOR_ID);
    body.extend_from_slice(&WFA_VENDOR_TYPE_SIMPLECONFIG);
    body.extend_from_slice(&[opcode, flags]);
    body.extend_from_slice(wsc_attrs);
    eapol_eap(EAP_RESPONSE, eap_id, &body)
}

/// Non-QoS data frame (ToDS) carrying an 802.1X payload to the AP.
pub fn build_data_frame(bssid: &[u8], src: &[u8], dst: &[u8], payload_1x: &[u8]) -> Vec<u8> {
    let mut out = mac_header([0x08, 0x01], bssid, src, dst, [0, 0]);
    out.extend_from_slice(&LLC_SNAP_EAPOL);
    out.extend_from_slice(payload_1x);
    out
}

fn find_eapol(frame: &[u8]) -> Option<usize> {
    let window_end = frame.len().min(40);
    for index in 22..window_end {
        if index + 8 <= window_end && frame[index..index + 8] == LLC_SNAP_EAPOL {
            return Some(index + 8);
        }
    }
    None
}

fn be16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Parse an RX 802.11 frame into EAP/WSC structure, or `None` if not EAPOL.
pub fn parse_rx_frame(frame: &[u8]) -> Option<ParsedEap> {
    let pos = find_eapol(frame)?;
    if pos + 4 > frame.len() {
        return None;
    }
    if frame[pos + 1] != DOT1X_TYPE_EAP_PACKET {
        return None;
    }
    let e = pos + 4;
    if e + 4 > frame.len() {
        return None;
    }
    let code = frame[e];
    let eap_id = frame[e + 1];
    let eap_len = usize::from(be16(frame, e + 2)?);
    if code == EAP_SUCCESS || code == EAP_FAILURE {
        return Some(ParsedEap {
            eap_code: code,
            eap_id,
            is_eap_failure: code == EAP_FAILURE,
            ..ParsedEap::default()
        });
    }
    if e + 5 > frame.len() {
        return Some(ParsedEap { eap_code: code, eap_id, ..ParsedEap::default() });
    }
    let eap_type = frame[e + 4];
    if eap_type == EAP_TYPE_IDENTITY {
        return Some(ParsedEap {
            eap_code: code,
            eap_id,
            eap_type,
            is_identity_request: code == EAP_REQUEST,
            ..ParsedEap::default()
        });
    }
    if eap_type != EAP_TYPE_EXPANDED {
        return Some(ParsedEap { eap_code: code, eap_id, eap_type, ..ParsedEap::default() });
    }
    let exp = e + 5;
    if exp + 9 > frame.len() {
        return None;
    }
    if frame[exp..exp + 3] != WFA_VENDOR_ID {
        return None;
    }
    if frame[exp + 3..exp + 7] != WFA_VENDOR_TYPE_SIMPLECONFIG {
        return None;
    }
    let opcode = frame[exp + 7];
    let flags = frame[exp + 8];
    let mut attrs_start = exp + 9;
    if flags & WSC_FLAG_LENGTH_FIELD != 0 {
        attrs_start += 2;
    }
    let mut attrs_end = e.saturating_add(eap_len);
    if attrs_start > attrs_end || attrs_end > frame.len() {
        attrs_end = frame.len();
    }
    let raw_slice = if attrs_start <= attrs_end { &frame[attrs_start..attrs_end] } else { &[][..] };
    let raw_wsc_attrs = raw_slice.to_vec();
    let attrs = parse_tlvs(raw_slice);
    let msg_type = attrs.get(&ATTR_MSG_TYPE).and_then(|v| v.first()).copied().unwrap_or(0);
    Some(ParsedEap {
        eap_code: code,
        eap_id,
        eap_type,
        wsc_opcode: opcode,
        wsc_msg_type: msg_type,
        attrs,
        raw_wsc_attrs,
        ..ParsedEap::default()
    })
}

/// Decrypt M7's Encrypted Settings into flat `{ssid, network_key, mac_addr}` TLVs.
pub fn extract_m7_credentials(
    encr_settings_value: &[u8],
    keywrapkey: &[u8],
) -> Option<BTreeMap<String, Vec<u8>>> {
    if encr_settings_value.len() < 32 || encr_settings_value.len() % 16 != 0 {
        return None;
    }
    let iv = &encr_settings_value[..16];
    let ct = &encr_settings_value[16..];
    let plain = pkcs5_unpad(&aes128_cbc_decrypt(keywrapkey, iv, ct).ok()?);
    let attrs = parse_tlvs(&plain);
    let mut out = BTreeMap::new();
    if let Some(ssid) = attrs.get(&ATTR_SSID) {
        out.insert("ssid".to_string(), ssid.clone());
    }
    if let Some(key) = attrs.get(&ATTR_NETWORK_KEY) {
        out.insert("network_key".to_string(), key.clone());
    }
    if let Some(mac) = attrs.get(&ATTR_MAC_ADDR) {
        out.insert("mac_addr".to_string(), mac.clone());
    }
    Some(out)
}
