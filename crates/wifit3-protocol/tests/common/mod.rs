#![allow(dead_code)]

use wifit3_protocol::packet::{Packet, PacketBody};
use wifit3_protocol::parser::WlanFrameParser;
use wifit3_protocol::wsc::tlv::tlv;

pub const BSSID_HEX: &str = "112233445566";
pub const CLIENT_HEX: &str = "aabbccddeeff";

fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid hex digit"),
    }
}

pub fn unhex(input: &str) -> Vec<u8> {
    let digits: Vec<u8> =
        input.bytes().filter(|byte| !byte.is_ascii_whitespace()).collect();
    assert!(digits.len() % 2 == 0, "odd hex input");
    digits
        .chunks_exact(2)
        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
        .collect()
}

pub fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn parse(frame: &[u8]) -> Packet {
    match WlanFrameParser::parse_80211_frame(frame, -50) {
        Some(packet) => packet,
        None => panic!("frame did not parse: {}", to_hex(frame)),
    }
}

pub fn element(tag_id: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + body.len());
    out.push(tag_id);
    out.push(body.len() as u8);
    out.extend_from_slice(body);
    out
}

pub fn build_beacon_frame(
    ssid: &str,
    rsn_ie: &[u8],
    wpa_vendor_ie: &[u8],
    privacy_bit: bool,
) -> Vec<u8> {
    let mut frame = unhex("80000000ffffffffffff1122334455661122334455660000");
    frame.extend_from_slice(&[0u8; 8]);
    frame.extend_from_slice(&100u16.to_le_bytes());
    let mut capability: u16 = 0x0001;
    if privacy_bit {
        capability |= 0x0010;
    }
    frame.extend_from_slice(&capability.to_le_bytes());
    let ssid_bytes = ssid.as_bytes();
    frame.push(0);
    frame.push(ssid_bytes.len() as u8);
    frame.extend_from_slice(ssid_bytes);
    frame.extend_from_slice(&[0x01, 0x04, 0x82, 0x84, 0x8b, 0x96]);
    frame.extend_from_slice(rsn_ie);
    frame.extend_from_slice(wpa_vendor_ie);
    frame
}

pub fn akm_suite(id: u8) -> Vec<u8> {
    vec![0x00, 0x0f, 0xac, id]
}

pub fn rsn_with_akms(
    group_cipher: u8,
    pairwise_ciphers: &[u8],
    akms: &[Vec<u8>],
    rsn_caps: u16,
    group_mgmt_cipher: Option<u8>,
) -> Vec<u8> {
    let mut body = vec![0x01, 0x00, 0x00, 0x0f, 0xac, group_cipher];
    body.extend_from_slice(&(pairwise_ciphers.len() as u16).to_le_bytes());
    for cipher in pairwise_ciphers {
        body.extend_from_slice(&[0x00, 0x0f, 0xac, *cipher]);
    }
    body.extend_from_slice(&(akms.len() as u16).to_le_bytes());
    for akm in akms {
        assert_eq!(akm.len(), 4, "AKM suite must be four bytes");
        body.extend_from_slice(akm);
    }
    body.extend_from_slice(&rsn_caps.to_le_bytes());
    if let Some(cipher) = group_mgmt_cipher {
        body.extend_from_slice(&[0x00, 0x00, 0x00, 0x0f, 0xac, cipher]);
    }
    element(48, &body)
}

pub fn build_rsn(
    group_cipher: u8,
    pairwise_ciphers: &[u8],
    akms: &[u8],
    rsn_caps: u16,
    group_mgmt_cipher: Option<u8>,
) -> Vec<u8> {
    let raw_akms: Vec<Vec<u8>> = akms.iter().map(|id| akm_suite(*id)).collect();
    rsn_with_akms(group_cipher, pairwise_ciphers, &raw_akms, rsn_caps, group_mgmt_cipher)
}

pub fn build_wpa(version: u16, pairwise_ciphers: &[u8], akms: &[u8]) -> Vec<u8> {
    let mut body = vec![0x00, 0x50, 0xf2, 0x01];
    body.extend_from_slice(&version.to_le_bytes());
    body.extend_from_slice(&[0x00, 0x50, 0xf2, 0x02]);
    body.extend_from_slice(&(pairwise_ciphers.len() as u16).to_le_bytes());
    for cipher in pairwise_ciphers {
        body.extend_from_slice(&[0x00, 0x50, 0xf2, *cipher]);
    }
    body.extend_from_slice(&(akms.len() as u16).to_le_bytes());
    for akm in akms {
        body.extend_from_slice(&[0x00, 0x50, 0xf2, *akm]);
    }
    element(221, &body)
}

#[derive(Debug, Default)]
pub struct WpsSpec<'a> {
    pub locked: bool,
    pub version2: bool,
    pub unconfigured: bool,
    pub manufacturer: &'a [u8],
    pub model_name: &'a [u8],
    pub model_number: &'a [u8],
    pub device_name: &'a [u8],
}

pub fn build_wps_ie(spec: &WpsSpec<'_>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&tlv(0x104a, &[0x10]));
    body.extend_from_slice(&tlv(0x1044, &[if spec.unconfigured { 0x01 } else { 0x02 }]));
    body.extend_from_slice(&tlv(0x1057, &[u8::from(spec.locked)]));
    body.extend_from_slice(&tlv(0x1008, &[0x00, 0x84]));
    body.extend_from_slice(&tlv(0x1012, &[0x00, 0x00]));
    if !spec.manufacturer.is_empty() {
        body.extend_from_slice(&tlv(0x1021, spec.manufacturer));
    }
    if !spec.model_name.is_empty() {
        body.extend_from_slice(&tlv(0x1023, spec.model_name));
    }
    if !spec.model_number.is_empty() {
        body.extend_from_slice(&tlv(0x1024, spec.model_number));
    }
    if !spec.device_name.is_empty() {
        body.extend_from_slice(&tlv(0x1011, spec.device_name));
    }
    if spec.version2 {
        body.extend_from_slice(&tlv(0x1049, &[0x00, 0x37, 0x2a, 0x00, 0x01, 0x20]));
    }
    let mut payload = vec![0x00, 0x50, 0xf2, 0x04];
    payload.extend_from_slice(&body);
    element(221, &payload)
}

pub fn extcap_ie(beacon_protection: bool) -> Vec<u8> {
    let mut field = [0u8; 11];
    if beacon_protection {
        field[10] |= 0x10;
    }
    element(127, &field)
}

pub fn build_assoc_req(rsn_ie: &[u8], reassoc: bool, ssid: &[u8]) -> Vec<u8> {
    let subtype: u8 = if reassoc { 0x02 } else { 0x00 };
    let bssid = unhex("aabbccddeeff");
    let client = unhex("112233445566");
    let mut frame = vec![subtype << 4, 0x00, 0x00, 0x00];
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&client);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&[0x11, 0x00, 0x01, 0x00]);
    if reassoc {
        frame.extend_from_slice(&unhex("998877665544"));
    }
    frame.extend_from_slice(&[0x00, ssid.len() as u8]);
    frame.extend_from_slice(ssid);
    frame.extend_from_slice(&[0x01, 0x04, 0x82, 0x84, 0x8b, 0x96]);
    frame.extend_from_slice(rsn_ie);
    frame
}

pub fn elements_beacon(elements: &[u8], ssid_element: &[u8]) -> Vec<u8> {
    let mut frame = unhex("80000000ffffffffffff1122334455661122334455660000");
    frame.extend_from_slice(&[0u8; 8]);
    frame.extend_from_slice(&[0x64, 0x00, 0x01, 0x00]);
    frame.extend_from_slice(ssid_element);
    frame.extend_from_slice(&[0x01, 0x04, 0x82, 0x84, 0x8b, 0x96]);
    frame.extend_from_slice(elements);
    frame
}

pub fn parse_elements_beacon(elements: &[u8]) -> Packet {
    parse(&elements_beacon(elements, &element(0, b"TestNet")))
}

pub fn build_wep_data(
    iv: [u8; 3],
    keyid: u8,
    ext_iv: bool,
    qos: bool,
    body_len: usize,
) -> Vec<u8> {
    let subtype: u8 = if qos { 0x08 } else { 0x00 };
    let fc0 = 0x08 | (subtype << 4);
    let fc1 = 0x02 | 0x40;
    let bssid = unhex("112233445566");
    let client = unhex("aabbccddeeff");
    let mut frame = vec![fc0, fc1, 0, 0];
    frame.extend_from_slice(&client);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&client);
    frame.extend_from_slice(&[0, 0]);
    if qos {
        frame.extend_from_slice(&[0, 0]);
    }
    let mut keyid_byte = (keyid << 6) & 0xc0;
    if ext_iv {
        keyid_byte |= 0x20;
    }
    frame.extend_from_slice(&iv);
    frame.push(keyid_byte);
    let new_len = frame.len() + body_len;
    frame.resize(new_len, 0);
    frame
}

pub fn mgmt_frame(subtype: u8, body: &[u8]) -> Vec<u8> {
    let fc0 = (subtype << 4) & 0xf0;
    let mut frame = vec![fc0, 0x00, 0x00, 0x00];
    frame.extend_from_slice(&[0xaa; 6]);
    frame.extend_from_slice(&[0xbb; 6]);
    frame.extend_from_slice(&[0xcc; 6]);
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(body);
    frame
}

pub fn minimal_mgmt(fc0: u8) -> Vec<u8> {
    let mut frame = vec![fc0, 0x00, 0x00, 0x00];
    frame.extend_from_slice(&[0x11; 6]);
    frame.extend_from_slice(&[0x22; 6]);
    frame.extend_from_slice(&[0x33; 6]);
    frame.extend_from_slice(&[0x00, 0x00]);
    frame
}

pub fn build_data_frame(subtype: u8) -> Vec<u8> {
    let fc0 = 0x08 | (subtype << 4);
    let mut frame = vec![fc0, 0x02, 0x00, 0x00];
    frame.extend_from_slice(&unhex("deadbeef0001"));
    frame.extend_from_slice(&unhex("123456789abc"));
    frame.extend_from_slice(&unhex("123456789abc"));
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.resize(frame.len() + 24, 0);
    frame
}

pub fn beacon_elements(packet: &Packet) -> &wifit3_protocol::elements::Elements {
    match &packet.body {
        PacketBody::Beacon { elements } | PacketBody::ProbeResponse { elements } => elements,
        other => panic!("expected beacon elements, got {other:?}"),
    }
}
