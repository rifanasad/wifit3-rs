mod common;

use common::*;
use wifit3_protocol::ap::{Encryption, parse_bss_config};
use wifit3_protocol::csa::build_csa_beacon;
use wifit3_protocol::elements::parse_elements;
use wifit3_protocol::ie::iter_information_elements;
use wifit3_protocol::parser::WlanFrameParser;
use wifit3_protocol::rsn::{parse_rsn_element, parse_wpa_element};
use wifit3_protocol::wep::chop_last_byte_and_fixup;
use wifit3_protocol::wsc::build::{
    build_m4, build_m5_enrollee, build_m6, build_m7_enrollee, extract_m8_credentials,
};
use wifit3_protocol::wsc::eap::{
    eap_identity_response, eap_wsc_response, extract_m7_credentials, parse_rx_frame,
};
use wifit3_protocol::wsc::element::parse_wps_element;
use wifit3_protocol::wsc::identity::{apply_wsc_identity, device_type_label, wps_text};
use wifit3_protocol::wsc::tlv::{iter_wsc_tlvs, parse_tlvs};
use wifit3_types::models::identity::{ApIdentity, IdSource};

/// Deterministic xorshift64* so the malformed battery needs no external crate.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            out.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        out.truncate(len);
        out
    }
}

fn exercise_all(data: &[u8]) {
    let _ = WlanFrameParser::parse_80211_frame(data, -50);
    let _ = parse_elements(data, false);
    let _ = parse_elements(data, true);
    let _ = parse_rsn_element(data);
    let _ = parse_wpa_element(data);
    let _ = parse_wps_element(data);
    let _ = parse_bss_config(data, 6, None, Encryption::Wpa2Psk, None);
    let _ = iter_information_elements(data, 0);
    let _ = iter_wsc_tlvs(data, 0);
    let _ = build_csa_beacon(data, 11, 6, 0);
    let _ = chop_last_byte_and_fixup(data, 0x5a);
    let _ = parse_rx_frame(data);
    let key = [0u8; 16];
    let _ = extract_m7_credentials(data, &key);
    let _ = extract_m8_credentials(data, &key);
    let opcode = data.first().copied().unwrap_or(0);
    let eap_id = data.get(1).copied().unwrap_or(0);
    let _ = eap_wsc_response(eap_id, opcode, data);
    let _ = eap_identity_response(eap_id, data);
    let _ = wps_text(data);
    let _ = device_type_label(Some(data));
    let attrs = parse_tlvs(data);
    let mut identity = ApIdentity::new();
    let _ = apply_wsc_identity(&mut identity, IdSource::WscM1, &attrs);
}

#[test]
fn wsc_builders_with_malformed_inputs_never_panic() {
    let mut rng = Rng::new(0x243f_6a88_85a3_08d3);
    let mut lengths = vec![0usize, 1, 2, 3, 15, 16, 17, 31, 32, 33, 64, 255, 256];
    for _ in 0..32 {
        lengths.push((rng.next_u64() % 300) as usize);
    }
    for len in lengths {
        let data = rng.bytes(len);
        let wsc_2_0 = len % 2 == 0;
        let _ = build_m4(
            &data,
            &data,
            &data,
            &data,
            &data,
            &data,
            &data,
            &data,
            &data,
            &data,
            wsc_2_0,
        );
        let _ = build_m6(&data, &data, &data, &data, &data, wsc_2_0);
        let _ = build_m5_enrollee(&data, &data, &data, &data, &data);
        let _ = build_m7_enrollee(&data, &data, &data, &data, &data);
    }
}

#[test]
fn random_buffers_never_panic() {
    let mut rng = Rng::new(0x9e37_79b9_7f4a_7c15);
    for _ in 0..250 {
        let len = (rng.next_u64() % 96) as usize;
        let data = rng.bytes(len);
        exercise_all(&data);
    }
}

#[test]
fn every_prefix_of_a_valid_beacon_is_safe() {
    let rsn = build_rsn(4, &[4, 2], &[2, 8], 0x00c0, Some(0x06));
    let wps = build_wps_ie(&WpsSpec {
        locked: false,
        version2: true,
        manufacturer: b"Test",
        ..WpsSpec::default()
    });
    let mut frame = build_beacon_frame("PrefixTest", &rsn, &wps, true);
    frame.extend_from_slice(&extcap_ie(true));
    for end in 0..=frame.len() {
        exercise_all(&frame[..end]);
    }
}

#[test]
fn single_byte_mutations_of_a_beacon_are_safe() {
    let rsn = build_rsn(4, &[4], &[2, 8], 0x00c0, Some(0x06));
    let frame = build_beacon_frame("MutateMe", &rsn, &build_wpa(1, &[2], &[2]), false);
    for index in 0..frame.len() {
        for mask in [0x01u8, 0x40, 0x80, 0xff] {
            let mut mutated = frame.clone();
            mutated[index] ^= mask;
            exercise_all(&mutated);
        }
    }
}

#[test]
fn truncating_each_ie_body_is_safe() {
    let rsn_body =
        unhex("0100000fac040200000fac040100000fac040500000fac02000fac02000fac05c0000100");
    let wpa_body = unhex("0050f20101000050f20202000050f20201000050f20201000050f209aabbcc01");
    let ext_body = unhex("04000000000000000000");
    for body in [&rsn_body[..], &wpa_body[..], &ext_body[..]] {
        for end in 0..=body.len() {
            let ie = element(221, &body[..end]);
            let beacon = parse_elements_beacon(&ie);
            let _ = beacon_elements(&beacon);
            exercise_all(&body[..end]);
        }
    }
}

#[test]
fn data_frames_with_short_or_odd_bodies_are_safe() {
    for subtype in 0u8..16 {
        let mut frame = build_data_frame(subtype);
        for end in 0..=frame.len() {
            let _ = WlanFrameParser::parse_80211_frame(&frame[..end], -40);
        }
        frame.extend_from_slice(&unhex("deadbeefcafebabe"));
        let _ = WlanFrameParser::parse_80211_frame(&frame, -40);
    }
}

#[test]
fn shallow_ie_headers_inside_beacons_are_safe() {
    for tag in 0u8..=255 {
        for len in [0u8, 1, 2, 3, 4, 5, 6, 10, 11, 12, 21, 22, 33, 255] {
            let mut ie = element(tag, &[0xff; 255]);
            ie[1] = len;
            let ie = ie[..2 + usize::from(len)].to_vec();
            let beacon = parse_elements_beacon(&ie);
            let _ = beacon_elements(&beacon);
            exercise_all(&ie);
        }
    }
}

#[test]
fn eapol_and_assoc_frames_with_mutated_lengths_are_safe() {
    let mut eapol = build_data_frame(0);
    eapol.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e]);
    eapol.extend_from_slice(&[0x02, 0x03, 0xff, 0xff, 0x01, 0x00, 0x08, 0x00]);
    for end in 0..=eapol.len() {
        let _ = WlanFrameParser::parse_80211_frame(&eapol[..end], -50);
    }
    for body_len in 0u8..40 {
        let body = vec![0xffu8; usize::from(body_len)];
        let _ = WlanFrameParser::parse_80211_frame(&mgmt_frame(0x00, &body), -50);
        let _ = WlanFrameParser::parse_80211_frame(&mgmt_frame(0x02, &body), -50);
        let _ = WlanFrameParser::parse_80211_frame(&mgmt_frame(0x0b, &body), -50);
    }
}
