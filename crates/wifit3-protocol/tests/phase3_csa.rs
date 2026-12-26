mod common;

use common::*;
use wifit3_protocol::csa::build_csa_beacon;
use wifit3_protocol::error::ProtocolError;
use wifit3_protocol::ie::{
    csa_ie, ds_param_ie, ecsa_ie, rates_ie, secondary_channel_offset_ie, ssid_ie,
};

fn body() -> Vec<u8> {
    (0u8..36).collect()
}

fn sco() -> Vec<u8> {
    secondary_channel_offset_ie(0)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

#[test]
fn csa_ie_matches_aircrack_wire() {
    assert_eq!(to_hex(&csa_ie(14, 0)), "2503010e00");
}

#[test]
fn ecsa_ie_shape() {
    assert_eq!(to_hex(&ecsa_ie(6, 81, 0)), "3c0401510600");
}

#[test]
fn same_band_switch_carries_csa_and_ecsa() {
    let body = body();
    let mut beacon = body.clone();
    beacon.extend_from_slice(&ssid_ie(b"Net"));
    beacon.extend_from_slice(&rates_ie(6));
    beacon.extend_from_slice(&ds_param_ie(6));
    let out = build_csa_beacon(&beacon, 11, 6, 0).expect("csa");
    assert_eq!(&out[..22], &body[..22]);
    assert_eq!(&out[24..36], &body[24..36]);
    let tail = [csa_ie(11, 0), ecsa_ie(11, 81, 0), sco()].concat();
    assert!(out.ends_with(&tail));
    assert!(contains(&out, &ssid_ie(b"Net")));
    assert!(contains(&out, &ds_param_ie(6)));
}

#[test]
fn band_switch_is_ecsa_only() {
    let mut beacon = body();
    beacon.extend_from_slice(&ssid_ie(b"Net"));
    let out = build_csa_beacon(&beacon, 36, 6, 0).expect("ecsa");
    let tail = [ecsa_ie(36, 115, 0), sco()].concat();
    assert!(out.ends_with(&tail));
    assert!(!contains(&out, &csa_ie(36, 0)));
    assert_eq!(out.iter().filter(|byte| **byte == 0x25).count(), 0);
}

#[test]
fn sequence_control_is_zeroed_for_hw_restamp() {
    let mut beacon = body();
    beacon.extend_from_slice(&ssid_ie(b"Net"));
    let out = build_csa_beacon(&beacon, 11, 6, 0).expect("csa");
    assert_eq!(&out[22..24], &[0x00, 0x00]);
}

#[test]
fn replaces_stale_csa_and_ecsa_elements() {
    let mut beacon = body();
    beacon.extend_from_slice(&ssid_ie(b"Net"));
    beacon.extend_from_slice(&csa_ie(6, 0));
    beacon.extend_from_slice(&ecsa_ie(6, 81, 0));
    beacon.extend_from_slice(&ds_param_ie(6));
    let out = build_csa_beacon(&beacon, 11, 6, 0).expect("csa");
    assert_eq!(out.iter().filter(|byte| **byte == 0x25).count(), 1);
    assert_eq!(out.iter().filter(|byte| **byte == 0x3c).count(), 1);
    let tail = [csa_ie(11, 0), ecsa_ie(11, 81, 0), sco()].concat();
    assert!(out.ends_with(&tail));
}

#[test]
fn rejects_a_beacon_too_short_for_the_fixed_body() {
    assert_eq!(
        build_csa_beacon(&[0u8; 20], 14, 6, 0),
        Err(ProtocolError::BeaconTooShortToRewrite(20))
    );
}

#[test]
fn switch_count_is_carried_into_both_elements() {
    let mut beacon = body();
    beacon.extend_from_slice(&ssid_ie(b"Net"));
    let out = build_csa_beacon(&beacon, 6, 11, 3).expect("csa");
    let tail = [csa_ie(6, 3), ecsa_ie(6, 81, 3), sco()].concat();
    assert!(out.ends_with(&tail));
}
