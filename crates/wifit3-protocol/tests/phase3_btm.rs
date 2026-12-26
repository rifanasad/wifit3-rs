mod common;

use common::*;
use wifit3_protocol::btm::{
    BTM_ABRIDGED, BTM_DISASSOC_IMMINENT, BTM_PREFERRED_CANDIDATE_LIST, build_btm_request,
    neighbor_report_ie,
};
use wifit3_protocol::error::ProtocolError;

const BSSID_INFO_REACHABLE: u32 = 3;
const PHY_HT: u8 = 7;

fn client() -> Vec<u8> {
    unhex("aabbccddeeff")
}

fn ap() -> Vec<u8> {
    unhex("001122334455")
}

fn twin() -> Vec<u8> {
    unhex("001122334456")
}

fn default_btm(candidate_channel: i32, operating_class: Option<i32>) -> Vec<u8> {
    build_btm_request(
        &client(),
        &ap(),
        &ap(),
        &twin(),
        candidate_channel,
        operating_class,
        1,
        true,
        true,
        0,
        255,
        255,
        PHY_HT,
        [0, 0],
    )
    .expect("btm")
}

#[test]
fn neighbor_report_ie_shape_with_preference() {
    let ie = neighbor_report_ie(&twin(), 81, 6, BSSID_INFO_REACHABLE, PHY_HT, Some(255))
        .expect("ie");
    assert_eq!(to_hex(&ie), "3410001122334456030000005106070301ff");
    assert_eq!(ie[0], 0x34);
    assert_eq!(usize::from(ie[1]), ie.len() - 2);
    assert_eq!(ie[1], 16);
}

#[test]
fn neighbor_report_ie_omits_subelement_when_no_preference() {
    let ie = neighbor_report_ie(&twin(), 81, 6, BSSID_INFO_REACHABLE, PHY_HT, None).expect("ie");
    assert_eq!(ie[1], 13);
    assert_eq!(ie.len(), 15);
}

#[test]
fn neighbor_report_ie_rejects_bad_bssid() {
    assert_eq!(
        neighbor_report_ie(&[0x00, 0x11, 0x22], 81, 6, BSSID_INFO_REACHABLE, PHY_HT, None),
        Err(ProtocolError::BssidLength(3))
    );
}

#[test]
fn btm_request_header_is_a_wnm_action_frame() {
    let f = default_btm(6, None);
    assert_eq!(f[0], 0xd0);
    assert_eq!(f[1], 0x00);
    assert_eq!(&f[2..4], &[0x00, 0x00]);
    assert_eq!(&f[4..10], client().as_slice());
    assert_eq!(&f[10..16], ap().as_slice());
    assert_eq!(&f[16..22], ap().as_slice());
    assert_eq!(&f[22..24], &[0x00, 0x00]);
    assert_eq!(f[24], 0x0a);
    assert_eq!(f[25], 0x07);
}

#[test]
fn btm_request_body_fields_and_default_mode() {
    let f = build_btm_request(
        &client(),
        &ap(),
        &ap(),
        &twin(),
        6,
        None,
        0x2a,
        true,
        true,
        5,
        255,
        255,
        PHY_HT,
        [0, 0],
    )
    .expect("btm");
    assert_eq!(f[26], 0x2a);
    assert_eq!(f[27], BTM_PREFERRED_CANDIDATE_LIST | BTM_ABRIDGED | BTM_DISASSOC_IMMINENT);
    assert_eq!(&f[28..30], &(5u16).to_le_bytes());
    assert_eq!(f[30], 0xff);
    let candidate = neighbor_report_ie(&twin(), 81, 6, BSSID_INFO_REACHABLE, PHY_HT, Some(255))
        .expect("ie");
    assert_eq!(&f[31..], candidate.as_slice());
}

#[test]
fn btm_request_mode_bits_are_optional() {
    let f = build_btm_request(
        &client(),
        &ap(),
        &ap(),
        &twin(),
        6,
        None,
        1,
        false,
        false,
        0,
        255,
        255,
        PHY_HT,
        [0, 0],
    )
    .expect("btm");
    assert_eq!(f[27], BTM_PREFERRED_CANDIDATE_LIST);
}

#[test]
fn btm_request_derives_operating_class_from_channel() {
    let f = default_btm(157, None);
    let candidate = neighbor_report_ie(&twin(), 125, 157, BSSID_INFO_REACHABLE, PHY_HT, Some(255))
        .expect("ie");
    assert_eq!(&f[31..], candidate.as_slice());
}

#[test]
fn btm_request_operating_class_override_wins() {
    let f = default_btm(6, Some(115));
    let candidate = neighbor_report_ie(&twin(), 115, 6, BSSID_INFO_REACHABLE, PHY_HT, Some(255))
        .expect("ie");
    assert_eq!(&f[31..], candidate.as_slice());
}
