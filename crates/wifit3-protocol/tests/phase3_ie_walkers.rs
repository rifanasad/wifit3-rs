mod common;

use common::*;
use wifit3_protocol::ie::iter_information_elements;
use wifit3_protocol::wsc::attrs::{ATTR_MANUFACTURER, ATTR_MODEL_NAME};
use wifit3_protocol::wsc::tlv::{iter_wsc_tlvs, parse_tlvs, tlv};

#[test]
fn iter_information_elements_walks_elements_and_yields_raw() {
    let ie0 = unhex("000454657374");
    let ie1 = unhex("01028284");
    let data = [ie0.clone(), ie1.clone()].concat();
    let elements = iter_information_elements(&data, 0);
    assert_eq!(elements.len(), 2);
    assert_eq!(elements[0], (0, &b"Test"[..], ie0.as_slice()));
    assert_eq!(elements[1], (1, &[0x82, 0x84][..], ie1.as_slice()));
}

#[test]
fn iter_information_elements_empty_or_too_short() {
    assert!(iter_information_elements(&[], 0).is_empty());
    assert!(iter_information_elements(&[0x00], 0).is_empty());
}

#[test]
fn iter_information_elements_stops_on_truncated_length() {
    assert!(iter_information_elements(&unhex("000a31323334"), 0).is_empty());

    let valid = unhex("000454657374");
    let truncated = unhex("011053686f7274");
    let data = [valid.clone(), truncated].concat();
    let elements = iter_information_elements(&data, 0);
    assert_eq!(elements.len(), 1);
    assert_eq!(elements[0], (0, &b"Test"[..], valid.as_slice()));
}

#[test]
fn iter_information_elements_supports_start_offset() {
    let prefix = b"PADDING1234";
    let ie0 = unhex("000454657374");
    let mut data = prefix.to_vec();
    data.extend_from_slice(&ie0);
    let elements = iter_information_elements(&data, prefix.len());
    assert_eq!(elements.len(), 1);
    assert_eq!(elements[0], (0, &b"Test"[..], ie0.as_slice()));
}

#[test]
fn iter_wsc_tlvs_walks_big_endian_attributes() {
    let mut data = tlv(ATTR_MANUFACTURER, b"MikroTik");
    data.extend_from_slice(&tlv(ATTR_MODEL_NAME, b"hAP ac2"));
    let tlvs = iter_wsc_tlvs(&data, 0);
    assert_eq!(tlvs.len(), 2);
    assert_eq!(tlvs[0], (ATTR_MANUFACTURER, &b"MikroTik"[..]));
    assert_eq!(tlvs[1], (ATTR_MODEL_NAME, &b"hAP ac2"[..]));
}

#[test]
fn iter_wsc_tlvs_empty_or_too_short() {
    assert!(iter_wsc_tlvs(&[], 0).is_empty());
    assert!(iter_wsc_tlvs(&[0x10, 0x21, 0x00], 0).is_empty());
}

#[test]
fn iter_wsc_tlvs_stops_on_truncated_length() {
    let data = [0x10u8, 0x21, 0x00, 0x14, b'1', b'2', b'3', b'4'];
    assert!(iter_wsc_tlvs(&data, 0).is_empty());
}

#[test]
fn parse_tlvs_keeps_last_repeated_attribute() {
    let mut data = tlv(ATTR_MANUFACTURER, b"First");
    data.extend_from_slice(&tlv(ATTR_MANUFACTURER, b"Second"));
    let parsed = parse_tlvs(&data);
    assert_eq!(parsed.get(&ATTR_MANUFACTURER).map(Vec::as_slice), Some(&b"Second"[..]));
}

#[test]
fn multi_ie_wsc_fragmentation_reassembles_split_tlv() {
    let full_tlv = tlv(ATTR_MODEL_NAME, b"LongModelX");
    let oui_wps = [0x00u8, 0x50, 0xf2, 0x04];
    let mut frag1 = oui_wps.to_vec();
    frag1.extend_from_slice(&full_tlv[..8]);
    let mut frag2 = oui_wps.to_vec();
    frag2.extend_from_slice(&full_tlv[8..]);
    let mut elements = element(221, &frag1);
    elements.extend_from_slice(&element(221, &frag2));
    let packet = parse(&elements_beacon(&elements, &element(0, b"Test")));
    let wps = beacon_elements(&packet).wps.as_ref().expect("wps");
    assert_eq!(wps.model_name.as_deref(), Some("LongModelX"));
}
