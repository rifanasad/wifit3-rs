mod common;

use common::*;
use wifit3_protocol::ie::{csa_ie, ecsa_ie};
use wifit3_protocol::packet::Packet;
use wifit3_protocol::rsn::{RsnElement, WpaElement, parse_rsn_element, parse_wpa_element};
use wifit3_protocol::wsc::tlv::tlv;
use wifit3_types::dot11::{ChannelSwitchAnnouncement, SaePwe, WPA_OUI};

const RSN_OUT_OF_OUI_HEX: &str =
    "0100000fac040200aabbcc04000fac040500000fac02000fac02000fac63aabbcc01ddeeff01";

fn parse_beacon(elements: &[u8]) -> Packet {
    parse_elements_beacon(elements)
}

fn parse_with_ssid(elements: &[u8], ssid_element: &[u8]) -> Packet {
    parse(&elements_beacon(elements, ssid_element))
}

fn elements(packet: &Packet) -> &wifit3_protocol::elements::Elements {
    beacon_elements(packet)
}

fn wps_element(attributes: &[u8]) -> Vec<u8> {
    let mut payload = WPA_OUI.to_vec();
    payload.push(0x04);
    payload.extend_from_slice(attributes);
    element(221, &payload)
}

#[test]
fn an_ssid_element_over_32_bytes_gives_no_ssid() {
    let packet = parse_with_ssid(&[], &element(0, &[b'A'; 33]));
    assert!(packet.base.ssid.is_none());
    assert!(packet.base.ssid_bytes.is_none());
}

#[test]
fn a_ds_element_not_1_byte_long_is_ignored_for_the_channel() {
    let mut ht = vec![0x24];
    ht.extend_from_slice(&[0u8; 21]);
    let packet = parse_beacon(&[element(3, &[0x06, 0x00]), element(61, &ht)].concat());
    assert_eq!(elements(&packet).channel, Some(36));
}

#[test]
fn empty_ht_and_1_byte_vht_operation_elements_give_no_channel() {
    let packet = parse_beacon(&[element(61, &[]), element(192, &[0x00])].concat());
    assert!(elements(&packet).channel.is_none());
}

#[test]
fn an_extended_capabilities_element_under_11_bytes_gives_no_beacon_protection() {
    let packet = parse_beacon(&element(127, &[0xff; 10]));
    assert!(!elements(&packet).beacon_protection);
}

#[test]
fn a_second_unparseable_rsn_element_keeps_the_first_parsed_one() {
    let good = element(48, &unhex("0100000fac040100000fac040100000fac020000"));
    let mut bad_body = vec![0x02, 0x00];
    bad_body.extend_from_slice(&[0u8; 10]);
    let bad = element(48, &bad_body);
    let packet = parse_beacon(&[good.clone(), bad].concat());
    let el = elements(&packet);
    assert!(el.rsn.is_some());
    assert_eq!(el.rsn_element_raw.as_deref(), Some(good.as_slice()));
    assert_eq!(el.akms(), ["PSK"]);
}

#[test]
fn two_unparseable_rsn_elements_keep_the_first_raw_element() {
    let mut first_body = vec![0x02, 0x00];
    first_body.extend_from_slice(&[0u8; 10]);
    let first = element(48, &first_body);
    let mut second_body = vec![0x03, 0x00];
    second_body.extend_from_slice(&[0u8; 10]);
    let second = element(48, &second_body);
    let packet = parse_beacon(&[first.clone(), second].concat());
    let el = elements(&packet);
    assert!(el.rsn.is_none());
    assert_eq!(el.rsn_element_raw.as_deref(), Some(first.as_slice()));
}

#[test]
fn a_second_wpa_element_is_ignored() {
    let first = build_wpa(1, &[2], &[2]);
    let second = build_wpa(1, &[4], &[1]);
    let packet = parse_beacon(&[first, second].concat());
    let el = elements(&packet);
    assert_eq!(el.pairwise_cipher(), Some("TKIP"));
    assert_eq!(el.akms(), ["PSK"]);
}

#[test]
fn a_vendor_element_under_4_bytes_is_ignored() {
    let packet = parse_beacon(&element(221, &WPA_OUI));
    let el = elements(&packet);
    assert!(el.wps.is_none());
    assert!(el.chipset.is_none());
    assert_eq!(el.encryption, "OPEN");
}

#[test]
fn a_wpa_oui_element_that_is_neither_wpa_nor_wps_is_ignored() {
    let packet = parse_beacon(&element(221, &unhex("0050f202010100")));
    let el = elements(&packet);
    assert!(el.wps.is_none());
    assert_eq!(el.encryption, "OPEN");
    assert!(el.akms().is_empty());
}

#[test]
fn a_vendor_element_with_an_unknown_oui_sets_no_chipset() {
    let packet = parse_beacon(&element(221, &unhex("aabbcc0100")));
    assert!(elements(&packet).chipset.is_none());
}

#[test]
fn a_truncated_or_unknown_version_rsn_element_is_not_parsed() {
    let bodies = [
        "0100000fac04010000",
        "0200000fac040100000fac040100000fac02",
        "0100000fac040200000fac040100",
        "0100000fac040100000fac04",
        "0100000fac040100000fac040200000fac02",
    ];
    for body in bodies {
        assert!(parse_rsn_element(&unhex(body)).is_none(), "body {body}");
    }
}

#[test]
fn rsn_pairwise_and_akm_suites_outside_00_0f_ac() {
    let body = unhex(RSN_OUT_OF_OUI_HEX);
    let expected = RsnElement {
        group_cipher_suite: Some(4),
        pairwise_cipher: Some("CCMP".to_string()),
        pairwise_cipher_suites: vec![4],
        pairwise_cipher_count: 2,
        akms: vec!["PSK".to_string(), "AKM-000fac63".to_string(), "Vendor".to_string()],
        akm_suites: vec![2, 0x63],
        akm_suite_count: 5,
        vendor_akm_offered: true,
        pmf_capable: false,
        pmf_required: false,
        group_management_cipher_suite: None,
    };
    assert_eq!(parse_rsn_element(&body), Some(expected));
}

#[test]
fn a_short_or_unknown_version_wpa_element_is_not_parsed() {
    let bodies = [
        "0050f20101000050f2",
        "0050f20102000050f20201000050f20201000050f202",
        "0050f20101000050f20202000050f2020100",
    ];
    for body in bodies {
        assert!(parse_wpa_element(&unhex(body)).is_none(), "body {body}");
    }
}

#[test]
fn wpa_pairwise_and_akm_suites_outside_00_50_f2() {
    let body = unhex(
        "0050f20101000050f2020200aabbcc040050f20205000050f2020050f2020050f209aabbcc010050f201",
    );
    let expected = WpaElement {
        pairwise_cipher: Some("TKIP".to_string()),
        akms: vec!["PSK".to_string(), "Vendor".to_string(), "EAP".to_string()],
        akm_suites: vec![2, 1],
        vendor_akm_offered: true,
    };
    assert_eq!(parse_wpa_element(&body), Some(expected));
}

#[test]
fn a_wpa_element_with_no_akm_suites() {
    let body = unhex("0050f20101000050f20201000050f2040000");
    let expected = WpaElement {
        pairwise_cipher: Some("CCMP".to_string()),
        akms: Vec::new(),
        akm_suites: Vec::new(),
        vendor_akm_offered: false,
    };
    assert_eq!(parse_wpa_element(&body), Some(expected));
}

#[test]
fn wps_selected_registrar_and_device_type() {
    let mut attributes = tlv(0x1041, &[0x01]);
    attributes.extend_from_slice(&tlv(0x1054, &unhex("0001000000000000")));
    let packet = parse_beacon(&wps_element(&attributes));
    let wps = elements(&packet).wps.as_ref().expect("wps");
    assert!(wps.selected_registrar);
    assert_eq!(wps.device_type.as_deref(), Some("computer"));
}

#[test]
fn wps_empty_identity_text_and_an_unknown_device_category_are_not_set() {
    let mut attributes = tlv(0x1021, &[0x00, 0x00]);
    attributes.extend_from_slice(&tlv(0x1023, &[]));
    attributes.extend_from_slice(&tlv(0x1024, b" "));
    attributes.extend_from_slice(&tlv(0x1011, &[0x00]));
    attributes.extend_from_slice(&tlv(0x1054, &unhex("00ff000000000000")));
    attributes.extend_from_slice(&tlv(0x104a, &[]));
    let packet = parse_beacon(&wps_element(&attributes));
    let wps = elements(&packet).wps.as_ref().expect("wps");
    assert!(wps.manufacturer.is_none());
    assert!(wps.model_name.is_none());
    assert!(wps.model_number.is_none());
    assert!(wps.device_name.is_none());
    assert!(wps.device_type.is_none());
    assert!(wps.version.is_none());
}

#[test]
fn wps_version2_from_the_vendor_extension() {
    let cases = [
        ("001122000120", "1.0"),
        ("00372a000520", "1.0"),
        ("00372a0101ff000120", "2.0"),
        ("00372a0101ff", "1.0"),
    ];
    for (vendor_extension, expected) in cases {
        let mut attributes = tlv(0x104a, &[0x10]);
        attributes.extend_from_slice(&tlv(0x1049, &unhex(vendor_extension)));
        let packet = parse_beacon(&wps_element(&attributes));
        assert_eq!(
            elements(&packet).wps.as_ref().expect("wps").version.as_deref(),
            Some(expected),
            "vendor extension {vendor_extension}"
        );
    }
}

#[test]
fn a_csa_element_gives_the_new_channel_and_count() {
    let packet = parse_beacon(&csa_ie(11, 5));
    assert_eq!(
        elements(&packet).channel_switch,
        Some(ChannelSwitchAnnouncement { new_channel: 11, count: 5 })
    );
}

#[test]
fn an_ecsa_element_gives_the_new_channel_and_count() {
    let packet = parse_beacon(&ecsa_ie(36, 115, 3));
    assert_eq!(
        elements(&packet).channel_switch,
        Some(ChannelSwitchAnnouncement { new_channel: 36, count: 3 })
    );
}

#[test]
fn ecsa_wins_over_csa_in_either_order() {
    let cases = [
        [csa_ie(11, 5), ecsa_ie(36, 115, 3)].concat(),
        [ecsa_ie(36, 115, 3), csa_ie(11, 5)].concat(),
    ];
    for elements_bytes in cases {
        let packet = parse_beacon(&elements_bytes);
        assert_eq!(
            elements(&packet).channel_switch,
            Some(ChannelSwitchAnnouncement { new_channel: 36, count: 3 })
        );
    }
}

#[test]
fn no_or_truncated_switch_elements_give_no_channel_switch() {
    let cases = [Vec::new(), element(37, &[0x01, 0x0b]), element(60, b"\x01s$")];
    for elements_bytes in cases {
        let packet = parse_beacon(&elements_bytes);
        assert!(elements(&packet).channel_switch.is_none());
    }
}

#[test]
fn the_h2e_only_selector_in_either_rates_element_is_h2e_only() {
    for element_id in [1u8, 50] {
        let packet = parse_beacon(&element(element_id, &unhex("3048606cfb")));
        assert_eq!(elements(&packet).sae_pwe, SaePwe::HashToElementOnly);
    }
}

#[test]
fn rates_without_the_selector_or_an_rsnxe_are_hunt_and_peck_only() {
    let packet = parse_beacon(&element(50, &unhex("0c183060")));
    assert_eq!(elements(&packet).sae_pwe, SaePwe::HuntAndPeckOnly);
}

#[test]
fn sae_pwe_from_the_rsnxe_and_the_h2e_only_selector() {
    let cases = [
        ("", SaePwe::HuntAndPeckOnly),
        ("f40120", SaePwe::Both),
        ("f40100", SaePwe::HuntAndPeckOnly),
        ("f4022100", SaePwe::Both),
        ("f400", SaePwe::HuntAndPeckOnly),
        ("f40121", SaePwe::HuntAndPeckOnly),
        ("f40220", SaePwe::HuntAndPeckOnly),
        ("f40120f40100", SaePwe::HuntAndPeckOnly),
        ("3201fb", SaePwe::HashToElementOnly),
        ("32017b", SaePwe::HuntAndPeckOnly),
        ("f4003201fb", SaePwe::HashToElementOnly),
    ];
    for (hex_elements, expected) in cases {
        let packet = parse_beacon(&unhex(hex_elements));
        assert_eq!(elements(&packet).sae_pwe, expected, "elements {hex_elements}");
    }
}
