mod common;

use common::*;
use wifit3_protocol::eapol::{LLC_SNAP_EAPOL, data_header, eapol_key};
use wifit3_protocol::packet::{Packet, PacketBody};
use wifit3_protocol::parser::WlanFrameParser;
use wifit3_protocol::rsn::parse_rsn_element;

const FT_RSNE_HEX: &str = "30140100000fac040100000fac040100000fac040000";

fn ft_mde() -> Vec<u8> {
    unhex("3603123401")
}

fn ft_fte() -> Vec<u8> {
    let mut value = vec![0u8; 82];
    value.extend_from_slice(&unhex("0106020000000001"));
    value.extend_from_slice(b"\x03\x04r0kh");
    let mut out = vec![55, value.len() as u8];
    out.extend_from_slice(&value);
    out
}

fn ft_fte_truncated() -> Vec<u8> {
    let mut value = vec![0u8; 82];
    value.extend_from_slice(b"\x03\x10r0kh");
    let mut out = vec![55, value.len() as u8];
    out.extend_from_slice(&value);
    out
}

fn beacon(ssid: &str, rsn_ie: &[u8], vendor_ie: &[u8], privacy: bool) -> Vec<u8> {
    build_beacon_frame(ssid, rsn_ie, vendor_ie, privacy)
}

fn elements(packet: &Packet) -> &wifit3_protocol::elements::Elements {
    beacon_elements(packet)
}

fn payload(packet: &Packet) -> &wifit3_protocol::packet::EapolPacketData {
    match packet.eapol() {
        Some(data) => data,
        None => panic!("expected eapol packet, got {packet:?}"),
    }
}

fn assoc_akm(packet: &Packet) -> Option<u8> {
    match &packet.body {
        PacketBody::AssocRequest { assoc_akm } => *assoc_akm,
        other => panic!("expected assoc request, got {other:?}"),
    }
}

fn ssid(packet: &Packet) -> Option<&str> {
    packet.base.ssid.as_deref()
}

fn ssid_bytes(packet: &Packet) -> Option<&[u8]> {
    packet.base.ssid_bytes.as_deref()
}

#[test]
fn ft_identifiers_from_mde_and_fte() {
    let mut key_data = ft_mde();
    key_data.extend_from_slice(&ft_fte());
    let (mdid, r0khid, r1khid) = WlanFrameParser::ft_identifiers(&key_data);
    assert_eq!(mdid, unhex("1234"));
    assert_eq!(r0khid, b"r0kh".to_vec());
    assert_eq!(r1khid, unhex("020000000001"));
}

#[test]
fn ft_identifiers_absent_or_truncated_fte_subelement() {
    let none: (Vec<u8>, Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new(), Vec::new());
    assert_eq!(WlanFrameParser::ft_identifiers(&unhex(FT_RSNE_HEX)), none);
    assert_eq!(WlanFrameParser::ft_identifiers(&ft_fte_truncated()), none);
}

#[test]
fn ft_psk_m2_carries_akm_and_ft_identifiers() {
    let ap = unhex("020000000001");
    let sta = unhex("020000000002");
    let mut key_data = unhex(FT_RSNE_HEX);
    key_data.extend_from_slice(&ft_mde());
    key_data.extend_from_slice(&ft_fte());
    let key_payload =
        eapol_key(0x010B, 0, 1, &[0x02; 32], &key_data, &[0u8; 16]).expect("eapol key");
    let mut frame = data_header(true, &ap, &sta);
    frame.extend_from_slice(&LLC_SNAP_EAPOL);
    frame.extend_from_slice(&key_payload);
    let packet = parse(&frame);
    assert!(matches!(&packet.body, PacketBody::Eapol(_)));
    let data = payload(&packet);
    assert_eq!(data.msg_num, 2);
    assert_eq!(data.akm, Some(4));
    assert_eq!(data.mdid, unhex("1234"));
    assert_eq!(data.r0khid, b"r0kh".to_vec());
    assert_eq!(data.r1khid, ap);
}

#[test]
fn rsn_optional_fields_must_end_on_field_boundaries() {
    let mut base = unhex("0100000fac040100000fac040100000fac05c0000100");
    base.extend_from_slice(&(0u8..16).collect::<Vec<_>>());
    base.extend_from_slice(&unhex("000fac06"));
    for length in 18..=42usize {
        let rsn = parse_rsn_element(&base[..length]);
        let expected_valid = matches!(length, 18 | 20 | 38 | 42);
        assert_eq!(rsn.is_some(), expected_valid, "length {length}");
        if let Some(rsn) = rsn {
            assert_eq!(rsn.pmf_required, length >= 20, "length {length}");
            let expected_gmcs = if length == 42 { Some(6) } else { None };
            assert_eq!(rsn.group_management_cipher_suite, expected_gmcs, "length {length}");
        }
    }
}

#[test]
fn truncated_rsn_tail_is_not_valid() {
    let prefix = unhex("0100000fac040100000fac040100000fac05");
    for tail in ["c0", "c00000", "c0000000000fac"] {
        let mut body = prefix.clone();
        body.extend_from_slice(&unhex(tail));
        let invalid = element(48, &body);
        let parsed = parse(&beacon("TestNet", &invalid, &[], false));
        assert!(elements(&parsed).rsn.is_none(), "tail {tail}");
    }
}

#[test]
fn wps_open_beacon() {
    let wps = build_wps_ie(&WpsSpec::default());
    let parsed = parse(&beacon("TestNet", &[], &wps, false));
    let wps = elements(&parsed).wps.as_ref().expect("wps");
    assert!(!wps.locked);
    assert_eq!(wps.version.as_deref(), Some("1.0"));
}

#[test]
fn wps_locked_beacon() {
    let wps = build_wps_ie(&WpsSpec { locked: true, ..WpsSpec::default() });
    let parsed = parse(&beacon("TestNet", &[], &wps, false));
    assert!(elements(&parsed).wps.as_ref().expect("wps").locked);
}

#[test]
fn wps_version2_beacon() {
    let wps = build_wps_ie(&WpsSpec { version2: true, ..WpsSpec::default() });
    let parsed = parse(&beacon("TestNet", &[], &wps, false));
    assert_eq!(elements(&parsed).wps.as_ref().expect("wps").version.as_deref(), Some("2.0"));
}

#[test]
fn wps_identity_fields_beacon() {
    let wps = build_wps_ie(&WpsSpec {
        manufacturer: b"MikroTik",
        model_name: b"RouterBOARD",
        model_number: b"RB951",
        device_name: b"Office AP\x00",
        ..WpsSpec::default()
    });
    let parsed = parse(&beacon("TestNet", &[], &wps, false));
    let wps = elements(&parsed).wps.as_ref().expect("wps");
    assert_eq!(wps.manufacturer.as_deref(), Some("MikroTik"));
    assert_eq!(wps.model_name.as_deref(), Some("RouterBOARD"));
    assert_eq!(wps.model_number.as_deref(), Some("RB951"));
    assert_eq!(wps.device_name.as_deref(), Some("Office AP"));
}

#[test]
fn no_wps_ie_absent() {
    let rsn = build_rsn(4, &[4], &[2], 0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    assert!(elements(&parsed).wps.is_none());
}

#[test]
fn broadcom_vendor_ie_sets_chipset() {
    let broadcom = element(221, &unhex("001018020200000000"));
    let parsed = parse(&beacon("TestNet", &[], &broadcom, false));
    assert_eq!(elements(&parsed).chipset.as_deref(), Some("Broadcom"));
}

#[test]
fn epigram_vendor_ie_alone_sets_no_chipset() {
    let epigram = element(221, &unhex("00904c0408"));
    let parsed = parse(&beacon("TestNet", &[], &epigram, false));
    assert!(elements(&parsed).chipset.is_none());
}

#[test]
fn wlan_frame_parser_validates() {
    assert!(WlanFrameParser::parse_80211_frame(&[0, 1, 2], -50).is_none());
}

#[test]
fn wlan_frame_parser_ignores_second_ssid_ie() {
    let mut frame = unhex("80000000ffffffffffff1122334455661122334455660000");
    frame.extend_from_slice(&[0u8; 12]);
    frame.extend_from_slice(&unhex("0000"));
    frame.extend_from_slice(&unhex("010482848b96"));
    frame.extend_from_slice(&unhex("00022f3a"));
    let parsed = parse(&frame);
    assert!(ssid(&parsed).is_none());
    assert_eq!(ssid_bytes(&parsed), Some(&b""[..]));
}

#[test]
fn wlan_frame_parser_reads_a_zero_filled_ssid_as_hidden() {
    for length in [1usize, 8, 32] {
        let mut frame = unhex("80000000ffffffffffff1122334455661122334455660000");
        frame.extend_from_slice(&[0u8; 12]);
        frame.push(0);
        frame.push(length as u8);
        let zeros = vec![0u8; length];
        frame.extend_from_slice(&zeros);
        frame.extend_from_slice(&unhex("010482848b96"));
        let parsed = parse(&frame);
        assert!(matches!(&parsed.body, PacketBody::Beacon { .. }));
        assert!(ssid(&parsed).is_none());
        assert_eq!(ssid_bytes(&parsed), Some(zeros.as_slice()));
    }
}

#[test]
fn wlan_frame_parser_escapes_nul_bytes_inside_an_ssid() {
    let mut frame = unhex("80000000ffffffffffff1122334455661122334455660000");
    frame.extend_from_slice(&[0u8; 12]);
    frame.extend_from_slice(&unhex("00054e65740000"));
    frame.extend_from_slice(&unhex("010482848b96"));
    let parsed = parse(&frame);
    assert_eq!(ssid(&parsed), Some("Net\\x00\\x00"));
    assert_eq!(ssid_bytes(&parsed), Some(&b"Net\x00\x00"[..]));
}

#[test]
fn wlan_frame_parser_extracts_ssid() {
    let mut frame = unhex("80000000ffffffffffff1122334455661122334455660000");
    frame.extend_from_slice(&[0u8; 12]);
    frame.extend_from_slice(&unhex("000454657374"));
    let parsed = parse(&frame);
    assert_eq!(parsed.label(), "beacon");
    assert_eq!(parsed.base.bssid, "11:22:33:44:55:66");
    assert_eq!(ssid(&parsed), Some("Test"));
}

#[test]
fn wpa2_psk_ccmp_label() {
    let rsn = build_rsn(4, &[4], &[2], 0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2-PSK-CCMP");
    assert!(!el.wpa3);
    assert!(!el.transition_mode);
    assert_eq!(el.pairwise_cipher(), Some("CCMP"));
    assert_eq!(el.akms(), ["PSK"]);
}

#[test]
fn psk_sha256_akm_named_like_baseline() {
    let rsn = build_rsn(4, &[4], &[6], 0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2-PSK-CCMP");
    assert_eq!(el.akm_suites(), [6]);
    assert_eq!(el.akms(), ["PSK-SHA256"]);
    assert!(!el.wpa3);
    assert_eq!(el.pairwise_cipher(), Some("CCMP"));
}

#[test]
fn wpa3_sae_label_and_flags() {
    let rsn = build_rsn(4, &[4], &[8], 0x0080 | 0x0040, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA3-SAE-CCMP");
    assert!(el.wpa3);
    assert!(!el.transition_mode);
    assert!(el.pmf_capable());
    assert!(el.pmf_required());
    assert_eq!(el.akms(), ["SAE"]);
}

#[test]
fn wpa2_wpa3_transition_mode() {
    let rsn = build_rsn(4, &[4], &[2, 8], 0x0080, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2/WPA3-PSK+SAE-CCMP");
    assert!(el.wpa3);
    assert!(el.transition_mode);
    assert!(el.pmf_capable());
    assert!(!el.pmf_required());
}

#[test]
fn beacon_protection_detected_from_ext_capabilities() {
    let rsn = build_rsn(4, &[4], &[8], 0x00c0, None);
    let extcap = extcap_ie(true);
    let parsed = parse(&beacon("TestNet", &rsn, &extcap, false));
    assert!(elements(&parsed).beacon_protection);
}

#[test]
fn beacon_protection_absent_when_bit_clear_or_ie_missing() {
    let with_ie = beacon("TestNet", &[], &extcap_ie(false), false);
    let without = beacon("TestNet", &[], &[], false);
    assert!(!elements(&parse(&with_ie)).beacon_protection);
    assert!(!elements(&parse(&without)).beacon_protection);
}

#[test]
fn wpa2_enterprise_eap() {
    let rsn = build_rsn(4, &[4], &[1], 0x00c0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2-EAP-CCMP");
    assert_eq!(el.akms(), ["EAP"]);
    assert!(el.pmf_required());
    assert!(!el.wpa3);
}

#[test]
fn wpa3_enterprise_eap_sha256_requires_pmf() {
    let rsn = build_rsn(4, &[4], &[5], 0x00c0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA3-EAP-SHA256-CCMP");
    assert_eq!(el.akm_suites(), [0x05]);
    assert_eq!(el.akms(), ["EAP-SHA256"]);
    assert!(el.wpa3);
    assert!(!el.transition_mode);

    let optional = build_rsn(4, &[4], &[5], 0x0080, None);
    let parsed = parse(&beacon("TestNet", &optional, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2-EAP-SHA256-CCMP");
    assert!(!el.wpa3);
}

#[test]
fn wpa3_enterprise_transition_requires_both_eap_akms() {
    let rsn = build_rsn(4, &[4], &[1, 5], 0x0080, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2/WPA3-EAP+EAP-SHA256-CCMP");
    assert!(el.wpa3);
    assert!(el.transition_mode);
    assert!(el.pmf_capable());
    assert!(!el.pmf_required());
}

#[test]
fn enterprise_suite_b_preserves_observed_akm() {
    let rsn = build_rsn(8, &[8], &[0x0b], 0x00c0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2-EAP-SUITE-B-GCMP-128");
    assert_eq!(el.akm_suites(), [0x0b]);
    assert_eq!(el.akms(), ["EAP-SUITE-B"]);
    assert!(!el.wpa3);
}

#[test]
fn wpa3_enterprise_transition_allows_ft_eap() {
    let rsn = build_rsn(4, &[4], &[1, 3, 5], 0x0080, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2/WPA3-EAP+FT-EAP+EAP-SHA256-CCMP");
    assert_eq!(el.akm_suites(), [0x01, 0x03, 0x05]);
    assert!(el.wpa3);
    assert!(el.transition_mode);
}

#[test]
fn wpa3_enterprise_only_allows_ft_eap_when_pmf_required() {
    let rsn = build_rsn(4, &[4], &[5, 3], 0x00c0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA3-EAP-SHA256+FT-EAP-CCMP");
    assert!(el.wpa3);
    assert!(!el.transition_mode);
}

#[test]
fn ft_eap_only_is_not_wpa3_enterprise() {
    let rsn = build_rsn(4, &[4], &[3], 0x00c0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2-FT-EAP-CCMP");
    assert_eq!(el.akm_suites(), [0x03]);
    assert!(!el.wpa3);
    assert!(!el.transition_mode);

    let optional = build_rsn(4, &[4], &[3], 0x0080, None);
    let parsed = parse(&beacon("TestNet", &optional, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2-FT-EAP-CCMP");
    assert!(!el.wpa3);
}

#[test]
fn eap_and_ft_eap_are_not_wpa3_enterprise_transition() {
    let rsn = build_rsn(4, &[4], &[1, 3], 0x0080, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2-EAP+FT-EAP-CCMP");
    assert!(!el.wpa3);
    assert!(!el.transition_mode);
}

#[test]
fn wpa3_enterprise_192_accepts_ft_akm() {
    let single: &[u8] = &[0x0d];
    let multi: &[u8] = &[0x0c, 0x0d];
    for akms in [single, multi] {
        let rsn = build_rsn(9, &[9], akms, 0x00c0, Some(0x0c));
        let parsed = parse(&beacon("TestNet", &rsn, &[], false));
        let el = elements(&parsed);
        assert!(el.wpa3);
        assert!(!el.transition_mode);
        let mut observed = el.akm_suites();
        observed.sort_unstable();
        let mut expected = akms.to_vec();
        expected.sort_unstable();
        assert_eq!(observed, expected);
    }
}

#[test]
fn wpa3_enterprise_192_ft_without_gcmp_256_is_not_wpa3() {
    let rsn = build_rsn(4, &[4], &[0x0d], 0x00c0, Some(0x0c));
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert!(!el.wpa3);
    assert_eq!(el.encryption, "WPA2-FT-EAP-SUITE-B-192-CCMP");
}

#[test]
fn sha384_enterprise_akm_names_follow_hostapd() {
    let rsn = build_rsn(4, &[4], &[0x0d, 0x16, 0x17], 0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    assert_eq!(elements(&parsed).akms(), ["FT-EAP-SUITE-B-192", "FT-EAP-SHA384", "EAP-SHA384"]);
}

#[test]
fn wpa3_enterprise_192_requires_suite_b_192_gcmp_256_and_pmf() {
    let rsn = build_rsn(9, &[9], &[0x0c], 0x00c0, Some(0x0c));
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA3-EAP-SUITE-B-192-GCMP-256");
    assert_eq!(el.akm_suites(), [0x0c]);
    assert_eq!(el.akms(), ["EAP-SUITE-B-192"]);
    assert!(el.wpa3);
    assert!(!el.transition_mode);
}

#[test]
fn suite_b_192_missing_gmcs_is_not_wpa3() {
    let rsn = build_rsn(9, &[9], &[0x0c], 0x00c0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert!(!el.wpa3);
    assert_eq!(el.encryption, "WPA2-EAP-SUITE-B-192-GCMP-256");
}

#[test]
fn suite_b_192_wrong_group_cipher_is_not_wpa3() {
    let rsn = build_rsn(4, &[9], &[0x0c], 0x00c0, Some(0x0c));
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert!(!el.wpa3);
    assert_eq!(el.encryption, "WPA2-EAP-SUITE-B-192-GCMP-256");
}

#[test]
fn suite_b_192_partial_evidence_is_not_declared_wpa3() {
    let cases: [(&[u8], &[u8], u16); 4] = [
        (&[4], &[0x0c], 0x00c0),
        (&[9, 4], &[0x0c], 0x00c0),
        (&[9], &[0x0c, 1], 0x00c0),
        (&[9], &[0x0c], 0x0080),
    ];
    for (pairwise, akms, caps) in cases {
        let rsn = build_rsn(9, pairwise, akms, caps, None);
        let parsed = parse(&beacon("TestNet", &rsn, &[], false));
        let el = elements(&parsed);
        assert!(!el.wpa3);
        assert!(el.encryption.starts_with("WPA2-"), "{}", el.encryption);
    }
}

#[test]
fn akm_suites_propagate_as_numbers() {
    let rsn = build_rsn(4, &[4], &[2, 8], 0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.akm_suites(), [0x02, 0x08]);
    assert_eq!(el.akms(), ["PSK", "SAE"]);
    assert!(el.rsn.is_some());
}

#[test]
fn vendor_akm_is_preserved_and_blocks_wpa3_enterprise_classification() {
    let akms = [akm_suite(5), unhex("00112299")];
    let rsn = rsn_with_akms(4, &[4], &akms, 0x00c0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.akm_suites(), [0x05]);
    assert_eq!(el.akms(), ["EAP-SHA256", "Vendor"]);
    assert!(!el.wpa3);
    assert!(el.vendor_akm_offered());
}

#[test]
fn wfa_vendor_akms_are_named() {
    let akms = [akm_suite(2), unhex("506f9a01"), unhex("506f9a02")];
    let rsn = rsn_with_akms(4, &[4], &akms, 0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    assert_eq!(elements(&parsed).akms(), ["PSK", "OSEN", "DPP"]);
}

#[test]
fn rsn_version_other_than_one_is_rejected() {
    let rsn = build_rsn(4, &[4], &[5], 0x00c0, None);
    let mut invalid = rsn.clone();
    invalid[2] = 0x02;
    invalid[3] = 0x00;
    assert!(parse_rsn_element(&invalid[2..]).is_none());
    let parsed = parse(&beacon("TestNet", &invalid, &[], false));
    let el = elements(&parsed);
    assert!(el.akm_suites().is_empty());
    assert!(el.rsn.is_none());
}

#[test]
fn truncated_rsn_pmkid_list_is_rejected() {
    let rsn = build_rsn(4, &[4], &[5], 0x00c0, None);
    let mut body = rsn[2..].to_vec();
    body.extend_from_slice(&[0x01, 0x00]);
    assert!(parse_rsn_element(&body).is_none());
    let invalid = element(48, &body);
    let parsed = parse(&beacon("TestNet", &invalid, &[], false));
    let el = elements(&parsed);
    assert!(el.akm_suites().is_empty());
    assert!(el.rsn.is_none());
}

#[test]
fn wpa3_sae_ext_key_h2e_flags_as_wpa3() {
    let rsn = build_rsn(4, &[4], &[0x18], 0x00c0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.akm_suites(), [0x18]);
    assert_eq!(el.akms(), ["SAE-EXT-KEY"]);
    assert!(el.wpa3);
    assert!(!el.transition_mode);
    assert_eq!(el.encryption, "WPA3-SAE-CCMP");
}

#[test]
fn assoc_req_client_akm_extracted() {
    let rsn = build_rsn(4, &[4], &[2], 0, None);
    let parsed = parse(&build_assoc_req(&rsn, false, b"Net"));
    assert_eq!(parsed.label(), "assoc_req");
    assert_eq!(assoc_akm(&parsed), Some(0x02));
}

#[test]
fn assoc_req_ambiguous_akm_is_not_selected() {
    let cases = [
        vec![akm_suite(2), akm_suite(1)],
        vec![akm_suite(2), unhex("00112299")],
        vec![unhex("00112299")],
    ];
    for akms in cases {
        let rsn = rsn_with_akms(4, &[4], &akms, 0, None);
        let parsed = parse(&build_assoc_req(&rsn, false, b"Net"));
        assert!(assoc_akm(&parsed).is_none());
    }
}

#[test]
fn reassoc_req_client_akm_extracted_past_current_ap_field() {
    let rsn = build_rsn(4, &[4], &[8], 0, None);
    let parsed = parse(&build_assoc_req(&rsn, true, b"Net"));
    assert_eq!(parsed.label(), "reassoc_req");
    assert_eq!(assoc_akm(&parsed), Some(0x08));
}

#[test]
fn assoc_req_without_rsn_has_no_akm() {
    let parsed = parse(&build_assoc_req(&[], false, b"Net"));
    assert_eq!(parsed.label(), "assoc_req");
    assert!(assoc_akm(&parsed).is_none());
}

#[test]
fn assoc_req_extracts_ssid() {
    let parsed = parse(&build_assoc_req(&[], false, b"HiddenNet"));
    assert_eq!(parsed.label(), "assoc_req");
    assert_eq!(ssid(&parsed), Some("HiddenNet"));
}

#[test]
fn reassoc_req_extracts_ssid_past_current_ap_field() {
    let parsed = parse(&build_assoc_req(&[], true, b"HiddenNet"));
    assert_eq!(parsed.label(), "reassoc_req");
    assert_eq!(ssid(&parsed), Some("HiddenNet"));
}

#[test]
fn wpa2_psk_tkip_legacy_cipher() {
    let rsn = build_rsn(4, &[2], &[2], 0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2-PSK-TKIP");
    assert_eq!(el.pairwise_cipher(), Some("TKIP"));
}

#[test]
fn wpa1_vendor_ie_akm_and_cipher() {
    let cases = [
        (0x02, 0x02, "WPA-PSK-TKIP", "PSK", "TKIP"),
        (0x02, 0x01, "WPA-EAP-TKIP", "EAP", "TKIP"),
        (0x04, 0x02, "WPA-PSK-CCMP", "PSK", "CCMP"),
    ];
    for (pairwise, akm, label, akm_name, cipher) in cases {
        let wpa = build_wpa(1, &[pairwise], &[akm]);
        let parsed = parse(&beacon("TestNet", &[], &wpa, false));
        let el = elements(&parsed);
        assert_eq!(el.encryption, label);
        assert_eq!(el.akms(), [akm_name]);
        assert_eq!(el.akm_suites(), [akm]);
        assert_eq!(el.pairwise_cipher(), Some(cipher));
        assert!(el.rsn.is_none());
    }
}

#[test]
fn malformed_wpa1_vendor_ie_keeps_the_psk_tkip_default() {
    let cases = [(3usize, 1u16), (14, 1), (0, 2)];
    for (cut, version) in cases {
        let full = build_wpa(version, &[2], &[2]);
        let body = &full[2..];
        let truncated = element(221, &body[..body.len() - cut]);
        let parsed = parse(&beacon("TestNet", &[], &truncated, false));
        let el = elements(&parsed);
        assert_eq!(el.encryption, "WPA-PSK-TKIP");
        assert!(el.akms().is_empty());
        assert!(el.akm_suites().is_empty());
        assert!(el.pairwise_cipher().is_none());
    }
}

#[test]
fn mixed_wpa1_and_rsn_takes_the_rsn_element() {
    let rsn = build_rsn(4, &[4], &[2], 0, None);
    let wpa = build_wpa(1, &[2], &[1]);
    let parsed = parse(&beacon("TestNet", &rsn, &wpa, false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "WPA2-PSK-CCMP");
    assert_eq!(el.akms(), ["PSK"]);
    assert_eq!(el.akm_suites(), [2]);
    assert_eq!(el.pairwise_cipher(), Some("CCMP"));
    assert!(el.rsn.is_some());
}

#[test]
fn open_network() {
    let parsed = parse(&beacon("TestNet", &[], &[], false));
    let el = elements(&parsed);
    assert_eq!(el.encryption, "OPEN");
    assert!(!el.wpa3);
}

#[test]
fn wep_via_privacy_bit() {
    let parsed = parse(&beacon("TestNet", &[], &[], true));
    assert_eq!(elements(&parsed).encryption, "WEP");
}

fn wep_iv(packet: &Packet) -> Option<Vec<u8>> {
    match &packet.body {
        PacketBody::WepData { iv, .. } => iv.clone(),
        _ => None,
    }
}

#[test]
fn wep_data_extracts_iv() {
    let frame = build_wep_data([0x03, 0xff, 0x00], 1, false, false, 16);
    let parsed = parse(&frame);
    assert_eq!(parsed.label(), "wep_data");
    assert_eq!(wep_iv(&parsed), Some(vec![0x03, 0xff, 0x00]));
    assert_eq!(parsed.base.bssid, "11:22:33:44:55:66");
}

#[test]
fn wep_qos_data_iv_offset() {
    let frame = build_wep_data([0xde, 0xad, 0xbe], 0, false, true, 16);
    let parsed = parse(&frame);
    assert_eq!(parsed.label(), "wep_data");
    assert_eq!(wep_iv(&parsed), Some(vec![0xde, 0xad, 0xbe]));
}

#[test]
fn ext_iv_data_is_not_wep() {
    let frame = build_wep_data([0x03, 0xff, 0x00], 0, true, false, 16);
    let parsed = parse(&frame);
    assert_eq!(parsed.label(), "data");
    assert!(matches!(&parsed.body, PacketBody::Data));
}

#[test]
fn unprotected_data_is_not_wep() {
    let mut frame = build_wep_data([0x03, 0xff, 0x00], 0, false, false, 16);
    frame[1] &= !0x40;
    let parsed = parse(&frame);
    assert_eq!(parsed.label(), "data");
    assert!(matches!(&parsed.body, PacketBody::Data));
}

#[test]
fn tods_broadcast_arp_is_parsed_not_dropped() {
    let mut frame = unhex("08410000112233445566aabbccddeeffffffffffffff0000");
    frame.extend_from_slice(&unhex("03ff0000"));
    frame.extend_from_slice(&[0u8; 16]);
    let parsed = parse(&frame);
    assert_eq!(parsed.label(), "wep_data");
    assert!(parsed.base.to_ds);
    assert_eq!(parsed.base.dest, "ff:ff:ff:ff:ff:ff");
    assert_eq!(parsed.base.bssid, "11:22:33:44:55:66");
}

#[test]
fn wpa3_keys_propagate_through_parse_80211_frame() {
    let rsn = build_rsn(4, &[4], &[8], 0x00c0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    let el = elements(&parsed);
    assert!(el.wpa3);
    assert!(!el.transition_mode);
    assert!(el.pmf_capable());
    assert!(el.pmf_required());
    assert_eq!(el.akms(), ["SAE"]);
    assert!(el.pairwise_cipher().is_some());
    assert!(el.rsn_element_raw.is_some());
}

#[test]
fn rsn_ie_raw_round_trip() {
    let rsn = build_rsn(4, &[4], &[2], 0, None);
    let parsed = parse(&beacon("TestNet", &rsn, &[], false));
    assert_eq!(elements(&parsed).rsn_element_raw.as_deref(), Some(rsn.as_slice()));
}

fn ds_param_ie(channel: u8) -> Vec<u8> {
    element(3, &[channel])
}

fn ht_op_ie(primary_channel: u8) -> Vec<u8> {
    let mut body = vec![primary_channel];
    body.extend_from_slice(&[0u8; 21]);
    element(61, &body)
}

fn vht_op_ie(center_seg0: u8) -> Vec<u8> {
    element(192, &[0x00, center_seg0, 0x00, 0x00, 0x00])
}

#[test]
fn channel_from_ds_param_ie_2ghz() {
    let mut frame = beacon("TestNet", &[], &[], false);
    frame.extend_from_slice(&ds_param_ie(6));
    let parsed = parse(&frame);
    assert_eq!(elements(&parsed).channel, Some(6));
}

#[test]
fn channel_from_ht_op_ie_when_ds_param_missing() {
    let mut frame = beacon("TestNet", &[], &[], false);
    frame.extend_from_slice(&ht_op_ie(153));
    let parsed = parse(&frame);
    assert_eq!(elements(&parsed).channel, Some(153));
}

#[test]
fn channel_ds_param_wins_over_ht_op() {
    let mut frame = beacon("TestNet", &[], &[], false);
    frame.extend_from_slice(&ht_op_ie(36));
    frame.extend_from_slice(&ds_param_ie(40));
    let parsed = parse(&frame);
    assert_eq!(elements(&parsed).channel, Some(40));

    let mut frame2 = beacon("TestNet", &[], &[], false);
    frame2.extend_from_slice(&ds_param_ie(40));
    frame2.extend_from_slice(&ht_op_ie(36));
    let parsed2 = parse(&frame2);
    assert_eq!(elements(&parsed2).channel, Some(40));
}

#[test]
fn channel_vht_op_used_as_last_resort() {
    let mut frame = beacon("TestNet", &[], &[], false);
    frame.extend_from_slice(&vht_op_ie(149));
    let parsed = parse(&frame);
    assert_eq!(elements(&parsed).channel, Some(149));
}

#[test]
fn channel_absent_when_no_ie_provides_it() {
    let parsed = parse(&beacon("TestNet", &[], &[], false));
    assert!(elements(&parsed).channel.is_none());
}

#[test]
fn wds_frame_is_ignored() {
    let frame = unhex("08030000112233445566aabbccddeeff778899aabbcc0000000000000000");
    assert!(WlanFrameParser::parse_80211_frame(&frame, -50).is_none());
}

#[test]
fn probe_response_parsed_like_beacon() {
    let rsn = build_rsn(4, &[4], &[2], 0, None);
    let mut frame = beacon("ProbeNet", &rsn, &[], false);
    frame[0] = 0x50;
    let parsed = parse(&frame);
    assert_eq!(parsed.label(), "probe_resp");
    assert!(matches!(&parsed.body, PacketBody::ProbeResponse { .. }));
    assert_eq!(ssid(&parsed), Some("ProbeNet"));
    assert_eq!(elements(&parsed).encryption, "WPA2-PSK-CCMP");
}

#[test]
fn assoc_resp_labeled() {
    assert_eq!(parse(&minimal_mgmt(0x10)).label(), "assoc_resp");
}

#[test]
fn reassoc_resp_labeled() {
    assert_eq!(parse(&minimal_mgmt(0x30)).label(), "reassoc_resp");
}

#[test]
fn unknown_mgmt_subtype_labeled_generic() {
    assert_eq!(parse(&minimal_mgmt(0xd0)).label(), "mgmt_13");
}

#[test]
fn beacon_with_control_char_ssid_escapes_them() {
    let parsed = parse(&beacon("\x01\x02\x03", &[], &[], false));
    assert_eq!(ssid(&parsed), Some("\\x01\\x02\\x03"));
    assert_eq!(ssid_bytes(&parsed), Some(&b"\x01\x02\x03"[..]));
}

#[test]
fn ssid_escapes_each_unprintable_codepoint() {
    let cases = [
        ("\u{7f}", "\\x7f"),
        ("\u{9b}", "\\xc2\\x9b"),
        ("\u{85}", "\\xc2\\x85"),
        ("\u{202e}", "\\xe2\\x80\\xae"),
        ("\t", "\\x09"),
        ("\n", "\\x0a"),
    ];
    for (unprintable, escaped) in cases {
        let input = format!("Net{unprintable}");
        let parsed = parse(&beacon(&input, &[], &[], false));
        let expected_ssid = format!("Net{escaped}");
        assert_eq!(ssid(&parsed), Some(expected_ssid.as_str()));
        assert_eq!(ssid_bytes(&parsed), Some(input.as_bytes()));
    }
}

#[test]
fn ssid_keeps_printable_unicode() {
    for good in ["Ooredoo-322961", "Café", "عربي", "WiFi\u{1f4f6}"] {
        let parsed = parse(&beacon(good, &[], &[], false));
        assert_eq!(ssid(&parsed), Some(good));
    }
}

#[test]
fn wep_data_with_ht_control_offset() {
    let mut frame = unhex("08c20000aabbccddeeff112233445566aabbccddeeff0000");
    frame.extend_from_slice(&[0u8; 4]);
    frame.extend_from_slice(&unhex("deadbe00"));
    frame.extend_from_slice(&[0u8; 16]);
    let parsed = parse(&frame);
    assert_eq!(parsed.label(), "wep_data");
    assert_eq!(wep_iv(&parsed), Some(vec![0xde, 0xad, 0xbe]));
}

fn auth_fields(packet: &Packet) -> (Option<u16>, Option<u16>, Option<u16>) {
    match &packet.body {
        PacketBody::Auth { algorithm, transaction_sequence, status } => {
            (*algorithm, *transaction_sequence, *status)
        }
        _ => panic!("expected auth packet"),
    }
}

#[test]
fn assoc_resp_carries_status() {
    let packet = parse(&mgmt_frame(0x01, &unhex("11000d0001c0")));
    assert!(matches!(&packet.body, PacketBody::AssocResponse { status: Some(0x0d) }));
    assert_eq!(packet.label(), "assoc_resp");
}

#[test]
fn reassoc_resp_carries_status() {
    let packet = parse(&mgmt_frame(0x03, &unhex("11000d0001c0")));
    assert!(matches!(&packet.body, PacketBody::AssocResponse { status: Some(0x0d) }));
    assert_eq!(packet.label(), "reassoc_resp");
}

#[test]
fn auth_carries_status() {
    let packet = parse(&mgmt_frame(0x0b, &unhex("000002000e00")));
    assert_eq!(auth_fields(&packet), (Some(0), Some(2), Some(0x0e)));
    let sae = parse(&mgmt_frame(0x0b, &unhex("030001007e00")));
    assert_eq!(auth_fields(&sae), (Some(3), Some(1), Some(126)));
    let short = parse(&mgmt_frame(0x0b, &unhex("03000100")));
    assert_eq!(auth_fields(&short), (None, None, None));
}

#[test]
fn deauth_and_disassoc_carry_reason() {
    let deauth = parse(&mgmt_frame(0x0c, &unhex("0700")));
    assert!(matches!(&deauth.body, PacketBody::Deauth { reason: Some(7) }));
    assert_eq!(deauth.label(), "deauth");
    let disassoc = parse(&mgmt_frame(0x0a, &unhex("0800")));
    assert!(matches!(&disassoc.body, PacketBody::Deauth { reason: Some(8) }));
    assert_eq!(disassoc.label(), "disassoc");
}

#[test]
fn probe_req_is_typed() {
    let frame = mgmt_frame(0x04, &unhex("0003466f6f010482848b96"));
    let packet = parse(&frame);
    assert!(matches!(&packet.body, PacketBody::ProbeRequest));
    assert_eq!(ssid(&packet), Some("Foo"));
}

#[test]
fn control_frame_is_ignored() {
    let mut frame = unhex("b4000000");
    frame.extend_from_slice(&[0u8; 20]);
    assert!(WlanFrameParser::parse_80211_frame(&frame, -50).is_none());
}

#[test]
fn every_assigned_data_subtype_parses() {
    let subtypes = [
        0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0e, 0x0f,
    ];
    for subtype in subtypes {
        let parsed = WlanFrameParser::parse_80211_frame(&build_data_frame(subtype), -60)
            .unwrap_or_else(|| panic!("subtype {subtype} did not parse"));
        assert!(
            matches!(parsed.label(), "data" | "wep_data" | "eapol" | "eap"),
            "unexpected label for subtype {subtype}: {}",
            parsed.label()
        );
    }
}
