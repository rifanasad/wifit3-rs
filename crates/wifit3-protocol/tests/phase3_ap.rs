mod common;

use std::collections::BTreeMap;

use common::*;
use wifit3_protocol::ap::{
    BssConfig, ChannelSwitch, Encryption, assoc_resp, auth_resp, build_beacon, build_probe_response,
    eapol_m1, parse_bss_config,
};
use wifit3_protocol::eapol::{
    LLC_SNAP_EAPOL, MIC_LEN, MIC_OFFSET, data_header, eapol_key, set_mic,
};
use wifit3_protocol::error::ProtocolError;
use wifit3_protocol::ie::{iter_information_elements, rates_ie, ssid_ie};
use wifit3_types::dot11::CIPHER_TKIP;

const BEACON_HDR: &str = "80000000ffffffffffff1122334455661122334455660000";
const PROBE_RESP_HDR: &str = "50000000aabbccddeeff1122334455661122334455660000";
const TSF_ZERO: &str = "00000000000000006400";
const CAP_24: &str = "3104";
const CAP_5: &str = "1100";
const CAP_5_DFS: &str = "1101";
const CAP_24_OPEN: &str = "2104";
const CAP_5_OPEN: &str = "0100";
const SSID_LAB: &str = "00036c6162";
const RATES_24: &str = "010882848b960c121824";
const EXT_RATES_24: &str = "32043048606c";
const RATES_5: &str = "01088c129824b048606c";
const TIM: &str = "050400010000";
const ERP: &str = "2a0100";
const RSN_CCMP_GROUP: &str = "30140100000fac040100000fac040100000fac020000";
const RSN_PSK_SAE: &str = "30180100000fac040100000fac040200000fac02000fac088000";
const WMM: &str = "dd180050f2020101000003a4000027a4000042435e0062322f00";
const SCO: &str = "3e0100";
const COUNTRY: &str = "070c55530424081e640c1e95051e";
const COUNTRY_STRING: &str = "555304";
const WPA1: &str = "dd160050f20101000050f20201000050f20201000050f202";

fn ht_cap() -> String {
    format!("2d1a0c0000ff{}", "00".repeat(22))
}

fn ht_op(channel: i32) -> String {
    format!("3d16{channel:02x}{}", "00".repeat(21))
}

fn country(channel: i32) -> String {
    format!("0706{COUNTRY_STRING}{channel:02x}0114")
}

fn lab_bss(channel: i32, encryption: Encryption) -> BssConfig {
    BssConfig::new(&unhex(BSSID_HEX), b"lab", channel, encryption)
}

fn beacon_hex(bss: &BssConfig, tsf: u64, switch: Option<ChannelSwitch>) -> String {
    to_hex(&build_beacon(bss, tsf, switch).expect("beacon"))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

#[test]
fn auth_and_assoc_responses_match_pinned_wire_bytes() {
    let bssid = unhex(BSSID_HEX);
    let client = unhex(CLIENT_HEX);
    let f = auth_resp(&bssid, &client, 0, 0);
    assert_eq!(&f[0..2], &[0xb0, 0x00]);
    assert_eq!(&f[4..10], client.as_slice());
    assert_eq!(&f[10..16], bssid.as_slice());
    assert_eq!(&f[16..22], bssid.as_slice());
    assert_eq!(&f[24..], &[0x00, 0x00, 0x02, 0x00, 0x00, 0x00]);

    let bss = lab_bss(6, Encryption::Wpa2Psk);
    let resp = assoc_resp(&bss, &client, 1, 0, false);
    assert_eq!(&resp[0..2], &[0x10, 0x00]);
    assert_eq!(&resp[26..28], &[0x00, 0x00]);
    assert_eq!(&resp[28..30], &[0x01, 0xc0]);
    assert!(contains(&resp, &rates_ie(6)));
    let reassoc = assoc_resp(&bss, &client, 1, 0, true);
    assert_eq!(&reassoc[0..2], &[0x30, 0x00]);
    let denied = assoc_resp(&bss, &client, 1, 53, false);
    assert_eq!(&denied[26..28], &[0x35, 0x00]);
}

#[test]
fn assoc_resp_elements_and_capabilities_match_pinned_vectors() {
    let client = unhex(CLIENT_HEX);
    let cases = [
        (
            6,
            format!("{RATES_24}{EXT_RATES_24}{}{}{WMM}", ht_cap(), ht_op(6)),
        ),
        (36, format!("{RATES_5}{}{}{WMM}", ht_cap(), ht_op(36))),
    ];
    for (channel, expected) in cases {
        let bss = lab_bss(channel, Encryption::Wpa2Psk);
        let frame = assoc_resp(&bss, &client, 1, 0, false);
        assert_eq!(to_hex(&frame[30..]), expected, "channel {channel}");
    }

    let caps = [
        (6, Encryption::Wpa2Psk, CAP_24),
        (6, Encryption::Open, CAP_24_OPEN),
        (36, Encryption::Wpa2Psk, CAP_5),
        (36, Encryption::Open, CAP_5_OPEN),
        (52, Encryption::Wpa2Psk, CAP_5_DFS),
    ];
    for (channel, encryption, expected) in caps {
        let bss = lab_bss(channel, encryption);
        let frame = assoc_resp(&bss, &client, 1, 0, false);
        assert_eq!(to_hex(&frame[24..26]), expected, "channel {channel}");
    }
}

#[test]
fn eapol_m1_layout_fromds_no_mic() {
    let bssid = unhex(BSSID_HEX);
    let client = unhex(CLIENT_HEX);
    let anonce: Vec<u8> = (0u8..32).collect();
    let frame = eapol_m1(&bssid, &client, &anonce, 1).expect("m1");
    assert_eq!(&frame[0..2], &[0x08, 0x02]);
    assert_eq!(&frame[4..10], client.as_slice());
    assert_eq!(&frame[10..16], bssid.as_slice());
    assert_eq!(&frame[16..22], bssid.as_slice());
    assert_eq!(&frame[24..32], &LLC_SNAP_EAPOL);
    let payload = &frame[32..];
    assert_eq!(&payload[0..2], &[2, 3]);
    let body_len = u16::try_from(payload.len() - 4).expect("len");
    assert_eq!(&payload[2..4], &body_len.to_be_bytes());
    assert_eq!(payload[4], 2);
    assert_eq!(&payload[5..7], &0x008au16.to_be_bytes());
    assert_eq!(&payload[7..9], &16u16.to_be_bytes());
    assert_eq!(&payload[9..17], &1u64.to_be_bytes());
    assert_eq!(&payload[17..49], anonce.as_slice());
    assert_eq!(&payload[MIC_OFFSET..MIC_OFFSET + MIC_LEN], &[0u8; 16]);
}

#[test]
fn parse_bss_config_rejects_short_frame() {
    assert_eq!(
        parse_bss_config(&[0u8; 20], 1, None, Encryption::Wpa2Psk, None),
        Err(ProtocolError::FrameTooShortToParse(20))
    );
}

#[test]
fn data_header_direction_matches_baseline() {
    let bssid = unhex(BSSID_HEX);
    let client = unhex(CLIENT_HEX);
    let to_ap = data_header(true, &bssid, &client);
    assert_eq!(&to_ap[0..2], &[0x08, 0x01]);
    assert_eq!(&to_ap[4..10], bssid.as_slice());
    assert_eq!(&to_ap[10..16], client.as_slice());
    let from_ap = data_header(false, &bssid, &client);
    assert_eq!(&from_ap[0..2], &[0x08, 0x02]);
    assert_eq!(&from_ap[4..10], client.as_slice());
    assert_eq!(&from_ap[10..16], bssid.as_slice());
}

#[test]
fn eapol_key_mic_offset_length_and_set_mic() {
    let anonce: Vec<u8> = (0u8..32).collect();
    let payload = eapol_key(0x010a, 0, 1, &anonce, &[0x30, 0x02, 0x01, 0x00], &[0u8; 16])
        .expect("eapol key");
    let body_len = u16::try_from(payload.len() - 4).expect("len");
    assert_eq!(&payload[2..4], &body_len.to_be_bytes());
    assert_eq!(&payload[MIC_OFFSET..MIC_OFFSET + MIC_LEN], &[0u8; 16]);
    assert_eq!(&payload[17..49], anonce.as_slice());
    assert!(payload.ends_with(&[0x30, 0x02, 0x01, 0x00]));

    let short_nonce = vec![0u8; 31];
    assert_eq!(
        eapol_key(0, 0, 1, &short_nonce, &[], &[0u8; 16]),
        Err(ProtocolError::NonceLength(31))
    );

    let payload = eapol_key(0x010a, 0, 1, &anonce, &[], &[0u8; 16]).expect("eapol key");
    let mic: Vec<u8> = (0u8..16).collect();
    let out = set_mic(&payload, &mic).expect("set mic");
    assert_eq!(&out[MIC_OFFSET..MIC_OFFSET + MIC_LEN], mic.as_slice());
    assert_eq!(&out[..MIC_OFFSET], &payload[..MIC_OFFSET]);
    assert_eq!(&out[MIC_OFFSET + MIC_LEN..], &payload[MIC_OFFSET + MIC_LEN..]);
}

#[test]
fn build_beacon_wpa2_matches_pinned_vectors() {
    let cases = [
        (
            1,
            format!(
                "{BEACON_HDR}{TSF_ZERO}{CAP_24}{SSID_LAB}{RATES_24}030101{TIM}{ERP}{EXT_RATES_24}{RSN_CCMP_GROUP}{}{}{WMM}",
                ht_cap(),
                ht_op(1)
            ),
        ),
        (
            11,
            format!(
                "{BEACON_HDR}{TSF_ZERO}{CAP_24}{SSID_LAB}{RATES_24}03010b{TIM}{ERP}{EXT_RATES_24}{RSN_CCMP_GROUP}{}{}{WMM}",
                ht_cap(),
                ht_op(11)
            ),
        ),
        (
            36,
            format!(
                "{BEACON_HDR}{TSF_ZERO}{CAP_5}{SSID_LAB}{RATES_5}{TIM}{RSN_CCMP_GROUP}{}{}{WMM}",
                ht_cap(),
                ht_op(36)
            ),
        ),
        (
            52,
            format!(
                "{BEACON_HDR}{TSF_ZERO}{CAP_5_DFS}{SSID_LAB}{RATES_5}{TIM}{RSN_CCMP_GROUP}{}{}{WMM}",
                ht_cap(),
                ht_op(52)
            ),
        ),
        (
            144,
            format!(
                "{BEACON_HDR}{TSF_ZERO}{CAP_5_DFS}{SSID_LAB}{RATES_5}{TIM}{RSN_CCMP_GROUP}{}{}{WMM}",
                ht_cap(),
                ht_op(144)
            ),
        ),
        (
            165,
            format!(
                "{BEACON_HDR}{TSF_ZERO}{CAP_5}{SSID_LAB}{RATES_5}{TIM}{RSN_CCMP_GROUP}{}{}{WMM}",
                ht_cap(),
                ht_op(165)
            ),
        ),
    ];
    for (channel, expected) in cases {
        let bss = lab_bss(channel, Encryption::Wpa2Psk);
        assert_eq!(beacon_hex(&bss, 0, None), expected, "channel {channel}");
    }
}

#[test]
fn build_probe_response_wpa2_matches_pinned_vectors() {
    let client = unhex(CLIENT_HEX);
    let cases = [
        (
            6,
            format!(
                "{PROBE_RESP_HDR}{TSF_ZERO}{CAP_24}{SSID_LAB}{RATES_24}030106{ERP}{EXT_RATES_24}{RSN_CCMP_GROUP}{}{}{WMM}",
                ht_cap(),
                ht_op(6)
            ),
        ),
        (
            100,
            format!(
                "{PROBE_RESP_HDR}{TSF_ZERO}{CAP_5_DFS}{SSID_LAB}{RATES_5}{RSN_CCMP_GROUP}{}{}{WMM}",
                ht_cap(),
                ht_op(100)
            ),
        ),
    ];
    for (channel, expected) in cases {
        let bss = lab_bss(channel, Encryption::Wpa2Psk);
        let resp = build_probe_response(&bss, &client, 0);
        assert_eq!(to_hex(&resp), expected, "channel {channel}");
    }
}

#[test]
fn build_beacon_and_probe_response_open_match_pinned_vectors() {
    let ch1 = format!(
        "{BEACON_HDR}{TSF_ZERO}{CAP_24_OPEN}{SSID_LAB}{RATES_24}030101{TIM}{ERP}{EXT_RATES_24}{}{}{WMM}",
        ht_cap(),
        ht_op(1)
    );
    assert_eq!(beacon_hex(&lab_bss(1, Encryption::Open), 0, None), ch1);
    let ch36 = format!(
        "{BEACON_HDR}{TSF_ZERO}{CAP_5_OPEN}{SSID_LAB}{RATES_5}{TIM}{}{}{WMM}",
        ht_cap(),
        ht_op(36)
    );
    assert_eq!(beacon_hex(&lab_bss(36, Encryption::Open), 0, None), ch36);
    let resp = format!(
        "{PROBE_RESP_HDR}{TSF_ZERO}{CAP_24_OPEN}{SSID_LAB}{RATES_24}030106{ERP}{EXT_RATES_24}{}{}{WMM}",
        ht_cap(),
        ht_op(6)
    );
    let expected = to_hex(&build_probe_response(
        &lab_bss(6, Encryption::Open),
        &unhex(CLIENT_HEX),
        0,
    ));
    assert_eq!(expected, resp);
    let open = lab_bss(6, Encryption::Open);
    let tkip = lab_bss(6, Encryption::Open).with_group_cipher(CIPHER_TKIP);
    assert_eq!(build_beacon(&tkip, 0, None), build_beacon(&open, 0, None));
}

#[test]
fn build_beacon_announces_channel_switch_like_baseline() {
    let bss = lab_bss(6, Encryption::Wpa2Psk);
    let expected = format!(
        "{BEACON_HDR}{TSF_ZERO}{CAP_24}{SSID_LAB}{RATES_24}030106{TIM}2503012400{ERP}{EXT_RATES_24}{RSN_CCMP_GROUP}{}{}3c0401732400{SCO}{WMM}",
        ht_cap(),
        ht_op(6)
    );
    assert_eq!(beacon_hex(&bss, 0, Some(ChannelSwitch::new(36, 0))), expected);

    let bss = lab_bss(36, Encryption::Wpa2Psk);
    let expected = format!(
        "{BEACON_HDR}{TSF_ZERO}{CAP_5}{SSID_LAB}{RATES_5}{TIM}2503010603{RSN_CCMP_GROUP}{}{}3c0401510603{SCO}{WMM}",
        ht_cap(),
        ht_op(36)
    );
    assert_eq!(beacon_hex(&bss, 0, Some(ChannelSwitch::new(6, 3))), expected);
}

#[test]
fn build_beacon_follows_the_channel() {
    for channel in [1, 2, 6, 11, 13, 36, 40, 48, 52, 64, 100, 120, 144, 149, 153, 165] {
        let beacon = build_beacon(&lab_bss(channel, Encryption::Wpa2Psk), 0, None).expect("beacon");
        let bodies: BTreeMap<u8, &[u8]> = iter_information_elements(&beacon, 36)
            .into_iter()
            .map(|(tag_id, body, _raw)| (tag_id, body))
            .collect();
        let two_ghz = channel <= 14;
        let dfs = (52..=64).contains(&channel) || (100..=144).contains(&channel);
        let capability = 0x0011u16
            | if two_ghz { 0x0420 } else { 0 }
            | if dfs { 0x0100 } else { 0 };
        assert_eq!(u16::from_le_bytes([beacon[34], beacon[35]]), capability);
        let ds = [channel as u8];
        let expected_ds = if two_ghz { Some(ds.as_slice()) } else { None };
        assert_eq!(bodies.get(&3).copied(), expected_ds);
        assert_eq!(bodies.contains_key(&42), two_ghz);
        assert_eq!(bodies.contains_key(&50), two_ghz);
        let mut expected_ht = vec![channel as u8];
        expected_ht.extend_from_slice(&[0u8; 21]);
        assert_eq!(bodies.get(&61).copied(), Some(expected_ht.as_slice()));
    }
}

#[test]
fn build_beacon_tsf_ssid_and_target_elements() {
    let bss = BssConfig::new(&unhex(BSSID_HEX), &[b'x'; 32], 52, Encryption::Wpa2Psk)
        .with_group_cipher(CIPHER_TKIP)
        .with_country_string(&unhex(COUNTRY_STRING));
    let beacon = build_beacon(&bss, 0xffff_ffff_ffff_ffff, None).expect("beacon");
    let rsn_tkip_group =
        format!("{}02{}", &RSN_CCMP_GROUP[..14], &RSN_CCMP_GROUP[16..]);
    let expected = format!(
        "{BEACON_HDR}ffffffffffffffff6400{CAP_5_DFS}0020{}{RATES_5}{TIM}{}{}{}{}{WMM}",
        "78".repeat(32),
        country(52),
        rsn_tkip_group,
        ht_cap(),
        ht_op(52)
    );
    assert_eq!(to_hex(&beacon), expected);
}

fn wifi6_target_elements() -> Vec<u8> {
    let mut out = unhex("00034e657401088c129824b048606c030134050400010000");
    out.extend_from_slice(&unhex(COUNTRY));
    out.extend_from_slice(&unhex("20010023020d00c304122f2f2f460502000100003308802a3a6a7a8a9bab"));
    out.extend_from_slice(&unhex(RSN_CCMP_GROUP));
    out.extend_from_slice(&unhex("2d1aef0913ffff"));
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&unhex("18048711003d163405"));
    out.extend_from_slice(&[0u8; 20]);
    out.extend_from_slice(&unhex("bf0cb279ca33faff0c03faff0c23c005013a00fcff7f0b0000088000000040004020"));
    out.extend_from_slice(&unhex(WMM));
    out.extend_from_slice(&unhex("ff1c230500081a44100420ce926f12af10110c00fafffaff391cc7711c07"));
    out.extend_from_slice(&unhex("ff0724f43f002ffcff"));
    out.extend_from_slice(&unhex("ff022703"));
    out.extend_from_slice(&unhex("ff0e26000faaff2faaff4faaff6faaff"));
    out.extend_from_slice(&unhex("dd07000c4300000000"));
    out.extend_from_slice(&unhex(
        "dd21000ce700000000bf0cb101c0332aff92042aff9204c0050000002affc303010202",
    ));
    out
}

fn target(elements: &[u8]) -> Vec<u8> {
    let mut out = unhex("80000000ffffffffffff");
    let bssid = unhex(BSSID_HEX);
    out.extend_from_slice(&bssid);
    out.extend_from_slice(&bssid);
    out.extend_from_slice(&unhex("a01f"));
    out.extend_from_slice(&123456u64.to_le_bytes());
    out.extend_from_slice(&100u16.to_le_bytes());
    out.extend_from_slice(&0x1511u16.to_le_bytes());
    out.extend_from_slice(elements);
    out
}

fn minimal_target_elements() -> Vec<u8> {
    let mut out = ssid_ie(b"Net");
    out.extend_from_slice(&unhex(RATES_24));
    out
}

#[test]
fn build_beacon_of_parsed_wifi6_target_matches_pinned_vectors() {
    let target_elements = wifi6_target_elements();
    let tsf = format!("{}6400", to_hex(&123456u64.to_le_bytes()));
    let cases = [
        (
            44,
            format!(
                "{BEACON_HDR}{tsf}{CAP_5}00034e6574{RATES_5}{TIM}{}{RSN_CCMP_GROUP}{}{}{WMM}",
                country(44),
                ht_cap(),
                ht_op(44)
            ),
        ),
        (
            52,
            format!(
                "{BEACON_HDR}{tsf}{CAP_5_DFS}00034e6574{RATES_5}{TIM}{}{RSN_CCMP_GROUP}{}{}{WMM}",
                country(52),
                ht_cap(),
                ht_op(52)
            ),
        ),
        (
            1,
            format!(
                "{BEACON_HDR}{tsf}{CAP_24}00034e6574{RATES_24}030101{TIM}{}{ERP}{EXT_RATES_24}{RSN_CCMP_GROUP}{}{}{WMM}",
                country(1),
                ht_cap(),
                ht_op(1)
            ),
        ),
    ];
    for (channel, expected) in cases {
        let bss = parse_bss_config(
            &target(&target_elements),
            channel,
            None,
            Encryption::Wpa2Psk,
            None,
        )
        .expect("bss");
        assert_eq!(
            to_hex(&build_beacon(&bss, 123456, None).expect("beacon")),
            expected,
            "channel {channel}"
        );
    }
}

fn dropped_element_vectors() -> Vec<String> {
    vec![
        "030106".to_string(),
        "0504010300ff".to_string(),
        "2a0104".to_string(),
        "32040c121824".to_string(),
        "0105828b0c12fb".to_string(),
        "0b050100000000".to_string(),
        "250301240a".to_string(),
        "2806010a00000000".to_string(),
        "200100".to_string(),
        "23020d00".to_string(),
        format!("2d1a6e0103ffff{}", "00".repeat(21)),
        format!("3d160b07{}", "00".repeat(20)),
        "3e0103".to_string(),
        "3603aabb01".to_string(),
        "3b020151".to_string(),
        "46057100000000".to_string(),
        "480101".to_string(),
        format!("4a0e{}", "00".repeat(14)),
        "6b0101".to_string(),
        "6c027f00".to_string(),
        "6f04000506aa".to_string(),
        "7f080400080000000040".to_string(),
        "bf0cb279ca33faff0c03faff0c23".to_string(),
        "c005012a00fcff".to_string(),
        "c304122f2f2f".to_string(),
        format!("c90d0004b0ff2c{}", "00".repeat(8)),
        "f40120".to_string(),
        "ff1c230500081a44100420ce926f12af10110c00fafffaff391cc7711c07".to_string(),
        "ff0724f43f002ffcff".to_string(),
        "ff0e26000faaff2faaff4faaff6faaff".to_string(),
        "ff022703".to_string(),
        "ff066a0100000000".to_string(),
        format!("ff0c6b000002{}", "00".repeat(8)),
        format!("ff096c{}", "00".repeat(8)),
        "dd180050f2020180000003a4000027a4000042435e0062322f00".to_string(),
        "dd0e0050f204104a0001101044000102".to_string(),
        "dd06506f9a0902".to_string(),
        "dd07000c4300000000".to_string(),
        "ee03010203".to_string(),
        WPA1.to_string(),
        "dd".to_string(),
    ]
}

#[test]
fn parse_bss_config_drops_irrelevant_elements() {
    let minimal = minimal_target_elements();
    let baseline = parse_bss_config(&target(&minimal), 6, None, Encryption::Wpa2Psk, None)
        .expect("baseline");
    for element in dropped_element_vectors() {
        let mut elements = minimal.clone();
        elements.extend_from_slice(&unhex(&element));
        let parsed =
            parse_bss_config(&target(&elements), 6, None, Encryption::Wpa2Psk, None).expect("bss");
        assert_eq!(parsed, baseline, "element {element}");
    }
}

#[test]
fn parse_bss_config_copies_country_groups_and_ignores_header() {
    let minimal = minimal_target_elements();
    let country_expected = BssConfig::new(&unhex(BSSID_HEX), b"Net", 6, Encryption::Wpa2Psk)
        .with_country_string(&unhex(COUNTRY_STRING));
    for element in [COUNTRY, "0703555304"] {
        let mut elements = minimal.clone();
        elements.extend_from_slice(&unhex(element));
        let parsed =
            parse_bss_config(&target(&elements), 6, None, Encryption::Wpa2Psk, None).expect("bss");
        assert_eq!(parsed, country_expected, "element {element}");
    }

    let rsn_cases: [Option<&str>; 10] = [
        Some(RSN_CCMP_GROUP),
        Some("30140100000fac020100000fac040100000fac020000"),
        Some("30140100000fac080100000fac080100000fac080000"),
        Some("30140100000fac0a0100000fac0a0100000fac120000"),
        Some(RSN_PSK_SAE),
        Some("301a0100000fac040100000fac040100000fac02cc000000000fac06"),
        Some("30260100000fac040100000fac040100000fac0200000100abababababababababababababababab"),

        Some("30140100005043020100000fac040100000fac020000"),
        Some("30020100"),
        None,
    ];
    let groups = [4u8, 2, 8, 10, 4, 4, 4, 4, 4, 4];
    for (rsn, group) in rsn_cases.into_iter().zip(groups) {
        let mut elements = minimal.clone();
        if let Some(rsn) = rsn {
            elements.extend_from_slice(&unhex(rsn));
        }
        let parsed =
            parse_bss_config(&target(&elements), 6, None, Encryption::Wpa2Psk, None).expect("bss");
        let mut expected = BssConfig::new(&unhex(BSSID_HEX), b"Net", 6, Encryption::Wpa2Psk);
        expected.group_cipher = group;
        assert_eq!(parsed, expected, "rsn {rsn:?}");
    }

    let mut header_one = unhex("80083a01aabbccddeeff");
    header_one.extend_from_slice(&unhex(BSSID_HEX));
    header_one.extend_from_slice(&unhex(BSSID_HEX));
    header_one.extend_from_slice(&unhex("ffff"));
    let mut header_two = unhex("80000000ffffffffffff");
    header_two.extend_from_slice(&unhex(CLIENT_HEX));
    header_two.extend_from_slice(&unhex(BSSID_HEX));
    header_two.extend_from_slice(&unhex("0000"));
    let expected = BssConfig::new(&unhex(BSSID_HEX), b"Net", 6, Encryption::Wpa2Psk);
    for header in [&header_one, &header_two] {
        for (interval, capability) in [(100u16, 0x1511u16), (200, 0x0002), (1, 0xffff)] {
            let mut real = header.clone();
            real.extend_from_slice(&123456u64.to_le_bytes());
            real.extend_from_slice(&interval.to_le_bytes());
            real.extend_from_slice(&capability.to_le_bytes());
            real.extend_from_slice(&minimal);
            let parsed =
                parse_bss_config(&real, 6, None, Encryption::Wpa2Psk, None).expect("bss");
            assert_eq!(parsed, expected);
        }
    }
}

#[test]
fn parse_bss_config_ssid_and_bssid_overrides() {
    let cases: [(Vec<u8>, Option<Vec<u8>>, Vec<u8>); 7] = [
        (b"Net".to_vec(), None, b"Net".to_vec()),
        (Vec::new(), None, Vec::new()),
        (vec![0, 0, 0], None, vec![0, 0, 0]),
        (vec![0, 0, 0], Some(b"Decloaked".to_vec()), b"Decloaked".to_vec()),
        (b"Net".to_vec(), Some(Vec::new()), Vec::new()),
        (b"Net".to_vec(), Some("Caf\u{e9} \u{2615}".as_bytes().to_vec()), "Caf\u{e9} \u{2615}".as_bytes().to_vec()),
        (b"Net".to_vec(), Some(vec![b'x'; 32]), vec![b'x'; 32]),
    ];
    for (target_ssid, ssid, advertised) in cases {
        let mut elements = ssid_ie(&target_ssid);
        elements.extend_from_slice(&unhex(RATES_24));
        let frame = target(&elements);
        let bss = parse_bss_config(
            &frame,
            6,
            None,
            Encryption::Wpa2Psk,
            ssid.as_deref(),
        )
        .expect("bss");
        let expected = BssConfig::new(&unhex(BSSID_HEX), &advertised, 6, Encryption::Wpa2Psk);
        assert_eq!(bss, expected);
        let beacon = build_beacon(&bss, 123456, None).expect("beacon");
        assert!(contains(&beacon, &ssid_ie(&advertised)));
    }

    let blank = parse_bss_config(
        &target(&unhex(RATES_24)),
        6,
        None,
        Encryption::Wpa2Psk,
        None,
    )
    .expect("bss");
    assert_eq!(blank, BssConfig::new(&unhex(BSSID_HEX), b"", 6, Encryption::Wpa2Psk));

    let minimal = minimal_target_elements();
    let default_bssid = parse_bss_config(
        &target(&minimal),
        6,
        None,
        Encryption::Wpa2Psk,
        None,
    )
    .expect("bss");
    assert_eq!(
        default_bssid,
        BssConfig::new(&unhex(BSSID_HEX), b"Net", 6, Encryption::Wpa2Psk)
    );
    let client = unhex(CLIENT_HEX);
    let override_bssid = parse_bss_config(
        &target(&minimal),
        6,
        Some(&client),
        Encryption::Wpa2Psk,
        None,
    )
    .expect("bss");
    assert_eq!(
        override_bssid,
        BssConfig::new(&client, b"Net", 6, Encryption::Wpa2Psk)
    );
}

#[test]
fn build_beacon_country_triplet_covers_the_twin_channel() {
    let mut elements = minimal_target_elements();
    elements.extend_from_slice(&unhex(COUNTRY));
    let frame = target(&elements);
    for channel in [1, 44] {
        let bss = parse_bss_config(&frame, channel, None, Encryption::Wpa2Psk, None).expect("bss");
        let beacon = build_beacon(&bss, 0, None).expect("beacon");
        let bodies: BTreeMap<u8, &[u8]> = iter_information_elements(&beacon, 36)
            .into_iter()
            .map(|(tag_id, body, _raw)| (tag_id, body))
            .collect();
        let mut expected = unhex(COUNTRY_STRING);
        expected.extend_from_slice(&[channel as u8, 1, 20]);
        assert_eq!(bodies.get(&7).copied(), Some(expected.as_slice()));
    }
}
