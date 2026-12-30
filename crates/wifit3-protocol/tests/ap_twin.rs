//! Twin-beacon rewriting and beacon-aware association response tests
//! (`tests/dot11/test_ap.py`).

use wifit3_protocol::ap::{assoc_resp_with_beacon, beacon_clone};
use wifit3_protocol::error::ProtocolError;
use wifit3_protocol::ie::{ds_param_ie, ext_rates_ie, rates_ie, ssid_ie};

const BSSID: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
const CLIENT: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

fn unhex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).expect("hex"))
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn beacon(capability: u16, elements: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 24];
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(&100u16.to_le_bytes());
    out.extend_from_slice(&capability.to_le_bytes());
    out.extend_from_slice(elements);
    out
}

#[test]
fn assoc_resp_defaults_success_with_privacy_and_rates() {
    let f = assoc_resp_with_beacon(&BSSID, &CLIENT, 1, 1, 0, false, &[]);
    assert_eq!(&f[0..2], &[0x10, 0x00]);
    assert_eq!(&f[4..10], &CLIENT);
    assert_eq!(&f[10..16], &BSSID);
    assert_eq!(&f[16..22], &BSSID);
    assert_eq!(&f[24..26], &[0x11, 0x00]);
    assert_eq!(&f[26..28], &[0x00, 0x00]);
    assert_eq!(&f[28..30], &[0x01, 0xc0]);
    assert!(contains(&f, &rates_ie(1)));
}

#[test]
fn reassoc_resp_frame_type() {
    let f = assoc_resp_with_beacon(&BSSID, &CLIENT, 1, 1, 0, true, &[]);
    assert_eq!(&f[0..2], &[0x30, 0x00]);
}

#[test]
fn assoc_resp_copies_beacon_elements_in_hostapd_order() {
    let wmm = unhex("dd07 0050f202 0101 00");
    let wps = unhex("dd05 0050f204 00");
    let ext_cap = unhex("7f03 040000");
    let ht_op = unhex("3d03 010000");
    let ht_cap = unhex("2d02 6e01");
    let he_cap = unhex("ff03 230102");
    let mut elements = ssid_ie(b"x");
    for elem in [&wmm, &wps, &ext_cap, &he_cap, &ht_op, &ht_cap] {
        elements.extend_from_slice(elem);
    }
    let frame = assoc_resp_with_beacon(&BSSID, &CLIENT, 1, 1, 0, false, &beacon(0, &elements));
    let prefix = rates_ie(1).len() + ext_rates_ie(1).len();
    let tail = &frame[30 + prefix..];
    let mut expected = Vec::new();
    for elem in [&ht_cap, &ht_op, &he_cap, &ext_cap, &wmm] {
        expected.extend_from_slice(elem);
    }
    assert_eq!(tail, expected.as_slice());
}

#[test]
fn assoc_resp_capability_is_twin_beacon_capability_with_privacy() {
    let rm_enabled = unhex("4605 7100000000");
    let rm_beacon = beacon(0x1411, &rm_enabled);
    let f = assoc_resp_with_beacon(&BSSID, &CLIENT, 1, 1, 0, false, &rm_beacon);
    assert_eq!(&f[24..26], &0x1411u16.to_le_bytes());
    assert!(contains(&f, &rm_enabled));
    let open_beacon = beacon(0x0401, &[]);
    let f = assoc_resp_with_beacon(&BSSID, &CLIENT, 1, 1, 0, false, &open_beacon);
    assert_eq!(&f[24..26], &0x0411u16.to_le_bytes());
}

#[test]
fn assoc_resp_copies_twin_beacon_rates_in_hostapd_order() {
    let supp = unhex("0108 828b0c1218243048");
    let ext = unhex("3202 606c");
    let rm_enabled = unhex("4605 7100000000");
    let mut elements = ssid_ie(b"x");
    elements.extend_from_slice(&rm_enabled);
    elements.extend_from_slice(&ext);
    elements.extend_from_slice(&supp);
    let frame = assoc_resp_with_beacon(&BSSID, &CLIENT, 1, 6, 0, false, &beacon(0x0011, &elements));
    let mut expected = supp.clone();
    expected.extend_from_slice(&ext);
    expected.extend_from_slice(&rm_enabled);
    assert_eq!(&frame[30..], expected.as_slice());
    assert!(!contains(&frame, &rates_ie(6)));
    assert!(!contains(&frame, &ext_rates_ie(6)));
}

#[test]
fn beacon_clone_and_assoc_resp_agree_on_a_20mhz_ht_cap() {
    let ht_cap_40 = unhex("2d02 6e01");
    let ht_op_40 = unhex("3d03 0b0700");
    let mut elements = ds_param_ie(11);
    elements.extend_from_slice(&ht_cap_40);
    elements.extend_from_slice(&ht_op_40);
    let clone = beacon_clone(&beacon(0x0011, &elements), 1, None).expect("clone");
    let ht_cap_20 = unhex("2d02 6c01");
    assert!(contains(&clone, &ht_cap_20));
    assert!(!contains(&clone, &ht_cap_40));
    assert!(contains(&clone, &unhex("3d03 010000")));
    let assoc = assoc_resp_with_beacon(&BSSID, &CLIENT, 1, 1, 0, false, &clone);
    assert!(contains(&assoc, &ht_cap_20));
}

#[test]
fn beacon_clone_strips_the_sae_h2e_only_selector() {
    let supp = unhex("0108 828b0c1218243048");
    let ext_with_selector = unhex("3203 606cfb");
    let mut elements = supp.clone();
    elements.extend_from_slice(&ds_param_ie(6));
    elements.extend_from_slice(&ext_with_selector);
    let clone = beacon_clone(&beacon(0x0011, &elements), 6, None).expect("clone");
    let mut expected = supp;
    expected.extend_from_slice(&ds_param_ie(6));
    expected.extend_from_slice(&unhex("3202 606c"));
    assert_eq!(&clone[36..], expected.as_slice());

    let supp_with_selector = unhex("0105 828b0c12fb");
    let ext_selector_only = unhex("3201 fb");
    let mut elements = supp_with_selector;
    elements.extend_from_slice(&ext_selector_only);
    let clone = beacon_clone(&beacon(0x0011, &elements), 6, None).expect("clone");
    assert_eq!(&clone[36..], unhex("0104 828b0c12").as_slice());
}

#[test]
fn beacon_clone_uses_generic_rates_for_a_decoy_on_the_other_band() {
    let supp_5ghz = unhex("0108 8c129824b048606c");
    let ht_op_36 = unhex("3d03 240000");
    let mut elements = ssid_ie(b"x");
    elements.extend_from_slice(&supp_5ghz);
    elements.extend_from_slice(&ht_op_36);
    let to_2ghz = beacon_clone(&beacon(0x0011, &elements), 6, None).expect("clone");
    let mut expected = ssid_ie(b"x");
    expected.extend_from_slice(&rates_ie(6));
    expected.extend_from_slice(&ext_rates_ie(6));
    expected.extend_from_slice(&unhex("3d03 060000"));
    assert_eq!(&to_2ghz[36..], expected.as_slice());

    let supp_2ghz = unhex("0104 828b0c12");
    let ext_2ghz = unhex("3202 606c");
    let mut elements = supp_2ghz;
    elements.extend_from_slice(&ds_param_ie(11));
    elements.extend_from_slice(&ext_2ghz);
    let to_5ghz = beacon_clone(&beacon(0x0011, &elements), 36, None).expect("clone");
    let mut expected = rates_ie(36);
    expected.extend_from_slice(&ds_param_ie(36));
    assert_eq!(&to_5ghz[36..], expected.as_slice());
}

#[test]
fn assoc_resp_rates_follow_the_operating_channel() {
    let five = assoc_resp_with_beacon(&BSSID, &CLIENT, 1, 36, 0, false, &[]);
    assert!(contains(&five, &rates_ie(36)));
    assert!(!contains(&five, &rates_ie(1)));
    assert!(!contains(&five, &ext_rates_ie(1)));
    let two = assoc_resp_with_beacon(&BSSID, &CLIENT, 1, 6, 0, false, &[]);
    assert!(contains(&two, &rates_ie(6)));
    assert!(contains(&two, &ext_rates_ie(6)));
}

const RSN_PSK_SAE: &str = "30180100000fac040100000fac040200000fac02000fac088000";
const RSNXE: &str = "f40120";

#[test]
fn beacon_clone_strips_sae_keeps_psk() {
    let mut b = vec![0u8; 36];
    b.extend_from_slice(&ssid_ie(b"Net"));
    b.extend_from_slice(&rates_ie(1));
    b.extend_from_slice(&ds_param_ie(11));
    b.extend_from_slice(&unhex(RSN_PSK_SAE));
    b.extend_from_slice(&unhex(RSNXE));
    let out = beacon_clone(&b, 1, Some(&[0x02, 0, 0, 0, 0, 1])).expect("clone");
    assert_eq!(&out[22..24], &[0, 0]);
    assert_eq!(&out[10..16], &[0x02, 0, 0, 0, 0, 1]);
    assert_eq!(&out[16..22], &[0x02, 0, 0, 0, 0, 1]);
    assert!(contains(&out, &ssid_ie(b"Net")));
    assert!(contains(&out, &ds_param_ie(1)));
    assert!(!contains(&out, &ds_param_ie(11)));
    assert!(!contains(&out, &unhex("000fac08")));
    assert!(contains(&out, &unhex("0100000fac02")));
    assert!(!contains(&out, &unhex(RSNXE)));
}

#[test]
fn beacon_clone_rejects_short_beacon() {
    assert_eq!(beacon_clone(&[0u8; 20], 1, None), Err(ProtocolError::BeaconTooShortToRewrite(20)));
}
