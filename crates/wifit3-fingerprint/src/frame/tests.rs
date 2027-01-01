//! Contract tests for the frame fingerprint module (port of `scripts/id/test_frame.py`).

use super::types::Frame;
use super::*;

fn ie(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, value.len() as u8];
    out.extend_from_slice(value);
    out
}

fn beacon(ies: &[u8]) -> Vec<u8> {
    let mut hdr = vec![0x80, 0x00, 0x00, 0x00];
    hdr.extend_from_slice(&[0xff; 6]);
    hdr.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    hdr.extend_from_slice(&[0x00; 6]);
    hdr.extend_from_slice(&[0x00, 0x00]);
    hdr.extend_from_slice(&[0x00; 12]);
    hdr.extend_from_slice(ies);
    hdr
}

const RSN_PSK: &[u8] = &[
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
    0xac, 0x02, 0x0c, 0x00,
];
const HE_CAPS_BODY: &[u8] = &[
    0x05, 0x00, 0x18, 0x12, 0x00, 0x10, 0x22, 0x20, 0x02, 0xc0, 0x0f, 0x03, 0x85, 0x18, 0x00, 0xcc,
    0x00, 0xaa, 0xff, 0xaa, 0xff, 0x1b, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71,
];
const HE_OP_BODY: &[u8] = &[0xf4, 0x3f, 0x00, 0x28, 0xfc, 0xff];
const VHT_WORD: &[u8] = &[0xb2, 0x79, 0xc3, 0x33];
const RSN_SAE: &[u8] = &[
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
    0xac, 0x08, 0x0c, 0x00,
];
const WPA_TAIL: &[u8] = &[
    0x01, 0x00, 0x00, 0x50, 0xf2, 0x02, 0x01, 0x00, 0x00, 0x50, 0xf2, 0x02, 0x01, 0x00, 0x00, 0x50,
    0xf2, 0x02,
];

fn frame_of(raw: &[u8]) -> Frame {
    Frame::parse(raw).expect("frame parses")
}

fn ie_value(f: &Frame, key: IeKey) -> &Value {
    f.ies.get(key).expect("allowlisted IE present")
}

fn as_dict(v: &Value) -> &Dict {
    match v {
        Value::Dict(d) => d,
        _ => panic!("expected dict"),
    }
}

fn as_int(v: &Value) -> u64 {
    match v {
        Value::Int(i) => *i,
        _ => panic!("expected int"),
    }
}

fn as_bytes(v: &Value) -> &[u8] {
    match v {
        Value::Bytes(b) => b,
        _ => panic!("expected bytes"),
    }
}

#[test]
fn ie_is_id_and_label() {
    assert_eq!(IE::of(0), Some(IE::Ssid));
    assert_eq!(IE::Ssid.id(), 0);
    assert_eq!(IE::Ssid.label(), "SSID");
}

#[test]
fn ie_of_unknown_is_none() {
    assert_eq!(IE::of(3), None);
    assert_eq!(IE::of(250), None);
}

#[test]
fn cross_vocabulary_members_never_equal() {
    assert_eq!(Cipher::Ccmp.id(), 4);
    assert_eq!(Akm::FtPsk.id(), 4);
    assert_ne!(Value::Suite(Suite::Cipher(Cipher::Ccmp)), Value::Suite(Suite::Akm(Akm::FtPsk)));
}

#[test]
fn parser_keeps_only_allowlisted_ies() {
    let raw = beacon(&[ie(0, b"net"), ie(3, &[0x06])].concat());
    let f = frame_of(&raw);
    assert_eq!(f.ies.keys().len(), 1);
    assert!(f.ies.contains(IeKey::Ie(IE::Ssid)));
    assert_eq!(as_bytes(ie_value(&f, IeKey::Ie(IE::Ssid))), b"net");
}

#[test]
fn addresses_and_name() {
    let f = frame_of(&beacon(&ie(0, b"net")));
    assert_eq!(f.name, "beacon");
    assert_eq!(f.src, "02:00:00:00:00:01");
    assert_eq!(f.dst, "ff:ff:ff:ff:ff:ff");
}

#[test]
fn extension_element_namespace() {
    let raw = beacon(&[ie(255, &[0x23, 0xaa, 0xbb]), ie(255, &[0x63, 0x01])].concat());
    let f = frame_of(&raw);
    let keys = f.ies.keys();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0], IeKey::Ext(ExtIE::HeCaps));
    let d = as_dict(ie_value(&f, IeKey::Ext(ExtIE::HeCaps)));
    let mut names: Vec<&str> = d.keys().into_iter().collect();
    names.sort();
    assert_eq!(names, vec!["mac", "phy", "rest"]);
}

#[test]
fn rates_decode() {
    let raw = beacon(&ie(1, &[0x82, 0x84, 0x8b, 0x96, 0x24]));
    let f = frame_of(&raw);
    let v = ie_value(&f, IeKey::Ie(IE::SuppRates));
    match v {
        Value::List(l) => {
            let strs: Vec<String> = l
                .iter()
                .map(|x| match x {
                    Value::Str(s) => s.clone(),
                    _ => panic!("str"),
                })
                .collect();
            assert_eq!(strs, vec!["1b", "2b", "5.5b", "11b", "18"]);
        }
        _ => panic!("list"),
    }
}

#[test]
fn rsn_decode_to_enums() {
    let raw = beacon(&ie(48, RSN_PSK));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::Rsn)));
    match d.get("group") {
        Some(Value::Suite(Suite::Cipher(c))) => assert_eq!(*c, Cipher::Ccmp),
        _ => panic!("group cipher"),
    }
    match d.get("pair") {
        Some(Value::List(l)) => match &l[0] {
            Value::Suite(Suite::Cipher(c)) => assert_eq!(*c, Cipher::Ccmp),
            _ => panic!("pair cipher"),
        },
        _ => panic!("pair list"),
    }
    match d.get("akm") {
        Some(Value::List(l)) => match &l[0] {
            Value::Suite(Suite::Akm(a)) => assert_eq!(*a, Akm::Psk),
            _ => panic!("akm"),
        },
        _ => panic!("akm list"),
    }
    assert_eq!(as_bytes(d.get("caps").unwrap()), &[0x0c, 0x00]);
}

#[test]
fn rsn_bounds_bogus_count() {
    let bogus: &[u8] = &[0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0xff, 0xff];
    let raw = beacon(&ie(48, bogus));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::Rsn)));
    match d.get("group") {
        Some(Value::Suite(Suite::Cipher(c))) => assert_eq!(*c, Cipher::Ccmp),
        _ => panic!("group"),
    }
    match d.get("pair") {
        Some(Value::List(l)) => assert!(l.is_empty()),
        _ => panic!("pair"),
    }
    match d.get("akm") {
        Some(Value::List(l)) => assert!(l.is_empty()),
        _ => panic!("akm"),
    }
}

#[test]
fn vendor_recurses_into_wsc() {
    let wsc: &[u8] = &[0x10, 0x21, 0x00, 0x04, b'A', b'c', b'm', b'e'];
    let mut v221 = vec![0x00, 0x50, 0xf2, 0x04];
    v221.extend_from_slice(wsc);
    let raw = beacon(&ie(221, &v221));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::Vendor)));
    assert_eq!(as_str(d.get("oui").unwrap()), "00:50:f2");
    assert_eq!(as_int(d.get("type").unwrap()), 4);
    let w = as_dict(d.get("wsc").unwrap());
    assert_eq!(as_bytes(w.get("mfr").unwrap()), b"Acme");
}

fn as_str(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        _ => panic!("expected str"),
    }
}

#[test]
fn hecaps_decode_from_real_capture() {
    let mut ext = vec![0x23];
    ext.extend_from_slice(HE_CAPS_BODY);
    let raw = beacon(&ie(255, &ext));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ext(ExtIE::HeCaps)));
    let mac = as_dict(d.get("mac").unwrap());
    let phy = as_dict(d.get("phy").unwrap());
    let cap = match mac.get("cap").unwrap() {
        Value::FlagHeMac(c) => c.clone(),
        _ => panic!("mac cap"),
    };
    let expected = HeMacCaps::from_u128(HeMacCaps::HTC_HE)
        | HeMacCaps::from_u128(HeMacCaps::TWT_RESPONDER)
        | HeMacCaps::from_u128(HeMacCaps::BSR)
        | HeMacCaps::from_u128(HeMacCaps::BCAST_TWT)
        | HeMacCaps::from_u128(HeMacCaps::OMI_CONTROL)
        | HeMacCaps::from_u128(HeMacCaps::OM_CTRL_UL_MU_DATA_DIS_RX);
    assert_eq!(cap, expected);
    assert!(cap.contains(HeMacCaps::HTC_HE));
    assert!(cap.contains(HeMacCaps::TWT_RESPONDER));
    assert!(cap.contains(HeMacCaps::BSR));
    assert!(cap.contains(HeMacCaps::BCAST_TWT));
    assert!(cap.contains(HeMacCaps::OMI_CONTROL));
    assert!(cap.contains(HeMacCaps::OM_CTRL_UL_MU_DATA_DIS_RX));
    assert_eq!(as_int(mac.get("max_ampdu_len_exp").unwrap()), 2);
    assert!(!cap.render().contains("+0x"));
    assert_eq!(as_int(phy.get("channel_width_set").unwrap()), 0x11);
    assert_eq!(as_int(phy.get("beamformee_max_sts_under_80mhz").unwrap()), 3);
    assert_eq!(as_int(phy.get("max_nc").unwrap()), 3);
    assert_eq!(as_int(phy.get("nominal_packet_padding").unwrap()), 3);
    let pcap = match phy.get("cap").unwrap() {
        Value::FlagHePhy(c) => c.clone(),
        _ => panic!("phy cap"),
    };
    assert!(pcap.contains(HePhyCaps::SU_BEAMFORMER));
    assert!(pcap.contains(HePhyCaps::PPE_THRESHOLD_PRESENT));
    let rest_hex: Vec<u8> = vec![0xaa, 0xff, 0xaa, 0xff, 0x1b, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71];
    assert_eq!(as_bytes(d.get("rest").unwrap()), rest_hex.as_slice());
}

#[test]
fn heop_decode_from_real_capture() {
    let mut ext = vec![0x24];
    ext.extend_from_slice(HE_OP_BODY);
    let raw = beacon(&ie(255, &ext));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ext(ExtIE::HeOp)));
    let params = as_dict(d.get("params").unwrap());
    assert_eq!(as_int(params.get("default_pe_duration").unwrap()), 4);
    assert_eq!(as_int(params.get("txop_dur_rts_threshold").unwrap()), 1023);
    match params.get("cap").unwrap() {
        Value::FlagHeOp(c) => assert_eq!(*c, HeOpCaps::empty()),
        _ => panic!("params cap"),
    }
    let color = as_dict(d.get("color").unwrap());
    assert_eq!(as_int(color.get("bss_color").unwrap()), 40);
    match color.get("cap").unwrap() {
        Value::FlagHeColor(c) => assert_eq!(*c, HeColorCaps::empty()),
        _ => panic!("color cap"),
    }
    assert_eq!(as_bytes(d.get("rest").unwrap()), &[0xfc, 0xff]);
}

#[test]
fn htcaps_decode_flag_and_rest() {
    let raw = beacon(&ie(45, &[0xe3, 0x00, 0xaa, 0xbb]));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::HtCaps)));
    let cap = match d.get("cap").unwrap() {
        Value::FlagHt(c) => c.clone(),
        _ => panic!("cap"),
    };
    let expected = HtCaps::from_u128(HtCaps::LDPC)
        | HtCaps::from_u128(HtCaps::CH_WIDTH_40)
        | HtCaps::from_u128(HtCaps::SGI_20)
        | HtCaps::from_u128(HtCaps::SGI_40)
        | HtCaps::from_u128(HtCaps::TX_STBC);
    assert_eq!(cap, expected);
    assert!(cap.contains(HtCaps::SGI_40));
    assert_eq!(as_int(d.get("sm_power_save").unwrap()), 0);
    assert_eq!(as_int(d.get("rx_stbc").unwrap()), 0);
    assert_eq!(as_bytes(d.get("rest").unwrap()), &[0xaa, 0xbb]);
}

#[test]
fn htcaps_wide_fields_decode_as_ints() {
    let raw = beacon(&ie(45, &[0x0c, 0x03]));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::HtCaps)));
    match d.get("cap").unwrap() {
        Value::FlagHt(c) => assert_eq!(*c, HtCaps::from_u128(0)),
        _ => panic!("cap"),
    }
    assert_eq!(as_int(d.get("sm_power_save").unwrap()), 3);
    assert_eq!(as_int(d.get("rx_stbc").unwrap()), 3);
}

#[test]
fn htcaps_reserved_bit_named_not_hex() {
    let raw = beacon(&ie(45, &[0x00, 0x20]));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::HtCaps)));
    let cap = match d.get("cap").unwrap() {
        Value::FlagHt(c) => c.clone(),
        _ => panic!("cap"),
    };
    assert!(cap.contains(HtCaps::RESERVED_13));
    assert_eq!(cap.render(), "RESERVED_13");
}

#[test]
fn htcaps_diff_catches_wide_field_change() {
    let a = frame_of(&beacon(&ie(45, &[0x01, 0x00])));
    let b = frame_of(&beacon(&ie(45, &[0x09, 0x00])));
    let d = a.diff(&b);
    let changed: Vec<IeKey> = d.changed.iter().map(|(k, _, _)| *k).collect();
    assert_eq!(changed, vec![IeKey::Ie(IE::HtCaps)]);
}

#[test]
fn vhtcaps_decode_flag_and_rest() {
    let mcs: Vec<u8> = (0..8).collect();
    let mut body = vec![0xe0, 0x00, 0x00, 0x00];
    body.extend_from_slice(&mcs);
    let raw = beacon(&ie(191, &body));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::VhtCaps)));
    let cap = match d.get("cap").unwrap() {
        Value::FlagVht(c) => c.clone(),
        _ => panic!("cap"),
    };
    let expected = VhtCaps::from_u128(VhtCaps::SGI_80)
        | VhtCaps::from_u128(VhtCaps::SGI_160)
        | VhtCaps::from_u128(VhtCaps::TX_STBC);
    assert_eq!(cap, expected);
    assert_eq!(as_bytes(d.get("rest").unwrap()), mcs.as_slice());
}

#[test]
fn vhtcaps_wide_fields_from_real_capture() {
    let mut body = VHT_WORD.to_vec();
    body.extend_from_slice(&[0u8; 8]);
    let raw = beacon(&ie(191, &body));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::VhtCaps)));
    let cap = match d.get("cap").unwrap() {
        Value::FlagVht(c) => c.clone(),
        _ => panic!("cap"),
    };
    let expected = VhtCaps::from_u128(VhtCaps::RXLDPC)
        | VhtCaps::from_u128(VhtCaps::SGI_80)
        | VhtCaps::from_u128(VhtCaps::TX_STBC)
        | VhtCaps::from_u128(VhtCaps::SU_BEAMFORMER)
        | VhtCaps::from_u128(VhtCaps::SU_BEAMFORMEE)
        | VhtCaps::from_u128(VhtCaps::HTC_VHT)
        | VhtCaps::from_u128(VhtCaps::RX_ANTENNA_PATTERN)
        | VhtCaps::from_u128(VhtCaps::TX_ANTENNA_PATTERN);
    assert_eq!(cap, expected);
    assert!(!cap.render().contains("+0x"));
    assert_eq!(as_int(d.get("max_mpdu").unwrap()), 2);
    assert_eq!(as_int(d.get("chan_width").unwrap()), 0);
    assert_eq!(as_int(d.get("rx_stbc").unwrap()), 1);
    assert_eq!(as_int(d.get("bf_sts").unwrap()), 3);
    assert_eq!(as_int(d.get("sounding_dims").unwrap()), 3);
    assert_eq!(as_int(d.get("max_ampdu_exp").unwrap()), 7);
    assert_eq!(as_int(d.get("link_adapt").unwrap()), 0);
    assert_eq!(as_int(d.get("ext_nss_bw").unwrap()), 0);
}

#[test]
fn flags_of_different_classes_never_equal() {
    assert_eq!(HtCaps::TX_STBC, 0x0080);
    assert_eq!(VhtCaps::TX_STBC, 0x0080);
    assert_ne!(
        Value::FlagHt(HtCaps::from_u128(HtCaps::TX_STBC)),
        Value::FlagVht(VhtCaps::from_u128(VhtCaps::TX_STBC))
    );
}

#[test]
fn extcaps_decode_named_bits() {
    let raw = beacon(&ie(127, &[0x00, 0x00, 0x08, 0x80]));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::ExtCaps)));
    let cap = match d.get("cap").unwrap() {
        Value::FlagExt(c) => c.clone(),
        _ => panic!("cap"),
    };
    let expected =
        ExtCaps::from_u128(ExtCaps::BSS_TRANSITION) | ExtCaps::from_u128(ExtCaps::INTERWORKING);
    assert_eq!(cap, expected);
    assert!(d.get("service_interval_granularity").is_none());
    assert!(d.get("max_msdus_in_amsdu").is_none());
}

#[test]
fn extcaps_diff_catches_named_bit_change() {
    let a = frame_of(&beacon(&ie(127, &[0x00, 0x00, 0x08, 0x80])));
    let b = frame_of(&beacon(&ie(127, &[0x00, 0x00, 0x08, 0xc0])));
    let d = a.diff(&b);
    let changed: Vec<IeKey> = d.changed.iter().map(|(k, _, _)| *k).collect();
    assert_eq!(changed, vec![IeKey::Ie(IE::ExtCaps)]);
}

#[test]
fn extcaps_reserved_bit_named() {
    let raw = beacon(&ie(127, &[0x00, 0x00, 0x00, 0x00, 0x08]));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::ExtCaps)));
    let cap = match d.get("cap").unwrap() {
        Value::FlagExt(c) => c.clone(),
        _ => panic!("cap"),
    };
    assert!(cap.contains(ExtCaps::RESERVED_35));
}

#[test]
fn extcaps_wide_field_service_interval() {
    let val = (5u128 << 41).to_le_bytes();
    let raw = beacon(&ie(127, &val[..6]));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::ExtCaps)));
    assert_eq!(as_int(d.get("service_interval_granularity").unwrap()), 5);
    assert!(d.get("max_msdus_in_amsdu").is_none());
}

#[test]
fn extcaps_bit_past_map_kept_in_residual() {
    let mut body = vec![0u8; 11];
    body.push(0x01);
    let raw = beacon(&ie(127, &body));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::ExtCaps)));
    let cap = match d.get("cap").unwrap() {
        Value::FlagExt(c) => c.clone(),
        _ => panic!("cap"),
    };
    assert_eq!(cap.bits().as_u128(), 1u128 << 88);
    assert_eq!(cap.render(), format!("0x{:x}", 1u128 << 88));
}

fn edca_rec(aifsn: u64, acm: bool, aci: u64, ecwmin: u64, ecwmax: u64, txop: u64) -> Dict {
    let mut d = Dict::new();
    d.insert("aifsn", Value::Int(aifsn));
    d.insert("acm", Value::Bool(acm));
    d.insert("aci", Value::Int(aci));
    d.insert("ecwmin", Value::Int(ecwmin));
    d.insert("ecwmax", Value::Int(ecwmax));
    d.insert("txop", Value::Int(txop));
    d
}

#[test]
fn vendor_wmm_type_label_and_edca() {
    let mut tail = vec![0x01, 0x01, 0x00, 0x00];
    tail.extend_from_slice(&[0x03, 0xa4, 0x00, 0x00]);
    tail.extend_from_slice(&[0x27, 0xa5, 0x00, 0x00]);
    tail.extend_from_slice(&[0x42, 0x43, 0x5e, 0x00]);
    tail.extend_from_slice(&[0x62, 0x32, 0x2f, 0x00]);
    let mut v221 = vec![0x00, 0x50, 0xf2, 0x02];
    v221.extend_from_slice(&tail);
    let raw = beacon(&ie(221, &v221));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::Vendor)));
    assert_eq!(as_int(d.get("type").unwrap()), 2);
    assert_eq!(as_str(d.get("type_name").unwrap()), "WMM");
    let w = as_dict(d.get("wmm").unwrap());
    let edca = match w.get("edca").unwrap() {
        Value::List(l) => l,
        _ => panic!("edca"),
    };
    let want0 = Value::Dict(edca_rec(3, false, 0, 4, 10, 0));
    assert_eq!(edca[0], want0);
    let acis: Vec<u64> = edca.iter().map(|x| as_int(as_dict(x).get("aci").unwrap())).collect();
    assert_eq!(acis, vec![0, 1, 2, 3]);
    assert_eq!(as_int(as_dict(&edca[2]).get("txop").unwrap()), 0x5e);
    assert!(d.get("data").is_none());
}

#[test]
fn vendor_wmm_info_element_stays_raw() {
    let tail: &[u8] = &[0x00, 0x01, 0x00];
    let mut v221 = vec![0x00, 0x50, 0xf2, 0x02];
    v221.extend_from_slice(tail);
    let raw = beacon(&ie(221, &v221));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::Vendor)));
    assert_eq!(as_str(d.get("type_name").unwrap()), "WMM");
    assert_eq!(as_bytes(d.get("data").unwrap()), tail);
    assert!(d.get("wmm").is_none());
}

#[test]
fn vendor_unknown_type_keeps_raw_data() {
    let v221: &[u8] = &[0x00, 0x10, 0x18, 0x02, 0xde, 0xad];
    let raw = beacon(&ie(221, v221));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::Vendor)));
    assert!(d.get("type_name").is_none());
    assert_eq!(as_bytes(d.get("data").unwrap()), &[0xde, 0xad]);
}

#[test]
fn vendor_wpa_decodes_ciphers_under_msft_oui() {
    let mut v221 = vec![0x00, 0x50, 0xf2, 0x01];
    v221.extend_from_slice(WPA_TAIL);
    let raw = beacon(&ie(221, &v221));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::Vendor)));
    assert_eq!(as_str(d.get("type_name").unwrap()), "WPA");
    let w = as_dict(d.get("wpa").unwrap());
    match w.get("group").unwrap() {
        Value::Suite(Suite::Cipher(c)) => assert_eq!(*c, Cipher::Tkip),
        _ => panic!("group"),
    }
    match w.get("pair").unwrap() {
        Value::List(l) => match &l[0] {
            Value::Suite(Suite::Cipher(c)) => assert_eq!(*c, Cipher::Tkip),
            _ => panic!("pair"),
        },
        _ => panic!("pair list"),
    }
    match w.get("akm").unwrap() {
        Value::List(l) => match &l[0] {
            Value::Suite(Suite::Akm(a)) => assert_eq!(*a, Akm::Psk),
            _ => panic!("akm"),
        },
        _ => panic!("akm list"),
    }
    assert!(d.get("data").is_none());
}

#[test]
fn vendor_hs20_indication_decodes_config() {
    let tail: &[u8] = &[0x14, 0x34, 0x12];
    let mut v221 = vec![0x50, 0x6f, 0x9a, 0x10];
    v221.extend_from_slice(tail);
    let raw = beacon(&ie(221, &v221));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::Vendor)));
    assert_eq!(as_str(d.get("type_name").unwrap()), "HS20");
    let h = as_dict(d.get("hs20").unwrap());
    assert_eq!(as_int(h.get("release").unwrap()), 1);
    match h.get("dgaf_disabled").unwrap() {
        Value::Bool(b) => assert!(!b),
        _ => panic!("dgaf"),
    }
    assert_eq!(as_int(h.get("anqp_domain_id").unwrap()), 0x1234);
    assert!(d.get("data").is_none());
}

#[test]
fn vendor_mbo_attributes_decode() {
    let tail: &[u8] = &[4, 1, 3, 5, 1, 255, 1, 1, 0x40];
    let mut v221 = vec![0x50, 0x6f, 0x9a, 0x16];
    v221.extend_from_slice(tail);
    let raw = beacon(&ie(221, &v221));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::Vendor)));
    assert_eq!(as_str(d.get("type_name").unwrap()), "MBO");
    let m = as_dict(d.get("mbo").unwrap());
    match m.get("ap_cell_aware").unwrap() {
        Value::Bool(b) => assert!(*b),
        _ => panic!("cell aware"),
    }
    assert_eq!(as_int(m.get("assoc_disallowed").unwrap()), 3);
    assert_eq!(as_int(m.get("cell_pref").unwrap()), 255);
}

#[test]
fn vendor_p2p_device_info_and_capability() {
    let mut info = vec![0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    info.extend_from_slice(&[0x01, 0x08]);
    info.extend_from_slice(&[0x00, 0x0a, 0x00, 0x50, 0xf2, 0x04, 0x00, 0x05]);
    info.push(0x00);
    info.extend_from_slice(&[0x10, 0x11, 0x00, 0x04]);
    info.extend_from_slice(b"Pix1");
    let cap: &[u8] = &[0x25, 0x03];
    let mut tail = vec![0x02];
    tail.extend_from_slice(&(cap.len() as u16).to_le_bytes());
    tail.extend_from_slice(cap);
    tail.push(0x0d);
    tail.extend_from_slice(&(info.len() as u16).to_le_bytes());
    tail.extend_from_slice(&info);
    let mut v221 = vec![0x50, 0x6f, 0x9a, 0x09];
    v221.extend_from_slice(&tail);
    let raw = beacon(&ie(221, &v221));
    let f = frame_of(&raw);
    let d = as_dict(ie_value(&f, IeKey::Ie(IE::Vendor)));
    assert_eq!(as_str(d.get("type_name").unwrap()), "P2P");
    let p = as_dict(d.get("p2p").unwrap());
    let capd = as_dict(p.get("capability").unwrap());
    assert_eq!(as_int(capd.get("device").unwrap()), 0x25);
    assert_eq!(as_int(capd.get("group").unwrap()), 0x03);
    let di = as_dict(p.get("device_info").unwrap());
    assert_eq!(as_str(di.get("addr").unwrap()), "02:aa:bb:cc:dd:ee");
    assert_eq!(as_bytes(di.get("name").unwrap()), b"Pix1");
    let pdt = as_dict(di.get("primary_dev_type").unwrap());
    assert_eq!(as_int(pdt.get("category").unwrap()), 10);
    assert_eq!(as_int(pdt.get("sub_category").unwrap()), 5);
    assert_eq!(as_int(di.get("config_methods").unwrap()), 0x0108);
}

#[test]
fn fmt_renders_flag() {
    let a = HtCaps::from_u128(HtCaps::LDPC) | HtCaps::from_u128(HtCaps::SGI_40);
    assert_eq!(a.render(), "LDPC|SGI_40");
    let b = HtCaps::from_u128(0x0009);
    assert_eq!(b.render(), "LDPC+0x8");
    let c = HtCaps::from_u128(0x0008);
    assert_eq!(c.render(), "0x8");
    let d = HtCaps::from_u128(0x0000);
    assert_eq!(d.render(), "0");
    let mut dd = Dict::new();
    dd.insert(
        "cap",
        Value::FlagHt(HtCaps::from_u128(HtCaps::LDPC) | HtCaps::from_u128(HtCaps::TX_STBC)),
    );
    dd.insert("rest", Value::Bytes(vec![0xaa]));
    assert_eq!(fmt_value(&Value::Dict(dd)), "{cap=LDPC|TX_STBC,rest=aa}");
}

#[test]
fn diff_added_removed_changed() {
    let a = frame_of(&beacon(&[ie(0, b"net"), ie(1, &[0x82])].concat()));
    let b = frame_of(&beacon(&[ie(0, b"NEW"), ie(48, RSN_PSK)].concat()));
    let d = a.diff(&b);
    let added: Vec<IeKey> = d.added.iter().map(|(k, _)| *k).collect();
    let removed: Vec<IeKey> = d.removed.iter().map(|(k, _)| *k).collect();
    let changed: Vec<IeKey> = d.changed.iter().map(|(k, _, _)| *k).collect();
    assert_eq!(added, vec![IeKey::Ie(IE::Rsn)]);
    assert_eq!(removed, vec![IeKey::Ie(IE::SuppRates)]);
    assert_eq!(changed, vec![IeKey::Ie(IE::Ssid)]);
    let (_, old, new) = &d.changed[0];
    assert_eq!(as_bytes(old), b"net");
    assert_eq!(as_bytes(new), b"NEW");
}

#[test]
fn diff_identical_is_empty() {
    let a = frame_of(&beacon(&ie(0, b"net")));
    let b = frame_of(&beacon(&ie(0, b"net")));
    let d = a.diff(&b);
    assert!(d.added.is_empty() && d.removed.is_empty() && d.changed.is_empty());
}

#[test]
fn diff_deep_change_detected() {
    let a = frame_of(&beacon(&ie(48, RSN_PSK)));
    let b = frame_of(&beacon(&ie(48, RSN_SAE)));
    let d = a.diff(&b);
    let changed: Vec<IeKey> = d.changed.iter().map(|(k, _, _)| *k).collect();
    assert_eq!(changed, vec![IeKey::Ie(IE::Rsn)]);
}

#[test]
fn diff_distinguishes_bytes_that_share_a_hex_spelling() {
    let a = frame_of(&beacon(&ie(0, b"face")));
    let b = frame_of(&beacon(&ie(0, &[0xfa, 0xce])));
    let d = a.diff(&b);
    let changed: Vec<IeKey> = d.changed.iter().map(|(k, _, _)| *k).collect();
    assert_eq!(changed, vec![IeKey::Ie(IE::Ssid)]);
}

#[test]
fn fmt_recurses_any_depth() {
    let l = Value::List(vec![
        Value::Suite(Suite::Cipher(Cipher::Ccmp)),
        Value::Suite(Suite::Akm(Akm::Psk)),
    ]);
    assert_eq!(fmt_value(&l), "[CCMP,PSK]");
    assert_eq!(fmt_value(&Value::Bytes(b"net".to_vec())), "'net'");
    assert_eq!(fmt_value(&Value::Bytes(vec![0x01, 0x00, 0x00, 0x00])), "01+6z");
    let mut inner = Dict::new();
    inner.insert("b", Value::Suite(Suite::Cipher(Cipher::Ccmp)));
    let mut outer = Dict::new();
    outer.insert("a", Value::List(vec![Value::Int(1), Value::Dict(inner)]));
    assert_eq!(fmt_value(&Value::Dict(outer)), "{a=[1,{b=CCMP}]}");
}

#[test]
fn render_line() {
    let raw = beacon(&[ie(0, b"net"), ie(1, &[0x82, 0x84])].concat());
    let f = frame_of(&raw);
    assert_eq!(
        render(&f).unwrap(),
        "02:00:00:00:00:01->ff:ff:ff:ff:ff:ff [beacon] SSID='net',SuppRates=[1b,2b]"
    );
}

#[test]
fn render_none_when_no_allowlisted_ies() {
    let raw = beacon(&ie(3, &[0x06]));
    let f = frame_of(&raw);
    assert!(render(&f).is_none());
}
