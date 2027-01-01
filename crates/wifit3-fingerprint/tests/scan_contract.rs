//! Contract tests beyond the mirrored `test_scan.py` cases.

use std::collections::BTreeMap;
use std::time::Duration;

use wifit3_fingerprint::frame::{Frame, IE, IeKey};
use wifit3_fingerprint::scan::{
    DEFAULT_TIMEOUT, DEFAULT_TRIES, Tracker, WscRxTx, format_record, format_wps_m1, harvest_m1,
    ssid_for, wsc_val,
};
use wifit3_protocol::wsc::{
    ATTR_CONFIG_METHODS, ATTR_DEV_NAME, ATTR_MANUFACTURER, ATTR_MODEL_NAME, ATTR_MODEL_NUMBER,
    ATTR_MSG_TYPE, ATTR_OS_VERSION, ATTR_PRIMARY_DEV_TYPE, ATTR_RF_BANDS, ATTR_SERIAL_NUMBER,
    ATTR_SSID, ATTR_UUID_E, ATTR_VERSION, ATTR_WPS_STATE, DOT1X_TYPE_EAP_PACKET, DOT1X_VERSION,
    EAP_REQUEST, EAP_TYPE_IDENTITY, REGISTRAR_IDENTITY, WPS_M1, WSC_MSG, build_data_frame,
    eap_wsc_response, tlv, tlv_u8,
};

const SRC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
const BSSID: &[u8] = &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
const OUR_MAC: &[u8] = &[0x02, 0, 0, 0, 0, 1];

fn ie(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, value.len() as u8];
    out.extend_from_slice(value);
    out
}

fn beacon(ies: &[u8], src: [u8; 6]) -> Vec<u8> {
    let mut raw = vec![0x80, 0x00, 0x00, 0x00];
    raw.extend_from_slice(&[0xff; 6]);
    raw.extend_from_slice(&src);
    raw.extend_from_slice(&[0x00; 6]);
    raw.extend_from_slice(&[0x00, 0x00]);
    raw.extend_from_slice(&[0x00; 12]);
    raw.extend_from_slice(ies);
    raw
}

fn frame(ies: &[Vec<u8>]) -> Frame {
    let mut body = Vec::new();
    for chunk in ies {
        body.extend_from_slice(chunk);
    }
    Frame::parse(&beacon(&body, SRC)).expect("valid beacon")
}

fn probe_resp(ies: &[Vec<u8>], src: [u8; 6]) -> Frame {
    let mut raw = vec![0x50, 0x00, 0x00, 0x00];
    raw.extend_from_slice(&[0xff; 6]);
    raw.extend_from_slice(&src);
    raw.extend_from_slice(&[0x00; 6]);
    raw.extend_from_slice(&[0x00, 0x00]);
    raw.extend_from_slice(&[0x00; 12]);
    for chunk in ies {
        raw.extend_from_slice(chunk);
    }
    Frame::parse(&raw).expect("valid probe response")
}

struct Scripted {
    frames: Vec<Vec<u8>>,
    sent: Vec<Vec<u8>>,
}

impl Scripted {
    fn new(frames: Vec<Vec<u8>>) -> Self {
        Scripted { frames, sent: Vec::new() }
    }
}

impl WscRxTx for Scripted {
    fn send_no_wait(&mut self, frame: &[u8]) {
        self.sent.push(frame.to_vec());
    }

    fn recv(&mut self, _timeout: Duration) -> Option<Vec<u8>> {
        if self.frames.is_empty() { None } else { Some(self.frames.remove(0)) }
    }
}

fn identity_request(eap_id: u8) -> Vec<u8> {
    let mut payload = vec![DOT1X_VERSION, DOT1X_TYPE_EAP_PACKET, 0x00, 0x05];
    payload.extend_from_slice(&[EAP_REQUEST, eap_id, 0x00, 0x05, EAP_TYPE_IDENTITY]);
    build_data_frame(BSSID, BSSID, OUR_MAC, &payload)
}

fn m1_frame() -> Vec<u8> {
    let mut attrs = tlv_u8(ATTR_MSG_TYPE, WPS_M1);
    attrs.extend_from_slice(&tlv(ATTR_MANUFACTURER, b"Acme"));
    build_data_frame(BSSID, BSSID, OUR_MAC, &eap_wsc_response(2, WSC_MSG, &attrs))
}

#[test]
fn python_defaults_are_exposed() {
    assert_eq!(DEFAULT_TRIES, 10);
    assert_eq!(DEFAULT_TIMEOUT, Duration::from_secs(3));
}

#[test]
fn mac_filter_lowercases_without_trimming() {
    let filter = "02:00:00:00:00:09".to_ascii_uppercase();
    let mut upper = Tracker::new(&filter);
    assert!(upper.observe(Some(&frame(&[ie(0, b"net")]))).is_none());
    let matching = Frame::parse(&beacon(&ie(0, b"net"), [0x02, 0, 0, 0, 0, 9])).unwrap();
    assert!(upper.observe(Some(&matching)).is_some());

    let mut whitespace = Tracker::new("   ");
    assert!(whitespace.observe(Some(&frame(&[ie(0, b"net")]))).is_none());
}

#[test]
fn new_record_exposes_empty_diff_views() {
    let mut t = Tracker::default();
    let rec = t.observe(Some(&frame(&[ie(0, b"net")]))).expect("new");
    assert!(rec.ies().is_some());
    assert!(rec.added().is_empty());
    assert!(rec.changed().is_empty());
    assert!(rec.added_value(IeKey::Ie(IE::Ssid)).is_none());
    assert!(rec.changed_values(IeKey::Ie(IE::Ssid)).is_none());
    assert_eq!(t.emitted(), 1);
}

#[test]
fn diff_views_follow_frame_order_and_keep_accumulated_state() {
    let mut t = Tracker::default();
    t.observe(Some(&frame(&[ie(0, b"net"), ie(1, &[0x82])])));
    assert!(t.observe(Some(&frame(&[ie(0, b"net"), ie(1, &[0x82])]))).is_none());
    assert_eq!(t.emitted(), 1);

    // Missing IE is not a removal and the stored value is kept.
    let mut rsn = vec![48];
    rsn.push(20);
    rsn.extend_from_slice(&[
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x02, 0x0c, 0x00,
    ]);
    let parsed = frame(&[ie(0, b"net"), rsn.clone()]);
    let expected_rsn = parsed.ies.get(IeKey::Ie(IE::Rsn)).expect("RSN decoded").clone();
    t.observe(Some(&parsed));
    let before = t.emitted();
    assert!(t.observe(Some(&frame(&[ie(0, b"net")]))).is_none());
    assert_eq!(t.emitted(), before);
    let stored_rsn =
        t.stored_ie("02:00:00:00:00:01", "beacon", IeKey::Ie(IE::Rsn)).expect("RSN kept");
    assert_eq!(stored_rsn, &expected_rsn);

    // Reappearance of the unchanged IE emits nothing.
    assert!(t.observe(Some(&frame(&[ie(0, b"net"), rsn]))).is_none());

    // Changed order follows the frame IE order, added holds only new keys.
    let rec = t
        .observe(Some(&frame(&[ie(0, b"NEW"), ie(1, &[0x84]), ie(221, &[0x00, 0x0f, 0xac, 0x01])])))
        .expect("diff");
    let changed_keys: Vec<IeKey> = rec.changed().iter().map(|(k, _, _)| *k).collect();
    assert_eq!(changed_keys, vec![IeKey::Ie(IE::Ssid), IeKey::Ie(IE::SuppRates)]);
    let added_keys: Vec<IeKey> = rec.added().iter().map(|(k, _)| *k).collect();
    assert_eq!(added_keys, vec![IeKey::Ie(IE::Vendor)]);
    let out = format_record(&rec);
    let added_pos = out.find("    + Vendor=").expect("added line");
    let changed_pos = out.find("    * SSID:").expect("changed line");
    assert!(added_pos < changed_pos);
}

#[test]
fn wsc_val_printable_and_hex_rendering() {
    assert_eq!(wsc_val(b""), "");
    assert_eq!(wsc_val(b" ~"), " ~");
    assert_eq!(wsc_val(&[0x1f]), "1f");
    assert_eq!(wsc_val(&[0x7f, 0x00, 0xff]), "7f00ff");
}

#[test]
fn format_wps_m1_keeps_python_field_order_and_filters_unknowns() {
    let mut attrs = BTreeMap::new();
    attrs.insert(ATTR_MANUFACTURER, b"A".to_vec());
    attrs.insert(ATTR_MODEL_NAME, b"B".to_vec());
    attrs.insert(ATTR_MODEL_NUMBER, b"C".to_vec());
    attrs.insert(ATTR_DEV_NAME, b"D".to_vec());
    attrs.insert(ATTR_SERIAL_NUMBER, b"E".to_vec());
    attrs.insert(ATTR_UUID_E, b"F".to_vec());
    attrs.insert(ATTR_PRIMARY_DEV_TYPE, b"G".to_vec());
    attrs.insert(ATTR_OS_VERSION, b"H".to_vec());
    attrs.insert(ATTR_RF_BANDS, b"I".to_vec());
    attrs.insert(ATTR_CONFIG_METHODS, b"J".to_vec());
    attrs.insert(ATTR_WPS_STATE, b"K".to_vec());
    attrs.insert(ATTR_VERSION, b"L".to_vec());
    attrs.insert(ATTR_SSID, b"ignored".to_vec());
    let line = format_wps_m1("aa:bb:cc:dd:ee:ff", &attrs);
    assert_eq!(
        line,
        "WPS-M1 aa:bb:cc:dd:ee:ff mfr=A, model=B, model_no=C, name=D, serial=E, uuid=F, \
         dev_type=G, os_version=H, rf_bands=I, config_methods=J, wps_state=K, version=L"
    );
    assert_eq!(format_wps_m1("aa:bb:cc:dd:ee:ff", &BTreeMap::new()), "WPS-M1 aa:bb:cc:dd:ee:ff ");
}

#[test]
fn harvest_resends_last_frame_after_identity_response() {
    // One identity request, then silence for the remaining tries.
    let mut transport = Scripted::new(vec![identity_request(7)]);
    let none = harvest_m1(&mut transport, BSSID, OUR_MAC, 3, Duration::from_millis(10));
    assert!(none.is_none());
    // Start + identity response + 2 retries of the last (response) frame.
    assert_eq!(transport.sent.len(), 4);
    assert!(transport.sent[1].ends_with(REGISTRAR_IDENTITY));
    assert_eq!(transport.sent[1], transport.sent[2]);
    assert_eq!(transport.sent[1], transport.sent[3]);
}

#[test]
fn harvest_resends_on_silent_recv_and_ignores_other_frames() {
    let mut transport = Scripted::new(vec![vec![0u8; 30], m1_frame()]);
    let attrs = harvest_m1(&mut transport, BSSID, OUR_MAC, 2, Duration::from_millis(10))
        .expect("M1 after other frame");
    assert_eq!(attrs.get(&ATTR_MANUFACTURER).map(Vec::as_slice), Some(&b"Acme"[..]));
    assert_eq!(transport.sent.len(), 1);

    let mut silent = Scripted::new(Vec::new());
    assert!(harvest_m1(&mut silent, BSSID, OUR_MAC, 3, Duration::from_millis(10)).is_none());
    assert_eq!(silent.sent.len(), 4);
    assert!(silent.sent.iter().all(|f| *f == silent.sent[0]));

    let mut zero = Scripted::new(Vec::new());
    assert!(harvest_m1(&mut zero, BSSID, OUR_MAC, 0, Duration::from_millis(10)).is_none());
    assert_eq!(zero.sent.len(), 1);
}

#[test]
fn ssid_for_prefers_beacon_and_skips_empty_values() {
    let src = [0x02, 0, 0, 0, 0, 1];
    let mut t = Tracker::default();
    t.observe(Some(&frame(&[ie(0, b"")])));
    let probe = probe_resp(&[ie(0, b"ProbeNet")], src);
    assert_eq!(probe.name, "probe_resp");
    t.observe(Some(&probe));
    assert_eq!(ssid_for(&t, "02:00:00:00:00:01"), "ProbeNet");

    t.observe(Some(&frame(&[ie(0, b"BeaconNet")])));
    assert_eq!(ssid_for(&t, "02:00:00:00:00:01"), "BeaconNet");
}
