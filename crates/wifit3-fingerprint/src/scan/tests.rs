//! Mirrored tests for `scripts/id/test_scan.py` (20/20 live cases, name-exact
//! with the `test_` prefix stripped) plus typed helpers.

use std::collections::BTreeMap;
use std::time::Duration;

use wifit3_protocol::wsc::{
    ATTR_DEV_NAME, ATTR_MANUFACTURER, ATTR_MODEL_NAME, ATTR_MSG_TYPE, ATTR_UUID_E,
    DOT1X_TYPE_EAP_PACKET, DOT1X_VERSION, EAP_REQUEST, EAP_TYPE_IDENTITY, WPS_M1, WSC_MSG,
    build_data_frame, eap_wsc_response, tlv, tlv_u8,
};

use super::{
    DEFAULT_TRIES, Record, Tracker, WscRxTx, format_record, format_wps_m1, harvest_m1, ssid_for,
};
use crate::frame::{Frame, IE, IeKey, Value};

const DEFAULT_SRC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const RSN_PSK: [u8; 20] = [
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
    0xac, 0x02, 0x0c, 0x00,
];
const BSSID: &[u8] = &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
const OUR_MAC: &[u8] = &[0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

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

fn frame_from(ies: &[Vec<u8>], src: [u8; 6]) -> Frame {
    let mut body = Vec::new();
    for chunk in ies {
        body.extend_from_slice(chunk);
    }
    Frame::parse(&beacon(&body, src)).expect("valid beacon frame")
}

fn frame(ies: &[Vec<u8>]) -> Frame {
    frame_from(ies, DEFAULT_SRC)
}

fn as_bytes(value: &Value) -> &[u8] {
    match value {
        Value::Bytes(bytes) => bytes,
        other => panic!("expected bytes, got {other:?}"),
    }
}

fn changed_values(rec: &Record, key: IeKey) -> Option<(&Value, &Value)> {
    rec.changed_values(key)
}

struct FakeTransport {
    frames: Vec<Vec<u8>>,
    sent: Vec<Vec<u8>>,
}

impl FakeTransport {
    fn new(frames: Vec<Vec<u8>>) -> Self {
        FakeTransport { frames, sent: Vec::new() }
    }
}

impl WscRxTx for FakeTransport {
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

fn m1_frame(eap_id: u8) -> Vec<u8> {
    let mut attrs = tlv_u8(ATTR_MSG_TYPE, WPS_M1);
    attrs.extend_from_slice(&tlv(ATTR_MANUFACTURER, b"Acme"));
    attrs.extend_from_slice(&tlv(ATTR_MODEL_NAME, b"Router9000"));
    attrs.extend_from_slice(&tlv(ATTR_DEV_NAME, b"AP-Lobby"));
    build_data_frame(BSSID, BSSID, OUR_MAC, &eap_wsc_response(eap_id, WSC_MSG, &attrs))
}

#[test]
fn first_sight_emits_full_record() {
    let mut t = Tracker::default();
    let rec = t.observe(Some(&frame(&[ie(0, b"net"), ie(1, &[0x82])])));
    let rec = rec.expect("first sight emits");
    assert_eq!(rec.kind(), "new");
    assert_eq!(rec.src(), "02:00:00:00:00:01");
    assert_eq!(rec.name(), "beacon");
    let ies = rec.ies().expect("new record carries the full IE map");
    assert_eq!(ies.len(), 2);
    assert!(ies.contains(IeKey::Ie(IE::Ssid)));
    assert!(ies.contains(IeKey::Ie(IE::SuppRates)));
}

#[test]
fn identical_second_frame_emits_nothing() {
    let mut t = Tracker::default();
    assert!(t.observe(Some(&frame(&[ie(0, b"net")]))).is_some());
    assert!(t.observe(Some(&frame(&[ie(0, b"net")]))).is_none());
}

#[test]
fn changed_ie_emits_diff_naming_that_ie() {
    let mut t = Tracker::default();
    t.observe(Some(&frame(&[ie(0, b"net")])));
    let rec = t.observe(Some(&frame(&[ie(0, b"NEW")]))).expect("rename emits");
    assert_eq!(rec.kind(), "diff");
    assert_eq!(rec.changed().len(), 1);
    assert_eq!(rec.changed()[0].0, IeKey::Ie(IE::Ssid));
    assert!(rec.added().is_empty());
    let (old, new) = changed_values(&rec, IeKey::Ie(IE::Ssid)).expect("SSID changed");
    assert_eq!(as_bytes(old), b"net");
    assert_eq!(as_bytes(new), b"NEW");
}

#[test]
fn added_ie_emits_under_added() {
    let mut t = Tracker::default();
    t.observe(Some(&frame(&[ie(0, b"net")])));
    let rec = t.observe(Some(&frame(&[ie(0, b"net"), ie(48, &RSN_PSK)]))).expect("RSN added");
    assert_eq!(rec.kind(), "diff");
    assert_eq!(rec.added().len(), 1);
    assert_eq!(rec.added()[0].0, IeKey::Ie(IE::Rsn));
    assert!(rec.changed().is_empty());
    assert!(matches!(rec.added_value(IeKey::Ie(IE::Rsn)), Some(Value::Dict(_))));
}

#[test]
fn missing_ie_is_not_a_removal() {
    let mut t = Tracker::default();
    t.observe(Some(&frame(&[ie(0, b"net"), ie(48, &RSN_PSK)])));
    // A frame carrying only SSID (RSN absent) is unchanged: accumulated state keeps RSN.
    assert!(t.observe(Some(&frame(&[ie(0, b"net")]))).is_none());
}

#[test]
fn different_sources_tracked_independently() {
    let mut t = Tracker::default();
    let a = t
        .observe(Some(&frame_from(&[ie(0, b"net")], [0x02, 0, 0, 0, 0, 1])))
        .expect("source A new");
    let b = t
        .observe(Some(&frame_from(&[ie(0, b"net")], [0x02, 0, 0, 0, 0, 2])))
        .expect("source B new");
    assert_eq!(a.kind(), "new");
    assert_eq!(b.kind(), "new");
    assert_eq!(t.devices(), 2);
}

#[test]
fn different_frame_names_tracked_independently() {
    let mut t = Tracker::default();
    let mut probe_raw = vec![0x40, 0x00, 0x00, 0x00];
    probe_raw.extend_from_slice(&[0xff; 6]);
    probe_raw.extend_from_slice(&DEFAULT_SRC);
    probe_raw.extend_from_slice(&[0x00; 6]);
    probe_raw.extend_from_slice(&[0x00, 0x00]);
    probe_raw.extend_from_slice(&ie(0, b"net"));
    let probe = Frame::parse(&probe_raw).expect("probe parses");
    assert_eq!(probe.name, "probe_req");
    assert_eq!(t.observe(Some(&frame(&[ie(0, b"net")]))).expect("beacon new").name(), "beacon");
    assert_eq!(t.observe(Some(&probe)).expect("probe new").kind(), "new");
}

#[test]
fn empty_ies_frame_ignored() {
    let mut t = Tracker::default();
    assert!(t.observe(Some(&frame(&[]))).is_none());
    assert!(t.observe(None).is_none());
}

#[test]
fn mac_filter_screens_out_other_sources() {
    let mut t = Tracker::new("02:00:00:00:00:09");
    assert!(t.observe(Some(&frame(&[ie(0, b"net")]))).is_none());
    let matching = frame_from(&[ie(0, b"net")], [0x02, 0, 0, 0, 0, 9]);
    assert!(t.observe(Some(&matching)).is_some());
}

#[test]
fn ssid_going_blank_is_ignored_and_name_kept() {
    let mut t = Tracker::default();
    assert!(t.observe(Some(&frame(&[ie(0, b"Rai5")]))).is_some());
    assert!(t.observe(Some(&frame(&[ie(0, b"")]))).is_none());
    let stored =
        t.stored_ie("02:00:00:00:00:01", "beacon", IeKey::Ie(IE::Ssid)).expect("SSID stored");
    assert_eq!(as_bytes(stored), b"Rai5");
}

#[test]
fn ssid_reappears_after_blank_flap_still_deduped() {
    let mut t = Tracker::default();
    t.observe(Some(&frame(&[ie(0, b"Rai5")])));
    t.observe(Some(&frame(&[ie(0, b"")])));
    assert!(t.observe(Some(&frame(&[ie(0, b"Rai5")]))).is_none());
}

#[test]
fn ssid_rename_still_emits_a_diff() {
    let mut t = Tracker::default();
    t.observe(Some(&frame(&[ie(0, b"Rai5")])));
    let rec = t.observe(Some(&frame(&[ie(0, b"Other")]))).expect("rename emits");
    assert_eq!(rec.kind(), "diff");
    assert_eq!(rec.changed().len(), 1);
    assert_eq!(rec.changed()[0].0, IeKey::Ie(IE::Ssid));
    let (old, new) = changed_values(&rec, IeKey::Ie(IE::Ssid)).expect("SSID changed");
    assert_eq!(as_bytes(old), b"Rai5");
    assert_eq!(as_bytes(new), b"Other");
}

#[test]
fn blank_then_named_is_a_real_change() {
    let mut t = Tracker::default();
    let first = t.observe(Some(&frame(&[ie(0, b"")]))).expect("blank first sight");
    assert_eq!(first.kind(), "new");
    let rec = t.observe(Some(&frame(&[ie(0, b"Named")]))).expect("named emits");
    assert_eq!(rec.kind(), "diff");
    let (old, new) = changed_values(&rec, IeKey::Ie(IE::Ssid)).expect("SSID changed");
    assert_eq!(as_bytes(old), b"");
    assert_eq!(as_bytes(new), b"Named");
}

#[test]
fn blank_ssid_dropped_but_simultaneous_change_kept() {
    let mut t = Tracker::default();
    t.observe(Some(&frame(&[ie(0, b"Rai5"), ie(1, &[0x82])])));
    let rec = t.observe(Some(&frame(&[ie(0, b""), ie(1, &[0x84])]))).expect("rate change emits");
    assert_eq!(rec.kind(), "diff");
    assert_eq!(rec.changed().len(), 1);
    assert_eq!(rec.changed()[0].0, IeKey::Ie(IE::SuppRates));
    let stored =
        t.stored_ie("02:00:00:00:00:01", "beacon", IeKey::Ie(IE::Ssid)).expect("SSID stored");
    assert_eq!(as_bytes(stored), b"Rai5");
}

#[test]
fn format_record_new() {
    let mut t = Tracker::default();
    let rec = t.observe(Some(&frame(&[ie(0, b"net")]))).expect("new record");
    let out = format_record(&rec);
    assert_eq!(out.lines().next(), Some("NEW 02:00:00:00:00:01 [beacon]"));
    assert!(out.contains("    SSID='net'"));
}

#[test]
fn format_record_diff() {
    let mut t = Tracker::default();
    t.observe(Some(&frame(&[ie(0, b"net")])));
    let rec = t.observe(Some(&frame(&[ie(0, b"NEW"), ie(48, &RSN_PSK)]))).expect("diff record");
    let out = format_record(&rec);
    assert_eq!(out.lines().next(), Some("~ 02:00:00:00:00:01 [beacon]"));
    assert!(out.contains("    + RSN="));
    assert!(out.contains("    * SSID: 'net' -> 'NEW'"));
}

#[test]
fn harvest_m1_answers_identity_and_returns_attrs() {
    let mut t = FakeTransport::new(vec![identity_request(1), m1_frame(2)]);
    let attrs = harvest_m1(&mut t, BSSID, OUR_MAC, DEFAULT_TRIES, Duration::from_millis(10))
        .expect("M1 returned");
    assert_eq!(attrs.get(&ATTR_MANUFACTURER).map(Vec::as_slice), Some(&b"Acme"[..]));
    assert_eq!(attrs.get(&ATTR_DEV_NAME).map(Vec::as_slice), Some(&b"AP-Lobby"[..]));
    assert_eq!(t.sent.len(), 2); // EAPOL-Start, then the identity response
}

#[test]
fn harvest_m1_returns_none_on_silence() {
    let mut t = FakeTransport::new(Vec::new()); // AP never answers
    assert!(harvest_m1(&mut t, BSSID, OUR_MAC, 3, Duration::from_millis(10)).is_none());
}

#[test]
fn format_wps_m1_line() {
    let mut attrs = BTreeMap::new();
    attrs.insert(ATTR_MANUFACTURER, b"Acme".to_vec());
    attrs.insert(ATTR_MODEL_NAME, b"R9000".to_vec());
    attrs.insert(ATTR_UUID_E, vec![0x00, 0x11]);
    let line = format_wps_m1("aa:bb:cc:dd:ee:ff", &attrs);
    assert!(line.starts_with("WPS-M1 aa:bb:cc:dd:ee:ff "));
    assert!(line.contains("mfr=Acme") && line.contains("model=R9000"));
    assert!(line.contains("uuid=0011")); // non-printable value renders as hex
}

#[test]
fn ssid_for_reads_tracker_beacon() {
    let mut t = Tracker::new("02:00:00:00:00:01");
    t.observe(Some(&frame(&[ie(0, b"TestNet")])));
    assert_eq!(ssid_for(&t, "02:00:00:00:00:01"), "TestNet");
    assert_eq!(ssid_for(&t, "aa:bb:cc:dd:ee:ff"), "");
}
