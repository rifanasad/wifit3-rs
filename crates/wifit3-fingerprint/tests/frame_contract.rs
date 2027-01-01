//! Extra frame-module contract tests beyond the mirrored unit cases.

use wifit3_fingerprint::frame::*;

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

#[test]
fn frame_too_short_is_typed_error() {
    assert_eq!(Frame::parse(&[0x80; 10]), Err(FrameError::TooShortFrame));
    assert_eq!(Frame::parse(&[0x80; 23]), Err(FrameError::TooShortFrame));
    assert!(Frame::parse(&[0x80; 24]).is_ok());
}

#[test]
fn truncated_ie_stops_walk_silently() {
    // tag 5 declares 10 bytes but only 3 follow: the walk stops, earlier IEs kept.
    let mut body = ie(0, b"net");
    body.push(5);
    body.push(10);
    body.extend_from_slice(&[1, 2, 3]);
    let raw = beacon(&body);
    let f = Frame::parse(&raw).expect("parses");
    assert!(f.ies.contains(IeKey::Ie(IE::Ssid)));
    assert_eq!(f.ies.len(), 1);
}

#[test]
fn element_255_empty_value_drops() {
    let raw = beacon(&ie(255, &[]));
    let f = Frame::parse(&raw).expect("parses");
    assert!(f.ies.is_empty());
    assert!(render(&f).is_none());
}

#[test]
fn non_mgmt_frame_has_no_ie_section() {
    // type 2 data frame: no IE start offset, IEs in the body are ignored.
    let mut raw = vec![0x08, 0x00, 0x00, 0x00];
    raw.extend_from_slice(&[0xff; 6]);
    raw.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    raw.extend_from_slice(&[0x00; 6]);
    raw.extend_from_slice(&[0x00, 0x00]);
    raw.extend_from_slice(&[0x00; 12]);
    raw.extend_from_slice(&ie(0, b"net"));
    let f = Frame::parse(&raw).expect("parses");
    assert_eq!(f.name, "data");
    assert!(f.ies.is_empty());
    assert!(render(&f).is_none());
}

#[test]
fn action_subtype_has_no_ie_section() {
    let raw = beacon(&ie(0, b"net"));
    let mut mgmt = raw.clone();
    mgmt[0] = 0xd0; // subtype 13 action, ftype 0
    let f = Frame::parse(&mgmt).expect("parses");
    assert_eq!(f.name, "action");
    assert!(f.ies.is_empty());
}

#[test]
fn vendor_oui_lookup_integration() {
    // OUI 00:00:0C is Cisco in the embedded vendor table.
    let v221: &[u8] = &[0x00, 0x00, 0x0c, 0x77, 0xde, 0xad];
    let raw = beacon(&ie(221, v221));
    let f = Frame::parse(&raw).expect("parses");
    let d = match f.ies.get(IeKey::Ie(IE::Vendor)).unwrap() {
        Value::Dict(d) => d,
        _ => panic!("vendor dict"),
    };
    let name = match d.get("name").unwrap() {
        Value::Str(s) => s.clone(),
        _ => panic!("name"),
    };
    assert_eq!(name, "Cisco");
    assert_eq!(
        d.get("data").map(|v| match v {
            Value::Bytes(b) => b.len(),
            _ => 0,
        }),
        Some(2)
    );
}

#[test]
fn duplicate_ie_keeps_first_position() {
    let raw = beacon(
        &[
            ie(221, &[0x00, 0x50, 0xf2, 0x01, 0x01]),
            ie(0, b"net"),
            ie(221, &[0x00, 0x50, 0xf2, 0x04]),
        ]
        .concat(),
    );
    let f = Frame::parse(&raw).expect("parses");
    let keys = f.ies.keys();
    assert_eq!(keys[0], IeKey::Ie(IE::Vendor));
    assert_eq!(keys[1], IeKey::Ie(IE::Ssid));
    assert_eq!(f.ies.len(), 2);
}

#[test]
fn render_order_follows_walk_not_id() {
    let raw = beacon(&[ie(221, &[0x00, 0x50, 0xf2, 0x01, 0x01]), ie(0, b"net")].concat());
    let f = Frame::parse(&raw).expect("parses");
    let line = render(&f).unwrap();
    assert!(line.starts_with("02:00:00:00:00:01->ff:ff:ff:ff:ff:ff [beacon] Vendor="));
    assert!(line.contains(",SSID='net'"));
}
