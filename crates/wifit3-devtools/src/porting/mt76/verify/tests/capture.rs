//! Capture extraction and parsing tests.

use std::path::Path;

use super::super::*;
use super::common::*;
use crate::porting::mt76::{Mt76Error, load_pcapng, parse_pcapng, record::RawRecord};
use crate::porting::testutil::{classic_pcap, epb, interface, section, setup_packet};
use crate::porting::usbmon::UsbmonError;

#[test]
fn reqtype_masks_type_field_and_op_formats() {
    for (bm, name) in [
        (0x00, "standard"),
        (0x80, "standard"),
        (0x20, "class"),
        (0xA0, "class"),
        (0x40, "vendor"),
        (0xC0, "vendor"),
        (0x60, "reserved"),
        (0xE0, "reserved"),
    ] {
        assert_eq!(reqtype(bm), name);
    }
    let rd = ctrl_op(0, 3, 0xC0, 0x07, 0x1234, 0x5678, &[1, 2]);
    assert_eq!(rd.addr(), 0x1234_5678);
    assert_eq!(rd.fmt(), "ctrl-RD [vend] breq=0x07 0x12345678 @f3");
    let wr = ctrl_op(1, 4, 0x40, 0x06, 0, 0x20, &[0xaa, 0xbb, 0xcc]);
    assert_eq!(wr.fmt(), "ctrl-WR [vend] breq=0x06 0x00000020=aabbcc @f4");
    let long = ctrl_op(2, 5, 0x20, 0x01, 1, 2, &[1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(long.fmt(), "ctrl-WR [clas] breq=0x01 0x00010002=0102030405060708 @f5");
    let empty = ctrl_op(3, 6, 0x00, 0x09, 0, 0, &[]);
    assert_eq!(empty.fmt(), "ctrl-WR [stan] breq=0x09 0x00000000=() @f6");
    let bulk = bulk_op(4, 7, 0x08, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(bulk.fmt(), "bulk-OUT ep=0x08 (10B 0001020304050607...) @f7");
}

#[test]
fn busiest_vendor_devnum_counts_vendor_submits_tie_first_seen() {
    let packets = vec![
        rec(1, true, 2, 0, 3, Some(setup_packet(0x40, 0x06, 0, 0, 4)), &[]),
        rec(2, true, 2, 0, 4, Some(setup_packet(0x00, 0x06, 0, 0, 8)), &[]),
        rec(3, true, 2, 0, 4, Some(setup_packet(0x00, 0x07, 0, 0, 8)), &[]),
        rec(4, true, 2, 0, 5, Some(setup_packet(0x20, 0x01, 0, 0, 4)), &[]),
        rec(5, false, 2, 0, 6, Some(setup_packet(0x40, 0x06, 0, 0, 4)), &[]),
        rec(6, true, 2, 0, 7, Some(setup_packet(0xC0, 0x07, 0, 0, 4)), &[]),
    ];
    assert_eq!(busiest_vendor_devnum(&packets), Some(3));
    assert_eq!(busiest_vendor_devnum(&packets[..1]), Some(3));
    assert_eq!(busiest_vendor_devnum(&packets[1..5]), None);
    assert_eq!(busiest_vendor_devnum(&[]), None);
}

#[test]
fn extract_keeps_all_control_submits_and_fills_reads_on_completion() {
    let packets = vec![
        rec(10, true, 2, 0, DEV, Some(setup_packet(0x00, 0x09, 0, 0, 0)), &[]),
        ctrl_submit(11, 0xC0, 0x07, 0x0011, 0x0022, 4),
        ctrl_out(12, 0x20, 0x01, 0x0033, 0x0044, &[0xaa, 0xbb]),
        complete(11, 2, 0, &[1, 2, 3, 4, 5]),
        complete(99, 2, 0, &[9, 9]),
    ];
    let cap = extract(&packets, DEV);
    assert_eq!(cap.dev, DEV);
    assert_eq!(cap.ops.len(), 3);
    assert_eq!(cap.ops[0].idx, 0);
    assert_eq!(cap.ops[0].reqtype, "standard");
    assert_eq!(cap.ops[0].frame, 1);
    assert_eq!(cap.ops[1].idx, 1);
    assert!(cap.ops[1].is_in);
    assert_eq!(cap.ops[1].data, vec![1, 2, 3, 4]);
    assert_eq!(cap.ops[1].frame, 2);
    assert_eq!(cap.ops[2].idx, 2);
    assert_eq!(cap.ops[2].reqtype, "class");
    assert_eq!(cap.ops[2].addr(), 0x0033_0044);
    assert_eq!(cap.ops[2].data, vec![0xaa, 0xbb]);
    assert!(cap.responses.is_empty());
}

#[test]
fn extract_bulk_out_and_any_in_completion_responses() {
    let mut zero = bulk(23, false, 0x85, &[]);
    zero.bytes[36..40].copy_from_slice(&0u32.to_le_bytes());
    let packets = vec![
        bulk(20, true, 0x08, &[1, 2]),
        bulk(21, true, 0x84, &[9, 9]),
        bulk(22, false, 0x84, &[0xde, 0xad]),
        zero,
        complete(24, 3, 0x85, &[7, 8]),
        bulk(25, true, 0x04, &[3]),
    ];
    let cap = extract(&packets, DEV);
    assert_eq!(cap.ops.len(), 2);
    assert_eq!((cap.ops[0].idx, cap.ops[0].frame, cap.ops[0].ep), (0, 1, 0x08));
    assert_eq!(cap.ops[0].data, vec![1, 2]);
    assert_eq!((cap.ops[1].idx, cap.ops[1].frame, cap.ops[1].ep), (1, 6, 0x04));
    assert_eq!(cap.responses, vec![vec![0xde, 0xad], vec![7, 8]]);
}

#[test]
fn extract_skips_short_records_and_other_devices_while_counting_frames() {
    let mut other = ctrl_out(31, 0x40, 0x06, 0, 0, &[1]);
    other.bytes[11] = 42;
    let packets =
        vec![RawRecord::new(0, vec![0u8; 47]), other, ctrl_out(32, 0x40, 0x06, 0, 0, &[2])];
    let cap = extract(&packets, DEV);
    assert_eq!(cap.ops.len(), 1);
    assert_eq!(cap.ops[0].frame, 3);
    assert_eq!(cap.ops[0].idx, 0);
}

#[test]
fn parse_capture_supports_both_formats_and_endianness() {
    let raw = ctrl_out(1, 0x40, 0x06, 0, 0, &[1, 2, 3, 4]).bytes;
    let other = bulk(2, true, 0x08, &[5, 6]).bytes;
    for little in [true, false] {
        let mut pcapng = section(little);
        pcapng.extend(interface(little, 220, false));
        pcapng.extend(epb(little, 0, 1, &raw));
        pcapng.extend(epb(little, 0, 2, &other));
        let records = parse_pcapng(&pcapng).expect("pcapng parses");
        assert_eq!(records.len(), 2);
        assert_eq!((records[0].frame, records[0].bytes.as_slice()), (1, raw.as_slice()));
        assert_eq!((records[1].frame, records[1].bytes.as_slice()), (2, other.as_slice()));

        let classic = classic_pcap(little, 220, &[(1, 2, &raw), (3, 4, &other)]);
        let records = parse_pcapng(&classic).expect("classic pcap parses");
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].bytes, other);
    }
}

#[test]
fn parse_capture_reports_typed_errors() {
    let raw = ctrl_out(1, 0x40, 0x06, 0, 0, &[1]).bytes;
    let bad_link = classic_pcap(true, 1, &[(1, 2, &raw)]);
    assert!(matches!(
        parse_pcapng(&bad_link),
        Err(Mt76Error::Capture(UsbmonError::UnsupportedLinktype { linktype: 1 }))
    ));
    assert!(matches!(
        parse_pcapng(b"x"),
        Err(Mt76Error::Capture(UsbmonError::MalformedCapture { .. }))
    ));
    let good = classic_pcap(true, 220, &[(1, 2, &raw)]);
    let cut = &good[..good.len() - 1];
    assert!(matches!(
        parse_pcapng(cut),
        Err(Mt76Error::Capture(UsbmonError::TruncatedRecord { frame: 1, .. }))
    ));
    let missing = load_pcapng(Path::new("/nonexistent/wifit3-mt76-verify/cap.pcapng"));
    assert!(matches!(missing, Err(Mt76Error::Io(_))));
    assert_eq!(
        Mt76Error::Capture(UsbmonError::UnsupportedLinktype { linktype: 9 }).to_string(),
        "unsupported capture link type 9 (expected usbmon 189/220)"
    );
    let io = Mt76Error::Io(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "no"));
    assert_eq!(io.to_string(), "I/O error: no");
}
