//! Replay device tests.

use std::path::Path;

use super::super::*;
use super::common::*;
use crate::porting::testutil::{classic_pcap, epb, interface, section};
use crate::porting::usbmon::UsbmonError;

#[test]
fn replay_ctrl_read_write_and_peek() {
    let ops = vec![
        ctrl_host(CtrlDir::In, 0x09, 0, 0, &[1, 2, 3, 4]),
        ctrl_host(CtrlDir::Out, 0x06, 0, 0, &[5, 6, 7, 8]),
    ];
    let mut dev = ReplayDevice::new(ops, vec![]);
    assert_eq!(dev.position(), 0);
    assert!(dev.peek().is_some());
    assert_eq!(
        dev.ctrl_transfer(0xC0u8, 0x09, 0, 0, 4u16),
        Ok(CtrlResponse::Data(vec![1, 2, 3, 4]))
    );
    assert_eq!(dev.position(), 1);
    assert_eq!(
        dev.ctrl_transfer(0x40u8, 0x06, 0, 0, &[5u8, 6, 7, 8][..]),
        Ok(CtrlResponse::Written(4))
    );
    assert_eq!(dev.position(), 2);
    assert!(dev.peek().is_none());
}

#[test]
fn replay_ctrl_mismatches_report_exact_messages() {
    let mut dev =
        ReplayDevice::new(vec![ctrl_host(CtrlDir::Out, 0x06, 0, 0, &[1, 2, 3, 4])], vec![]);
    let err = dev.ctrl_transfer(0x40u8, 0x06, 0, 0, &[1, 2, 3, 9][..]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: WRITE 0x00000000 value mismatch \u{2014} port 01020309 vs wire 01020304 @f7"
    );
    let mut dev = ReplayDevice::new(vec![bulk_host(0x08, &[1, 2])], vec![]);
    let err = dev.ctrl_transfer(0x40u8, 0x06, 0, 0, &[1u8, 2][..]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: port OUT ctrl breq=0x06 0x00000000, wire has bulk-OUT ep=0x08 (2B) @f9"
    );
    let mut dev = ReplayDevice::new(vec![ctrl_host(CtrlDir::In, 0x07, 0, 0x10, &[0xab])], vec![]);
    let err = dev.ctrl_transfer(0xC0u8, 0x07, 0, 0x11, 1u16).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: port IN breq=0x07 0x00000011, wire has ctrl-RD breq=0x07 0x00000010 @f7"
    );
}

#[test]
fn replay_ctrl_empty_write_uses_none_label() {
    let mut dev = ReplayDevice::new(vec![ctrl_host(CtrlDir::Out, 0x42, 1, 0, &[0xaa])], vec![]);
    let err = dev.ctrl_transfer(0x40u8, 0x42, 1, 0, 0u16).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: WRITE 0x00010000 value mismatch \u{2014} port (none) vs wire aa @f7"
    );
}

#[test]
fn replay_bulk_write_ok_and_mismatch_messages() {
    let mut dev = ReplayDevice::new(vec![bulk_host(0x08, &[1, 2, 3, 4])], vec![]);
    assert_eq!(dev.write(0x08, &[1, 2, 3, 4]), Ok(4));
    assert_eq!(dev.position(), 1);

    let mut dev = ReplayDevice::new(vec![bulk_host(0x08, &[1, 2, 3, 4])], vec![]);
    let err = dev.write(0x08, &[1, 2, 9, 4, 5]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: bulk-OUT ep=0x08 mismatch at byte 2 \u{2014} port 090405 vs wire 0304 (len 5 vs 4) @f9"
    );
    let mut dev = ReplayDevice::new(vec![bulk_host(0x08, &[1, 2])], vec![]);
    let err = dev.write(0x08, &[1, 2, 3]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: bulk-OUT ep=0x08 mismatch at byte 2 \u{2014} port 03 vs wire - (len 3 vs 2) @f9"
    );
    let mut dev = ReplayDevice::new(vec![bulk_host(0x05, &[1, 2])], vec![]);
    let err = dev.write(0x08, &[1, 2]).unwrap_err();
    assert_eq!(err.to_string(), "op #0: port bulk-OUT ep=0x08, wire has bulk-OUT ep=0x05 (2B) @f9");
    let mut dev = ReplayDevice::new(vec![ctrl_host(CtrlDir::Out, 0x06, 0, 0, &[1])], vec![]);
    let err = dev.write(0x08, &[1]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: port bulk-OUT ep=0x08, wire has ctrl-WR breq=0x06 0x00000000=01 @f7"
    );
}

#[test]
fn replay_read_endpoint_and_exhaustion() {
    let mut dev = ReplayDevice::new(vec![], vec![vec![1, 2], vec![3]]);
    assert_eq!(dev.read(0x85, 64), Ok(vec![1, 2]));
    assert_eq!(dev.read(0x85, 64), Ok(vec![3]));
    let err = dev.read(0x85, 64).unwrap_err();
    assert_eq!(err.to_string(), "port awaited an EP-0x85 response the wire never carried");
    let mut dev = ReplayDevice::new(vec![], vec![vec![]]);
    let err = dev.read(0x84, 8).unwrap_err();
    assert_eq!(err.to_string(), "port read unexpected IN ep=0x84");
}

#[test]
fn replay_past_end_uses_current_index() {
    let mut dev = ReplayDevice::new(vec![bulk_host(0x08, &[1])], vec![]);
    assert_eq!(dev.write(0x08, &[1]), Ok(1));
    let err = dev.ctrl_transfer(0x40u8, 0x06, 0, 0, 0u16).unwrap_err();
    assert_eq!(err.to_string(), "port issued an op past the end of the capture (op #1)");
    let mut dev = ReplayDevice::with_start(vec![bulk_host(0x08, &[1])], vec![], 1);
    assert!(dev.peek().is_none());
    let err = dev.write(0x08, &[1]).unwrap_err();
    assert_eq!(err.to_string(), "port issued an op past the end of the capture (op #1)");
}

#[test]
fn parse_pcapng_reads_little_and_big_endian_frames() {
    let a = ctrl_out(1, 0x40, 0x06, 0, 0, &[1, 2, 3, 4]).bytes;
    let b = bulk(2, true, 0x08, &[9, 8]).bytes;
    for little in [true, false] {
        let mut file = section(little);
        file.extend(interface(little, 220, true));
        file.extend(epb(little, 0, 10, &a));
        file.extend(epb(little, 0, 20, &b));
        let records = parse_pcapng(&file).expect("pcapng parses");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].frame, 1);
        assert_eq!(records[0].bytes, a);
        assert_eq!(records[1].frame, 2);
        assert_eq!(records[1].bytes, b);
    }
}

#[test]
fn parse_pcapng_reads_classic_pcap_and_rejects_bad_inputs() {
    let a = ctrl_out(1, 0x40, 0x02, 0, 0, &[1, 2]).bytes;
    let file = classic_pcap(true, 220, &[(1, 2, &a)]);
    let records = parse_pcapng(&file).expect("classic parses");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].bytes, a);

    let bad_link = classic_pcap(true, 1, &[(1, 2, &a)]);
    assert!(matches!(
        parse_pcapng(&bad_link),
        Err(Mt76Error::Capture(UsbmonError::UnsupportedLinktype { linktype: 1 }))
    ));
    assert!(matches!(
        parse_pcapng(b"xy"),
        Err(Mt76Error::Capture(UsbmonError::MalformedCapture { .. }))
    ));
    let truncated = &file[..file.len() - 2];
    assert!(matches!(
        parse_pcapng(truncated),
        Err(Mt76Error::Capture(UsbmonError::TruncatedRecord { frame: 1, .. }))
    ));
    let missing = load_pcapng(Path::new("/nonexistent/wifit3-mt76/capture.pcapng"));
    assert!(matches!(missing, Err(Mt76Error::Io(_))));
}

#[test]
fn mt76_error_display_delegates() {
    let error = Mt76Error::Capture(UsbmonError::UnsupportedLinktype { linktype: 7 });
    assert_eq!(error.to_string(), "unsupported capture link type 7 (expected usbmon 189/220)");
    let io = Mt76Error::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "gone"));
    assert_eq!(io.to_string(), "I/O error: gone");
}
