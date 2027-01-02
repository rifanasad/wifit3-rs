//! Capture access and error-mapping tests for the rt2x00 module.

use super::support::{BUS, DEV, LINKTYPE_USB_LINUX, XFER_CONTROL, ctrl_write, parse};
use crate::porting::rt2x00::{
    Rt2x00Error, frame_epochs, load_capture, parse_capture, parse_usbmon_record,
};
use crate::porting::testutil::{UsbRecord, classic_pcap, setup_packet};
use crate::porting::usbmon::UsbmonError;

#[test]
fn parses_records_and_frame_epochs() {
    let packets =
        parse(&[ctrl_write(1, DEV, 6, 0x0100, &[1]), ctrl_write(2, DEV, 6, 0x0104, &[2])]);
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0].device, DEV);
    assert_eq!(packets[1].frame, 2);
    let (frames, epochs) = frame_epochs(&packets);
    assert_eq!(frames, vec![1, 2]);
    assert_eq!(epochs, vec![1.0, 2.0]);
}

#[test]
fn rejects_wrong_linktype_and_malformed_captures() {
    let record = ctrl_write(1, DEV, 6, 0x0100, &[1]);
    let wrong = classic_pcap(true, 105, &[(1, 0, record.as_slice())]);
    let error = parse_capture(&wrong).expect_err("802.11 capture must be rejected");
    assert!(matches!(
        error,
        Rt2x00Error::Capture(UsbmonError::UnsupportedLinktype { linktype: 105 })
    ));

    let error = parse_capture(&[1, 2, 3]).expect_err("short header");
    assert!(matches!(error, Rt2x00Error::Capture(UsbmonError::MalformedCapture { offset: 0, .. })));

    let mut truncated =
        classic_pcap(true, u32::from(LINKTYPE_USB_LINUX), &[(1, 0, record.as_slice())]);
    truncated.truncate(truncated.len() - 2);
    let error = parse_capture(&truncated).expect_err("truncated record");
    assert!(matches!(
        error,
        Rt2x00Error::Capture(UsbmonError::TruncatedRecord { frame: 1, needed: 2 })
    ));

    let missing = std::path::Path::new("definitely/not/a/real/capture.pcap");
    assert!(matches!(load_capture(missing).expect_err("missing file"), Rt2x00Error::Io(_)));
}

#[test]
fn decodes_usbmon_record_and_rejects_short_headers() {
    let setup = setup_packet(0xc0, 7, 0, 0x0022, 2);
    let raw = UsbRecord::new(0x99, true, XFER_CONTROL, 0, DEV).bus(BUS).setup(setup).encode(&[]);
    let packet = parse_usbmon_record(4, 9.5, &raw).expect("decode");
    assert_eq!(packet.frame, 4);
    assert_eq!(packet.epoch, 9.5);
    assert_eq!(packet.urb_id, 0x99);
    assert!(packet.is_submit());
    assert!(packet.has_setup());
    assert_eq!(packet.bm_request_type(), 0xC0);
    assert_eq!(packet.b_request(), 7);
    assert_eq!(packet.w_index(), 0x0022);
    assert_eq!(packet.w_length(), 2);

    let error = parse_usbmon_record(5, 0.0, &[0u8; 63]).expect_err("short header");
    assert!(matches!(
        error,
        Rt2x00Error::Capture(UsbmonError::MalformedRecord { frame: 5, len: 63 })
    ));
}
