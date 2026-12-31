//! Native pcap/pcapng reader and usbmon decoding tests.

use super::support::{BUS, DEV, LINKTYPE_USB_LINUX, XFER_CONTROL, ctrl_write};
use crate::porting::rtw88::{
    Rtw88Error, load_capture, parse_capture, parse_frames, parse_usbmon_record,
};
use crate::porting::testutil::{
    UsbRecord, block, classic_pcap, epb, interface, push_i64, push_u16, push_u32, section,
    setup_packet,
};

fn sample_record() -> Vec<u8> {
    ctrl_write(0x11, DEV, 0x0100, &[0xde, 0xad])
}

#[test]
fn parses_classic_pcap_in_both_byte_orders() {
    let record = sample_record();
    for little in [true, false] {
        let data = classic_pcap(
            little,
            u32::from(LINKTYPE_USB_LINUX),
            &[(10, 250_000, record.as_slice()), (11, 0, record.as_slice())],
        );
        let frames = parse_frames(&data).expect("pcap should parse");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].number, 1);
        assert!((frames[0].epoch - 10.25).abs() < 1e-9);
        assert_eq!(frames[0].data, record);
        assert_eq!(frames[1].number, 2);
        assert!((frames[1].epoch - 11.0).abs() < 1e-9);
    }
}

#[test]
fn parses_nanosecond_classic_pcap_magic() {
    let record = sample_record();
    let mut data = Vec::new();
    push_u32(&mut data, 0xA1B2_3C4D, true);
    push_u16(&mut data, 2, true);
    push_u16(&mut data, 4, true);
    push_u32(&mut data, 0, true);
    push_u32(&mut data, 0, true);
    push_u32(&mut data, 65535, true);
    push_u32(&mut data, u32::from(LINKTYPE_USB_LINUX), true);
    push_u32(&mut data, 5, true);
    push_u32(&mut data, 500_000_000, true);
    push_u32(&mut data, record.len() as u32, true);
    push_u32(&mut data, record.len() as u32, true);
    data.extend_from_slice(&record);

    let frames = parse_frames(&data).expect("nanosecond pcap should parse");
    assert_eq!(frames.len(), 1);
    assert!((frames[0].epoch - 5.5).abs() < 1e-9);
}

#[test]
fn parses_pcapng_with_tsresol_and_tsoffset_in_both_byte_orders() {
    let record = sample_record();
    for little in [true, false] {
        let mut data = section(little);
        data.extend_from_slice(&interface(little, LINKTYPE_USB_LINUX, true));
        data.extend_from_slice(&epb(little, 0, 1_500_000, &record));
        let frames = parse_frames(&data).expect("pcapng should parse");
        assert_eq!(frames.len(), 1);
        assert!((frames[0].epoch - 1.5).abs() < 1e-9);
        assert_eq!(frames[0].data, record);

        // Nanosecond tsresol (9) plus an if_tsoffset (14) of 100 seconds.
        let mut options = Vec::new();
        push_u16(&mut options, 9, little);
        push_u16(&mut options, 1, little);
        options.extend_from_slice(&[9, 0, 0, 0]);
        push_u16(&mut options, 14, little);
        push_u16(&mut options, 8, little);
        push_i64(&mut options, 100, little);
        let mut body = Vec::new();
        push_u16(&mut body, LINKTYPE_USB_LINUX, little);
        push_u16(&mut body, 0, little);
        push_u32(&mut body, 65535, little);
        body.extend_from_slice(&options);
        let mut data = section(little);
        data.extend_from_slice(&block(little, 1, &body));
        data.extend_from_slice(&epb(little, 0, 2_250_000_000, &record));
        let frames = parse_frames(&data).expect("pcapng with options should parse");
        assert_eq!(frames.len(), 1);
        assert!((frames[0].epoch - 102.25).abs() < 1e-6);
    }
}

#[test]
fn defaults_to_microsecond_unit_without_tsresol_option() {
    let record = sample_record();
    let mut data = section(true);
    data.extend_from_slice(&interface(true, LINKTYPE_USB_LINUX, false));
    data.extend_from_slice(&epb(true, 0, 3_000_000, &record));
    let frames = parse_frames(&data).expect("pcapng should parse");
    assert!((frames[0].epoch - 3.0).abs() < 1e-9);
}

#[test]
fn rejects_non_usbmon_linktypes() {
    let record = sample_record();
    let data = classic_pcap(true, 105, &[(1, 0, record.as_slice())]);
    let error = parse_frames(&data).expect_err("linktype 105 must be rejected");
    assert!(matches!(error, Rtw88Error::UnsupportedLinktype { linktype: 105 }));

    let mut pcapng = section(true);
    pcapng.extend_from_slice(&interface(true, 127, true));
    pcapng.extend_from_slice(&epb(true, 0, 1, &record));
    let error = parse_frames(&pcapng).expect_err("radiotap must be rejected");
    assert!(matches!(error, Rtw88Error::UnsupportedLinktype { linktype: 127 }));
}

#[test]
fn reports_malformed_captures_as_typed_errors() {
    assert!(matches!(
        parse_frames(&[1, 2, 3]).expect_err("short header"),
        Rtw88Error::MalformedCapture { offset: 0, .. }
    ));
    let mut bad_magic = vec![0u8; 24];
    bad_magic[..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    assert!(matches!(
        parse_frames(&bad_magic).expect_err("bad magic"),
        Rtw88Error::MalformedCapture { offset: 0, .. }
    ));

    let record = sample_record();
    let mut truncated =
        classic_pcap(true, u32::from(LINKTYPE_USB_LINUX), &[(1, 0, record.as_slice())]);
    truncated.truncate(truncated.len() - 3);
    assert!(matches!(
        parse_frames(&truncated).expect_err("truncated record"),
        Rtw88Error::TruncatedRecord { frame: 1, needed: 3 }
    ));

    let mut pcapng = section(true);
    pcapng.extend_from_slice(&interface(true, LINKTYPE_USB_LINUX, true));
    let mut epb_bad = epb(true, 0, 1, &record);
    let cut = epb_bad.len() - 5;
    epb_bad.truncate(cut);
    let mut combined = pcapng.clone();
    combined.extend_from_slice(&epb_bad);
    assert!(parse_frames(&combined).is_err());

    let mut unknown_iface = section(true);
    unknown_iface.extend_from_slice(&interface(true, LINKTYPE_USB_LINUX, true));
    unknown_iface.extend_from_slice(&epb(true, 1, 0, &record));
    assert!(matches!(
        parse_frames(&unknown_iface).expect_err("unknown interface"),
        Rtw88Error::MalformedCapture { .. }
    ));

    let mut bad_bom = section(true);
    bad_bom[8..12].copy_from_slice(&[0, 0, 0, 0]);
    assert!(matches!(
        parse_frames(&bad_bom).expect_err("bad byte-order magic"),
        Rtw88Error::MalformedCapture { .. }
    ));

    let short_block = section(true);
    assert!(parse_frames(&short_block[..8]).is_err());
}

#[test]
fn decodes_usbmon_record_header_and_payload() {
    let setup = setup_packet(0xC0, 0x05, 0x0104, 0x0022, 1);
    let raw =
        UsbRecord::new(0xABCD, true, XFER_CONTROL, 0x00, DEV).bus(BUS).setup(setup).encode(&[0x5a]);
    let packet = parse_usbmon_record(7, 12.5, &raw).expect("record should decode");
    assert_eq!(packet.frame, 7);
    assert_eq!(packet.epoch, 12.5);
    assert_eq!(packet.urb_id, 0xABCD);
    assert!(packet.is_submit());
    assert!(packet.has_setup());
    assert_eq!(packet.transfer_type, XFER_CONTROL);
    assert_eq!(packet.endpoint, 0);
    assert_eq!(packet.device, DEV);
    assert_eq!(packet.bus, BUS);
    assert_eq!(packet.bm_request_type(), 0xC0);
    assert_eq!(packet.b_request(), 0x05);
    assert_eq!(packet.w_value(), 0x0104);
    assert_eq!(packet.w_index(), 0x0022);
    assert_eq!(packet.w_length(), 1);
    assert_eq!(packet.data, vec![0x5a]);

    let completion = UsbRecord::new(0xABCD, false, XFER_CONTROL, 0x00, DEV).encode(&[0x5a]);
    let complete = parse_usbmon_record(8, 13.0, &completion).expect("decode");
    assert!(complete.is_complete());
    assert!(!complete.has_setup());
}

#[test]
fn usbmon_record_rejects_short_headers_and_clamps_len_cap() {
    let short = [0u8; 63];
    assert!(matches!(
        parse_usbmon_record(3, 0.0, &short).expect_err("short record"),
        Rtw88Error::MalformedRecord { frame: 3, len: 63 }
    ));

    let mut raw = UsbRecord::new(1, true, XFER_CONTROL, 0, DEV).encode(&[1, 2, 3]);
    let len_cap_at = 36;
    raw[len_cap_at..len_cap_at + 4].copy_from_slice(&99u32.to_le_bytes());
    let packet = parse_usbmon_record(1, 0.0, &raw).expect("decode");
    assert_eq!(packet.data, vec![1, 2, 3]);
}

#[test]
fn parse_capture_and_load_capture_surface_errors() {
    let data = super::support::capture(&[sample_record()]);
    assert_eq!(parse_capture(&data).expect("capture").len(), 1);

    let mut bad = section(true);
    bad.extend_from_slice(&interface(true, 105, true));
    assert!(matches!(
        parse_capture(&bad).expect_err("bad linktype"),
        Rtw88Error::UnsupportedLinktype { linktype: 105 }
    ));

    let missing = std::path::Path::new("definitely/not/a/real/capture.pcap");
    assert!(matches!(load_capture(missing).expect_err("missing file"), Rtw88Error::Io(_)));
}
