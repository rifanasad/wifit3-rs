//! Tests for the `peek_frame.py` port: synthetic single-section pcapng files
//! in both byte orders, including the baseline's quirks.

use super::super::testutil::{block, epb, interface, push_u32, section, usbmon_frame};
use super::{PeekError, format_frame, peek_bytes, peek_file, peek_string};

const LINKTYPE_USB_LINUX: u16 = 1;

/// Three full 80-byte usbmon payloads (setup packet + 16 payload bytes).
fn three_frames() -> Vec<Vec<u8>> {
    vec![full_frame(b'E'), full_frame(b'X'), full_frame(b'F')]
}

/// The usbmon payload layout the baseline reads: header fields, an optional
/// setup packet at 40 and the payload after 64.
fn full_frame(evt: u8) -> Vec<u8> {
    let payload: Vec<u8> = (0..16).map(|index| index as u8).collect();
    usbmon_frame(
        evt,
        1,
        0x02,
        3,
        7,
        Some([0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x40, 0x00]),
        &payload,
    )
}

/// Wraps the frames in a one-interface pcapng, in the given byte order.
fn capture(little: bool, frames: &[Vec<u8>]) -> Vec<u8> {
    let mut data = section(little);
    data.extend_from_slice(&interface(little, LINKTYPE_USB_LINUX, true));
    for (index, frame) in frames.iter().enumerate() {
        data.extend_from_slice(&epb(little, 0, (index + 1) as u64, frame));
    }
    data
}

#[test]
fn dumps_the_targeted_frame_in_the_baseline_format() {
    let data = capture(true, &three_frames());

    let out = peek_string(&data, &[2]).expect("peek should succeed");
    let expected = "--- frame 2 (len 80) ---\n  evt='X' xfer=1 ep=0x02 dev=3 bus=7\n  setup: bmReq=0x80 bReq=0x06 wVal=0x0100 wIdx=0x0000 wLen=0x0040\n  payload(16): 000102030405060708090a0b0c0d0e0f\n";
    assert_eq!(out, expected);
}

#[test]
fn big_endian_capture_produces_the_same_output() {
    let little = capture(true, &three_frames());
    let big = capture(false, &three_frames());

    let big_out = peek_string(&big, &[2]).expect("big-endian peek");
    assert_eq!(big_out, peek_string(&little, &[2]).expect("little-endian peek"));
    // The bus field is read little-endian from the packet data, so the value
    // stays 7 in both byte orders.
    assert!(big_out.contains("bus=7"), "{big_out}");
}

#[test]
fn non_epb_blocks_do_not_advance_frame_numbers() {
    let mut data = section(true);
    data.extend_from_slice(&interface(true, LINKTYPE_USB_LINUX, true));
    data.extend_from_slice(&epb(true, 0, 1, &full_frame(b'E')));
    // A Simple Packet Block and an Interface Statistics Block between frames.
    data.extend_from_slice(&block(true, 3, &[0u8; 12]));
    data.extend_from_slice(&block(true, 0, &[0u8; 8]));
    data.extend_from_slice(&epb(true, 0, 2, &full_frame(b'X')));
    // An EPB whose body is too short for the fixed header: skipped, no count.
    data.extend_from_slice(&block(true, 6, &[0u8; 8]));
    data.extend_from_slice(&epb(true, 0, 3, &full_frame(b'F')));

    let out = peek_string(&data, &[2]).expect("peek should succeed");
    assert!(out.starts_with("--- frame 2 (len 80) ---\n  evt='X'"), "{out}");
    assert!(!out.contains("evt='F'"), "the short EPB must not advance the counter: {out}");
}

#[test]
fn short_frame_without_setup_or_payload() {
    // 40 bytes: the header line only, no setup (needs >= 48) and no payload
    // (needs > 64).
    let data = capture(true, &[vec![0u8; 40]]);
    let out = peek_string(&data, &[1]).expect("peek should succeed");
    assert_eq!(out, "--- frame 1 (len 40) ---\n  evt='\\x00' xfer=0 ep=0x00 dev=0 bus=0\n");
}

#[test]
fn frame_with_setup_but_no_payload_line() {
    // 64 bytes: setup is printed (>= 48), the payload is not (not > 64).
    let data = capture(true, &[vec![0u8; 64]]);
    let out = peek_string(&data, &[1]).expect("peek should succeed");
    assert_eq!(
        out,
        "--- frame 1 (len 64) ---\n  evt='\\x00' xfer=0 ep=0x00 dev=0 bus=0\n  setup: bmReq=0x00 bReq=0x00 wVal=0x0000 wIdx=0x0000 wLen=0x0000\n"
    );
}

#[test]
fn control_byte_evt_uses_the_python_repr() {
    let frame = usbmon_frame(0x01, 0, 0x00, 0, 0, None, &[]);
    let data = capture(true, &[frame]);
    let out = peek_string(&data, &[1]).expect("peek should succeed");
    assert!(out.contains("evt='\\x01'"), "{out}");
}

#[test]
fn truncated_packet_data_is_a_typed_error() {
    // The EPB claims 100 captured bytes but carries 10.
    let mut body = Vec::new();
    push_u32(&mut body, 0, true);
    push_u32(&mut body, 0, true);
    push_u32(&mut body, 0, true);
    push_u32(&mut body, 100, true);
    push_u32(&mut body, 100, true);
    body.extend_from_slice(&[0u8; 10]);
    let mut data = section(true);
    data.extend_from_slice(&interface(true, LINKTYPE_USB_LINUX, true));
    data.extend_from_slice(&block(true, 6, &body));

    let err = peek_string(&data, &[1]).expect_err("should reject a lying captured length");
    match err {
        PeekError::TruncatedPacketData { frame, cap_len, available } => {
            assert_eq!(frame, 1);
            assert_eq!(cap_len, 100);
            // 10 data bytes are padded to the block's 4-byte alignment.
            assert_eq!(available, 12);
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn non_pcapng_input_is_a_typed_error() {
    let err = peek_string(b"not a capture at all", &[1]).expect_err("should reject non-pcapng");
    assert!(matches!(err, PeekError::NotPcapng { .. }), "{err}");
}

#[test]
fn empty_and_unknown_targets_produce_no_output() {
    let data = capture(true, &three_frames());

    assert_eq!(peek_string(&data, &[]).expect("peek"), "");
    assert!(peek_string(&data, &[2, 99]).expect("peek").contains("evt='X'"));
    let report = peek_bytes(&data, &[1], &mut Vec::new()).expect("peek");
    assert_eq!(report.frames_seen, 3);
    assert_eq!(report.frames_dumped, 1);
}

#[test]
fn peek_file_reads_the_path_and_matches_the_bytes_api() {
    let dir = std::env::temp_dir().join(format!(
        "wifit3-devtools-peek-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("capture.pcapng");
    let data = capture(true, &three_frames());
    std::fs::write(&path, &data).expect("write");

    let mut sink: Vec<u8> = Vec::new();
    let report = peek_file(&path, &[2], &mut sink).expect("peek file");
    assert_eq!(String::from_utf8(sink).expect("utf-8"), peek_string(&data, &[2]).expect("bytes"));
    assert_eq!(report.frames_seen, 3);
    assert_eq!(report.frames_dumped, 1);

    assert!(peek_file(&dir.join("missing.pcapng"), &[1], &mut Vec::new()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn format_frame_bounds_are_the_baseline_ones() {
    let full_out = format_frame(1, 65, &[0u8; 65]);
    assert!(full_out.contains("setup:"), "{full_out}");
    assert!(full_out.contains("payload(1): 00"), "{full_out}");

    let setup_out = format_frame(1, 64, &[0u8; 64]);
    assert!(setup_out.contains("setup:"), "{setup_out}");
    assert!(!setup_out.contains("payload"), "{setup_out}");

    let header_out = format_frame(1, 47, &[0u8; 47]);
    assert!(!header_out.contains("setup"), "{header_out}");
    assert!(!header_out.contains("payload"), "{header_out}");
}
