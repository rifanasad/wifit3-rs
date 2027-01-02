//! ReplayDevice tests: ctrl_transfer matching, divergence messages, sticky
//! divergence and absorb/drain accounting.

use super::support::{DEV, ctrl_complete, ctrl_read, ctrl_write, ctrl_write_value, parse};
use crate::porting::rt2x00::{CtrlArg, CtrlResponse, ReplayDevice, extract_ops, find_card_device};

fn sample_ops() -> Vec<crate::porting::rt2x00::CtrlOp> {
    let records = [
        ctrl_write(0x10, DEV, 6, 0x0100, &[0x11, 0x22]),
        ctrl_complete(0x10, DEV, &[]),
        ctrl_read(0x11, DEV, 7, 0x0104, 2),
        ctrl_complete(0x11, DEV, &[0x34, 0x12]),
        ctrl_write_value(0x12, DEV, 1, 2),
        ctrl_read(0x13, DEV, 9, 0, 2),
        ctrl_complete(0x13, DEV, &[0xaa, 0xbb]),
    ];
    let packets = parse(&records);
    assert_eq!(find_card_device(&packets).expect("card"), DEV);
    extract_ops(&packets, DEV, None, None).expect("ops")
}

#[test]
fn replays_writes_reads_and_single_ops() {
    let ops = sample_ops();
    assert_eq!(ops.len(), 4);
    let mut device = ReplayDevice::new(ops);
    assert_eq!(
        device.ctrl_transfer(0x40, 6, 0, 0x0100, &[0x11, 0x22][..]).expect("write"),
        CtrlResponse::Written(2)
    );
    assert_eq!(
        device.ctrl_transfer(0xc0, 7, 0, 0x0104, 2u16).expect("read"),
        CtrlResponse::Data(vec![0x34, 0x12])
    );
    assert_eq!(
        device.ctrl_transfer(0x40, 1, 2, 0, CtrlArg::Length(0)).expect("single"),
        CtrlResponse::Written(0)
    );
    assert_eq!(
        device.ctrl_transfer(0xc0, 9, 0, 0, 2u16).expect("eeprom"),
        CtrlResponse::Data(vec![0xaa, 0xbb])
    );
    assert_eq!(device.matched(), 4);
    assert_eq!(device.position(), 4);
    assert!(device.divergence().is_none());
}

#[test]
fn mismatched_transfer_keeps_cursor_and_replays_sticky_divergence() {
    let mut device = ReplayDevice::new(sample_ops());
    let error =
        device.ctrl_transfer(0x40, 7, 0, 0x0100, CtrlArg::Length(0)).expect_err("wrong request");
    assert_eq!(
        error.message,
        "port issued OUT req7 0x0100 wVal=0x0000, capture has OUT req6 0x0100=0x2211 @f1"
    );
    assert_eq!(device.position(), 0);
    assert_eq!(device.matched(), 0);
    assert_eq!(device.divergence().map(|d| d.message.as_str()), Some(error.message.as_str()));

    let again =
        device.ctrl_transfer(0x40, 6, 0, 0x0100, &[0x11, 0x22][..]).expect_err("sticky divergence");
    assert_eq!(again.message, error.message);
    assert_eq!(device.position(), 0);
}

#[test]
fn write_and_read_mismatch_messages_match_the_baseline() {
    let mut device = ReplayDevice::new(sample_ops());
    let error =
        device.ctrl_transfer(0x40, 6, 0, 0x0100, &[0x11, 0x23][..]).expect_err("payload differs");
    assert_eq!(error.message, "write 0x0100: port 1123 != capture 1122 @f1");

    let mut empty_write = ReplayDevice::new(sample_ops());
    let error = empty_write
        .ctrl_transfer(0x40, 6, 0, 0x0100, CtrlArg::Length(0))
        .expect_err("payload missing");
    assert_eq!(error.message, "write 0x0100: port (no data) != capture 1122 @f1");

    let mut read = ReplayDevice::new(sample_ops());
    read.ctrl_transfer(0x40, 6, 0, 0x0100, &[0x11, 0x22][..]).expect("write");
    let error = read.ctrl_transfer(0xc0, 7, 0, 0x0104, 4u16).expect_err("wrong width");
    assert_eq!(error.message, "read 0x0104: port wants 4B, capture has 2B @f3");
    assert_eq!(read.position(), 1);

    let mut in_with_data = ReplayDevice::new(sample_ops());
    in_with_data.ctrl_transfer(0x40, 6, 0, 0x0100, &[0x11, 0x22][..]).expect("write");
    let error =
        in_with_data.ctrl_transfer(0xc0, 7, 0, 0x0104, &[0u8; 2][..]).expect_err("data arg on IN");
    assert_eq!(error.message, "read 0x0104: port issued an IN request with data");
}

#[test]
fn transfers_past_the_capture_end_diverge() {
    let mut device = ReplayDevice::new(sample_ops());
    device.ctrl_transfer(0x40, 6, 0, 0x0100, &[0x11, 0x22][..]).expect("write");
    device.ctrl_transfer(0xc0, 7, 0, 0x0104, 2u16).expect("read");
    device.ctrl_transfer(0x40, 1, 2, 0, CtrlArg::Length(0)).expect("single");
    device.ctrl_transfer(0xc0, 9, 0, 0, 2u16).expect("eeprom");
    let error = device.ctrl_transfer(0xc0, 7, 0, 0x0104, 2u16).expect_err("past end");
    assert_eq!(error.message, "port issued IN req7 0x0104 wVal=0x0000 past the end of the capture");
    assert_eq!(device.position(), 4);
}

#[test]
fn absorb_skips_async_ops_and_counts_waivers() {
    let ops = sample_ops();
    let absorb = |ops: &[crate::porting::rt2x00::CtrlOp], index: usize| {
        if ops[index].breq == 1 { Some(("mode".to_string(), 1)) } else { None }
    };
    let mut device = ReplayDevice::with_absorb(ops, absorb);
    device.ctrl_transfer(0x40, 6, 0, 0x0100, &[0x11, 0x22][..]).expect("write");
    device.ctrl_transfer(0xc0, 7, 0, 0x0104, 2u16).expect("read");
    assert_eq!(device.position(), 2);
    assert_eq!(device.waived_hits("mode"), 0);

    // The pending no-data single write (frame 5) is absorbed before the next
    // transfer, so the EEPROM read on frame 6 is the one replayed now.
    let response = device.ctrl_transfer(0xc0, 9, 0, 0, 2u16).expect("eeprom");
    assert_eq!(response, CtrlResponse::Data(vec![0xaa, 0xbb]));
    assert_eq!(device.position(), 4);
    assert_eq!(device.matched(), 3);
    assert_eq!(device.waived_hits("mode"), 1);
    assert_eq!(device.waived_ops("mode"), 1);
}

#[test]
fn drain_absorbs_trailing_runs_and_ignores_zero_length_runs() {
    let ops = sample_ops();
    let mut device = ReplayDevice::with_absorb(ops.clone(), |ops, index| {
        Some((format!("from{}", ops[index].frame), 5))
    });
    device.drain();
    // Baseline parity: the cursor advances by the callback's reported run
    // length even when it overshoots `ops.len()`.
    assert_eq!(device.position(), 5);
    assert_eq!(device.waived_hits("from1"), 1);
    assert_eq!(device.waived_ops("from1"), 5);

    let mut stuck = ReplayDevice::with_absorb(ops, |_, _| Some(("noop".to_string(), 0)));
    stuck.drain();
    assert_eq!(stuck.position(), 0);
    assert_eq!(stuck.waived_hits("noop"), 0);
}

#[test]
fn replays_extracted_capture_through_the_device() {
    let packets =
        parse(&[ctrl_write(1, DEV, 6, 0x0100, &[0xde, 0xad]), ctrl_complete(1, DEV, &[])]);
    let ops = extract_ops(&packets, DEV, None, None).expect("ops");
    let mut device = ReplayDevice::new(ops);
    let written = device.ctrl_transfer(0x40, 6, 0, 0x0100, &[0xde, 0xad][..]).expect("write");
    assert_eq!(written, CtrlResponse::Written(2));
    assert_eq!(device.matched(), 1);
}
