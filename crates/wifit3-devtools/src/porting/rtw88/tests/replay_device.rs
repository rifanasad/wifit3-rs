//! `ReplayDevice` tests: ctrl_transfer replay, bulk write/read FIFO, sticky
//! divergence and an end-to-end merge with the extractor.

use super::support::{DEV, bulk_out, ctrl_complete, ctrl_read, ctrl_write, parse};
use crate::porting::rtw88::{
    CtrlResponse, DeviceOp, ReplayDevice, ReplayReadError, extract_bulk_out_ops, extract_ctrl_ops,
    merge_ops_by_frame,
};

fn ctrl_out(addr: u16, data: &[u8], frame: usize) -> DeviceOp {
    DeviceOp::CtrlOut {
        breq: 5,
        wval: addr,
        widx: 0,
        width: data.len() as u16,
        data: data.to_vec(),
        frame,
    }
}

fn ctrl_in(addr: u16, width: u16, data: &[u8], frame: usize) -> DeviceOp {
    DeviceOp::CtrlIn { breq: 5, wval: addr, widx: 0, width, data: data.to_vec(), frame }
}

#[test]
fn ctrl_transfer_replays_writes_and_reads() {
    let ops = vec![ctrl_out(0x0100, &[0xaa, 0xbb], 1), ctrl_in(0x0104, 1, &[0x5a], 2)];
    let mut device = ReplayDevice::new(ops);
    let written =
        device.ctrl_transfer(0x40, 0x05, 0x0100, 0x0000, &[0xaa, 0xbb][..]).expect("write replays");
    assert_eq!(written, CtrlResponse::Written(2));
    let data = device.ctrl_transfer(0xc0, 0x05, 0x0104, 0x0000, 1u16).expect("read replays");
    assert_eq!(data, CtrlResponse::Data(vec![0x5a]));
    assert_eq!(device.position(), 2);
}

#[test]
fn ctrl_transfer_mismatch_messages_match_the_baseline() {
    let mut device = ReplayDevice::new(vec![ctrl_in(0x0104, 1, &[0x5a], 2)]);
    let error = device.ctrl_transfer(0xc0, 0x05, 0x0108, 0x0000, 1u16).expect_err("wrong address");
    assert_eq!(
        error.to_string(),
        "op#0: port issued IN req5 0x0108/pg0000, capture has IN 0x0104/pg0000/1=0x5a @f2"
    );

    let mut device = ReplayDevice::new(vec![ctrl_in(0x0104, 1, &[0x5a], 2)]);
    let error = device.ctrl_transfer(0xc0, 0x05, 0x0104, 0x0000, 2u16).expect_err("wrong length");
    assert_eq!(error.to_string(), "op#0 read 0x0104: port wants 2B, capture has 1B @f2");

    let mut device = ReplayDevice::new(vec![ctrl_out(0x0100, &[0xaa, 0xbb], 1)]);
    let error = device
        .ctrl_transfer(0x40, 0x05, 0x0100, 0x0000, &[0xaa, 0xcc][..])
        .expect_err("wrong payload");
    assert_eq!(error.to_string(), "op#0 write 0x0100/pg0000: port aacc != capture aabb @f1");

    let mut device = ReplayDevice::new(vec![ctrl_out(0x0100, &[0xaa], 1)]);
    let error = device.ctrl_transfer(0x40, 0x05, 0x0100, 0x0000, 0u16).expect_err("empty payload");
    assert_eq!(error.to_string(), "op#0 write 0x0100/pg0000: port (no data) != capture aa @f1");
}

#[test]
fn ctrl_on_a_bulk_op_names_the_direction() {
    let mut device = ReplayDevice::new(vec![DeviceOp::Bulk { data: vec![1, 2, 3], frame: 3 }]);
    let error = device.ctrl_transfer(0x40, 0x05, 0x0100, 0x0000, &[1][..]).expect_err("bulk op");
    assert_eq!(error.to_string(), "op#0: port issued ctrl OUT 0x0100, capture has BULK[3B] @f3");

    let mut device = ReplayDevice::new(vec![DeviceOp::Bulk { data: vec![1], frame: 3 }]);
    let error = device.ctrl_transfer(0xc0, 0x05, 0x0100, 0x0000, 1u16).expect_err("bulk op");
    assert_eq!(error.to_string(), "op#0: port issued ctrl IN 0x0100, capture has BULK[1B] @f3");
}

#[test]
fn bulk_write_checks_and_returns_length() {
    let mut device = ReplayDevice::new(vec![DeviceOp::Bulk { data: vec![1, 2, 3], frame: 9 }]);
    assert_eq!(device.write(0x01, &[1, 2, 3]), Ok(3));
    assert_eq!(device.position(), 1);

    let mut device = ReplayDevice::new(vec![DeviceOp::Bulk { data: vec![1, 2, 3], frame: 9 }]);
    let error = device.write(0x01, &[1, 9, 3]).expect_err("payload");
    assert_eq!(error.to_string(), "op#0 bulk payload differs at byte 1 (len port=3 cap=3) @f9");

    let mut device = ReplayDevice::new(vec![ctrl_out(0x0100, &[0xaa, 0xbb], 1)]);
    let error = device.write(0x01, &[1]).expect_err("not bulk");
    assert_eq!(
        error.to_string(),
        "op#0: port sent bulk[1B], capture has OUT 0x0100/pg0000/2=0xbbaa @f1"
    );
}

#[test]
fn bulk_in_fifo_drains_into_a_typed_timeout() {
    let mut device = ReplayDevice::with_responses(Vec::new(), vec![vec![1, 2], vec![3, 4, 5]]);
    assert_eq!(device.responses_remaining(), 2);
    assert_eq!(device.read(0x84, 512), Ok(vec![1, 2]));
    assert_eq!(device.read(0x84, 512), Ok(vec![3, 4, 5]));
    assert_eq!(device.read(0x84, 512), Err(ReplayReadError::Timeout));
    assert_eq!(device.responses_remaining(), 0);
}

#[test]
fn divergence_is_sticky_and_replayed_on_later_calls() {
    let ops = vec![ctrl_out(0x0100, &[0xaa], 1), ctrl_out(0x0100, &[0xbb], 2)];
    let mut device = ReplayDevice::new(ops);
    let first = device
        .ctrl_transfer(0x40, 0x05, 0x0104, 0x0000, &[0xaa][..])
        .expect_err("address mismatch");
    let second =
        device.ctrl_transfer(0x40, 0x05, 0x0100, 0x0000, &[0xbb][..]).expect_err("still diverged");
    assert_eq!(first, second);
    assert_eq!(device.position(), 1);
    assert_eq!(device.write(0x01, &[]).expect_err("still diverged"), first);
}

#[test]
fn transfer_past_end_of_capture_diverges() {
    let mut device = ReplayDevice::new(Vec::new());
    let error = device.write(0x01, &[1]).expect_err("no ops");
    assert_eq!(error.to_string(), "port issued a transfer past the end of the capture");
}

#[test]
fn merged_capture_replays_through_the_device() {
    let records = vec![
        ctrl_write(1, DEV, 0x0100, &[0xaa]),
        ctrl_complete(1, DEV, &[]),
        bulk_out(2, DEV, 0x01, &[0xde, 0xad]),
        ctrl_read(3, DEV, 0x0104, 1),
        ctrl_complete(3, DEV, &[0x42]),
    ];
    let packets = parse(&records);
    let ctrl = extract_ctrl_ops(&packets, DEV, None, None).expect("ctrl");
    let bulk = extract_bulk_out_ops(&packets, DEV, None);
    let ops = merge_ops_by_frame(&[ctrl, bulk]);
    let mut device = ReplayDevice::new(ops);
    assert_eq!(
        device.ctrl_transfer(0x40, 0x05, 0x0100, 0x0000, &[0xaa][..]),
        Ok(CtrlResponse::Written(1))
    );
    assert_eq!(device.write(0x01, &[0xde, 0xad]), Ok(2));
    assert_eq!(
        device.ctrl_transfer(0xc0, 0x05, 0x0104, 0x0000, 1u16),
        Ok(CtrlResponse::Data(vec![0x42]))
    );
}
