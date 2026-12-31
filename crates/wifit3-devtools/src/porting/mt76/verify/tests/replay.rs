//! Replay device matching, mismatch and response tests.

use std::rc::Rc;

use super::super::*;
use super::common::*;

#[test]
fn replay_ctrl_read_match_serves_data_and_counts() {
    let ops = vec![ctrl_op(0, 1, 0xC0, 0x07, 0x1234, 0x5678, &[1, 2, 3, 4])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, None);
    assert_eq!(dev.base(), 0);
    assert_eq!(dev.position(), 0);
    let got = dev.ctrl_transfer(0xC0u8, 0x07, 0x1234, 0x5678, 4u16).unwrap();
    assert_eq!(got, CtrlResponse::Data(vec![1, 2, 3, 4]));
    assert_eq!(dev.matched(), 1);
    assert_eq!(dev.position(), 1);
    assert!(dev.peek().is_none());
    assert_eq!(dev.ops().len(), 1);
}

#[test]
fn replay_ctrl_write_matches_and_reports_value_mismatch() {
    let ops = vec![ctrl_op(0, 1, 0x40, 0x06, 0, 0x10, &[1, 2, 3, 4])];
    let mut dev = ReplayDevice::new(ops.clone(), vec![], 0, None);
    let ok = dev.ctrl_transfer(0x40u8, 0x06, 0, 0x10, &[1u8, 2, 3, 4][..]).unwrap();
    assert_eq!(ok, CtrlResponse::Written(4));
    assert_eq!(dev.matched(), 1);

    let mut dev = ReplayDevice::new(ops, vec![], 0, None);
    let err = dev.ctrl_transfer(0x40u8, 0x06, 0, 0x10, &[1u8, 2, 9, 4][..]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: WRITE 0x00000010 value mismatch: port 01020904 vs wire 01020304 @f1"
    );
    assert_eq!(err.op_index, Some(0));
    assert_eq!(dev.matched(), 0);

    let ops = vec![ctrl_op(0, 2, 0x40, 0x42, 1, 0, &[0xaa])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, None);
    let err = dev.ctrl_transfer(0x40u8, 0x42, 1, 0, 0u16).unwrap_err();
    assert_eq!(err.to_string(), "op #0: WRITE 0x00010000 value mismatch: port () vs wire aa @f2");

    let ops = vec![ctrl_op(0, 3, 0x40, 0x06, 0, 0, &[0, 0])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, None);
    assert_eq!(dev.ctrl_transfer(0x40u8, 0x06, 0, 0, 2u16), Ok(CtrlResponse::Written(2)));
}

#[test]
fn replay_ctrl_header_and_kind_mismatches_carry_op_index() {
    let mut dev = ReplayDevice::new(vec![bulk_op(0, 1, 0x08, &[1])], vec![], 0, None);
    let err = dev.ctrl_transfer(0x40u8, 0x06, 0, 0, 1u16).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: port WR breq=0x06 0x00000000, wire has bulk-OUT ep=0x08 (1B 01...) @f1"
    );
    assert_eq!(err.op_index, Some(0));

    let mut dev = ReplayDevice::new(vec![ctrl_op(0, 2, 0xC0, 0x07, 0, 0, &[9])], vec![], 0, None);
    let err = dev.ctrl_transfer(0x40u8, 0x07, 0, 0, 0u16).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: port WR breq=0x07 0x00000000, wire has ctrl-RD [vend] breq=0x07 0x00000000 @f2"
    );

    let mut dev = ReplayDevice::new(vec![ctrl_op(0, 3, 0xC0, 0x07, 1, 2, &[])], vec![], 0, None);
    let err = dev.ctrl_transfer(0xC0u8, 0x09, 1, 2, 0u16).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: port RD breq=0x09 0x00010002, wire has ctrl-RD [vend] breq=0x07 0x00010002 @f3"
    );
}

#[test]
fn replay_write_matches_and_byte_mismatch_messages() {
    let ops = vec![bulk_op(0, 4, 0x08, &[1, 2, 3, 4])];
    let mut dev = ReplayDevice::new(ops.clone(), vec![], 0, None);
    assert_eq!(dev.write(0x08, &[1, 2, 3, 4]), Ok(4));
    assert_eq!(dev.matched(), 1);

    let mut dev = ReplayDevice::new(ops, vec![], 0, None);
    let err = dev.write(0x08, &[1, 2, 9, 4, 5]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: bulk-OUT ep=0x08 byte 2: port 090405 vs wire 0304 (len 5 vs 4) @f4"
    );
    assert_eq!(err.op_index, Some(0));

    let mut dev = ReplayDevice::new(vec![bulk_op(0, 2, 0x08, &[1, 2])], vec![], 0, None);
    let err = dev.write(0x08, &[1, 2, 3]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: bulk-OUT ep=0x08 byte 2: port 03 vs wire - (len 3 vs 2) @f2"
    );

    let mut dev = ReplayDevice::new(vec![bulk_op(0, 3, 0x08, &[1, 2, 3])], vec![], 0, None);
    let err = dev.write(0x08, &[1, 2]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: bulk-OUT ep=0x08 byte 2: port - vs wire 03 (len 2 vs 3) @f3"
    );
}

#[test]
fn replay_write_kind_and_endpoint_mismatches() {
    let ops = vec![ctrl_op(0, 1, 0x40, 0x06, 0, 0, &[1, 2])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, None);
    let err = dev.write(0x08, &[1, 2]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #0: port bulk-OUT ep=0x08 (2B), wire has ctrl-WR [vend] breq=0x06 0x00000000=0102 @f1"
    );

    let ops = vec![bulk_op(1, 2, 0x05, &[1, 2])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, None);
    let err = dev.write(0x08, &[1, 2]).unwrap_err();
    assert_eq!(
        err.to_string(),
        "op #1: port bulk-OUT ep=0x08 (2B), wire has bulk-OUT ep=0x05 (2B 0102...) @f2"
    );
    assert_eq!(err.op_index, Some(1));
}

#[test]
fn replay_read_serves_responses_in_order_and_exhaustion() {
    let mut dev = ReplayDevice::new(vec![], vec![vec![1, 2], vec![3]], 0, None);
    assert_eq!(dev.response_position(), 0);
    assert_eq!(dev.read(0x84, 0), Ok(vec![1, 2]));
    assert_eq!(dev.read(0x85, 64), Ok(vec![3]));
    assert_eq!(dev.response_position(), 2);
    let err = dev.read(0x85, 64).unwrap_err();
    assert_eq!(err.to_string(), "port awaited a device-to-host response the wire never carried");
    assert_eq!(err.op_index, None);
}

#[test]
fn replay_past_end_reports_local_index_and_absolute_op_index() {
    let mut dev = ReplayDevice::new(vec![], vec![], 7, None);
    let err = dev.ctrl_transfer(0x40u8, 0x06, 0, 0, 0u16).unwrap_err();
    assert_eq!(err.to_string(), "port issued an op past the end of the walk (local op #0)");
    assert_eq!(err.op_index, Some(7));

    let ops = vec![ctrl_op(0, 1, 0x40, 0x06, 0, 0, &[1])];
    let skip = WaiverSet::with([Waiver::new("skip", "boot").with_match(|op| op.idx == 0)]);
    let mut dev = ReplayDevice::new(ops, vec![], 5, Some(Rc::new(skip)));
    let err = dev.ctrl_transfer(0x40u8, 0x06, 0, 0, 1u16).unwrap_err();
    assert_eq!(err.to_string(), "port issued an op past the end of the walk (local op #1)");
    assert_eq!(err.op_index, Some(6));
    assert_eq!(dev.waived().len(), 1);
}

#[test]
fn replay_fake_usb_device_surface() {
    let ops = vec![ctrl_op(0, 1, 0xC0, 0x07, 0, 0, &[4])];
    let waivers = Rc::new(WaiverSet::new());
    let mut dev = ReplayDevice::new(ops, vec![vec![9]], 3, Some(Rc::clone(&waivers)));
    assert_eq!(
        dev.get_active_configuration(),
        vec![FakeInterface { b_interface_class: 0xFF, b_interface_number: 0 }]
    );
    assert!(!dev.is_kernel_driver_active(0));
    dev.detach_kernel_driver(0);
    dev.clear_halt(0x85);
    dev.set_configuration();
    assert_eq!(dev.base(), 3);
    assert_eq!(dev.ops().len(), 1);
    assert!(dev.waivers().is_some());
    assert!(dev.waived().is_empty());
    assert!(dev.extra().is_empty());
    assert_eq!(dev.next_matchable().map(|op| op.idx), Some(0));
    assert_eq!(dev.peek().map(|op| op.idx), Some(0));
}
