//! `ReplayTransport` tests: recording reads, byte-checking writes and bulk,
//! divergence messages and the interleave hook.

use std::cell::RefCell;
use std::rc::Rc;

use crate::porting::rtw88::{RegOp, ReplayTransport};

fn write_op(addr: u16, width: u16, value: &[u8], frame: usize) -> RegOp {
    RegOp::Write { addr, width, value: value.to_vec(), frame }
}

fn read_op(addr: u16, width: u16, value: &[u8], frame: usize) -> RegOp {
    RegOp::Read { addr, width, value: value.to_vec(), frame }
}

#[test]
fn replays_a_full_successful_sequence() {
    let ops = vec![
        read_op(0x0010, 1, &[0x12], 1),
        write_op(0x0020, 2, &[0x34, 0x12], 2),
        RegOp::Bulk { data: vec![1, 2, 3], frame: 3 },
        write_op(0x0030, 4, &[0xaa, 0x00, 0x00, 0x00], 4),
        read_op(0x0040, 4, &[1, 0, 0, 0], 5),
    ];
    let mut transport = ReplayTransport::new(ops);
    assert_eq!(transport.position(), 0);
    assert_eq!(transport.remaining(), 5);
    assert_eq!(transport.read8(0x0010).expect("read8"), 0x12);
    assert_eq!(transport.write16(0x0020, 0x1234), Ok(()));
    assert_eq!(transport.bulk_out(&[1, 2, 3]), Ok(()));
    assert_eq!(transport.write_n(0x0030, &[0xaa, 0x00, 0x00, 0x00]), Ok(()));
    assert_eq!(transport.read32(0x0040).expect("read32"), 1);
    assert_eq!(transport.position(), 5);
    assert_eq!(transport.remaining(), 0);
}

#[test]
fn write8_masks_the_value_and_write_block_aliases_write_n() {
    let ops = vec![write_op(0x0001, 1, &[0xff], 1), write_op(0x0002, 2, &[0xaa, 0xbb], 2)];
    let mut transport = ReplayTransport::new(ops);
    assert_eq!(transport.write8(0x0001, 0x1ff), Ok(()));
    assert_eq!(transport.write_block(0x0002, &[0xaa, 0xbb]), Ok(()));
}

#[test]
fn read_mismatch_reports_op_index_and_frame() {
    let mut transport = ReplayTransport::new(vec![write_op(0x0020, 1, &[0xaa], 7)]);
    let error = transport.read8(0x0020).expect_err("read on write");
    assert_eq!(error.to_string(), "op#0 frame 7: port read 0x0020/1, capture has W 0x0020/1=0xaa");
}

#[test]
fn write_mismatch_prints_both_values() {
    let mut transport = ReplayTransport::new(vec![write_op(0x0020, 2, &[0x00, 0x01], 2)]);
    let error = transport.write16(0x0020, 0x0200).expect_err("wrong value");
    assert_eq!(
        error.to_string(),
        "op#0 frame 2: port wrote 0x0020/2=0x0200, capture has W 0x0020/2=0x0100"
    );
}

#[test]
fn reading_past_the_end_is_a_divergence() {
    let mut transport = ReplayTransport::new(Vec::new());
    let error = transport.read8(0x0010).expect_err("no ops");
    assert_eq!(error.to_string(), "port emitted extra read(0x0010/1) past end of capture");

    let error = transport.bulk_out(&[1]).expect_err("no ops");
    assert_eq!(error.to_string(), "port emitted extra bulk[1B] past end of capture");
}

#[test]
fn write_n_reports_width_and_payload_differences() {
    let ops = vec![write_op(0x0030, 4, &[1, 2, 3, 4], 5)];
    let mut transport = ReplayTransport::new(ops.clone());
    let error = transport.write_n(0x0030, &[1, 2]).expect_err("width");
    assert_eq!(
        error.to_string(),
        "op#0 frame 5: port wrote 0x0030/2B, capture has W 0x0030/4=0x04030201"
    );

    let mut transport = ReplayTransport::new(ops);
    let error = transport.write_n(0x0030, &[1, 2, 9, 4]).expect_err("payload");
    assert_eq!(error.to_string(), "op#0 frame 5: writeN payload differs at byte 2 (0x0030, 4B)");
}

#[test]
fn bulk_out_reports_wrong_kind_and_payload_difference() {
    let mut transport = ReplayTransport::new(vec![RegOp::Bulk { data: vec![1, 2, 3], frame: 9 }]);
    let error = transport.bulk_out(&[1, 9, 3]).expect_err("payload");
    assert_eq!(
        error.to_string(),
        "op#0 frame 9: bulk payload differs at byte 1 (len port=3 cap=3)"
    );

    let mut transport = ReplayTransport::new(vec![write_op(0x0001, 1, &[0xaa], 4)]);
    let error = transport.bulk_out(&[1]).expect_err("not bulk");
    assert_eq!(error.to_string(), "op#0 frame 4: port sent bulk[1B], capture has W 0x0001/1=0xaa");
}

#[test]
fn interleave_hook_runs_before_register_ops_only() {
    let seen = Rc::new(RefCell::new(Vec::new()));
    let sink = Rc::clone(&seen);
    let mut transport = ReplayTransport::new(vec![
        read_op(0x0010, 1, &[0x12], 1),
        write_op(0x0020, 2, &[0x34, 0x12], 2),
        write_op(0x0030, 1, &[0x55], 3),
    ]);
    transport.set_interleave(move |addr| sink.borrow_mut().push(addr));
    assert_eq!(transport.read8(0x0010).expect("read"), 0x12);
    assert_eq!(transport.write16(0x0020, 0x1234), Ok(()));
    assert_eq!(transport.write_n(0x0030, &[0x55]), Ok(()));
    assert_eq!(*seen.borrow(), vec![0x0010, 0x0020]);
}
