//! Extraction, formatting and capture-reading tests.

use super::super::*;
use super::common::*;
use crate::porting::mt76::record::RawRecord;
use crate::porting::testutil::setup_packet;

#[test]
fn detect_card_counts_vendor_multi_requests_and_tie_first_seen() {
    let packets = vec![
        ctrl_out(1, 0x40, 0x06, 0, 0, &[1, 2, 3, 4]),
        rec(2, true, 2, 0, 5, Some(setup_packet(0x00, 0x06, 0, 0, 8)), &[]),
        ctrl_in_submit(3, 0xC0, 0x07, 0, 0, 4),
        rec(4, true, 2, 0, 5, Some(setup_packet(0x20, 0x06, 0, 0, 4)), &[]),
        ctrl_out(5, 0x40, 0x46, 0, 0, &[0]),
        ctrl_out(6, 0x40, 0x06, 0, 0, &[1, 2, 3, 4]),
    ];
    assert_eq!(detect_card(&packets), Some(DEV));
    let tie = vec![
        ctrl_out(1, 0x40, 0x06, 0, 0, &[1]),
        rec(2, true, 2, 0, 9, Some(setup_packet(0x40, 0x07, 0, 0, 4)), &[]),
    ];
    assert_eq!(detect_card(&tie), Some(DEV));
    assert_eq!(detect_card(&[]), None);
}

#[test]
fn extract_demuxes_ctrl_out_and_in_completion_into_order() {
    let packets = vec![
        rec(10, true, 2, 0, DEV, Some(setup_packet(0x00, 0x09, 0, 0, 0)), &[]),
        ctrl_out(11, 0x40, 0x06, 0x1234, 0x5678, &[1, 2, 3, 4]),
        ctrl_in_submit(12, 0xC0, 0x09, 0x0001, 0x0002, 4),
        ctrl_in_complete(12, &[9, 8, 7, 6, 5]),
        ctrl_out(13, 0x20, 0x01, 0x0003, 0x0004, &[0xaa, 0xbb]),
    ];
    let out = extract(&packets, DEV);
    assert_eq!(out.host_ops.len(), 3);
    assert_eq!(
        out.host_ops[0],
        HostOp::Ctrl(CtrlOp {
            dir: CtrlDir::Out,
            breq: 0x06,
            wval: 0x1234,
            widx: 0x5678,
            wlen: 4,
            data: vec![1, 2, 3, 4],
            frame: 2,
        })
    );
    assert_eq!(
        out.host_ops[1],
        HostOp::Ctrl(CtrlOp {
            dir: CtrlDir::In,
            breq: 0x09,
            wval: 0x0001,
            widx: 0x0002,
            wlen: 4,
            data: vec![9, 8, 7, 6],
            frame: 3,
        })
    );
    assert_eq!(
        out.host_ops[2],
        HostOp::Ctrl(CtrlOp {
            dir: CtrlDir::Out,
            breq: 0x01,
            wval: 0x0003,
            widx: 0x0004,
            wlen: 2,
            data: vec![0xaa, 0xbb],
            frame: 5,
        })
    );
    assert!(out.responses.is_empty());
}

#[test]
fn extract_bulk_endpoints_responses_and_lencap() {
    let mut one = bulk(20, true, 0x08, &[1, 2, 3]);
    // Narrow len_cap to 2 while keeping the 3 payload bytes in the record.
    one.bytes[36..40].copy_from_slice(&2u32.to_le_bytes());
    let packets = vec![
        one,
        bulk(21, true, 0x84, &[9; 4]),
        bulk(22, true, 0x03, &[9; 4]),
        bulk(23, true, 0x05, &[4, 5]),
        bulk(24, false, 0x85, &[0xde, 0xad]),
        bulk(25, false, 0x85, &[]),
        bulk(26, false, 0x84, &[1, 2]),
        bulk(27, false, 0x85, &[7]),
    ];
    let out = extract(&packets, DEV);
    assert_eq!(
        out.host_ops,
        vec![
            HostOp::Bulk(BulkOp { ep: 0x08, data: vec![1, 2], frame: 1 }),
            HostOp::Bulk(BulkOp { ep: 0x05, data: vec![4, 5], frame: 4 }),
        ]
    );
    assert_eq!(out.responses, vec![vec![0xde, 0xad], vec![7]]);
}

#[test]
fn extract_ignores_short_records_and_other_devices_but_keeps_frames() {
    let short = RawRecord::new(0, vec![0u8; 47]);
    let other = ctrl_out(30, 0x40, 0x06, 0, 0, &[1, 2, 3, 4]);
    let mut other = other;
    other.bytes[11] = 99;
    let packets = vec![short, other, ctrl_out(31, 0x40, 0x06, 0x000a, 0x000b, &[1, 2, 3, 4])];
    let out = extract(&packets, DEV);
    assert_eq!(out.host_ops.len(), 1);
    match &out.host_ops[0] {
        HostOp::Ctrl(op) => assert_eq!(op.frame, 3),
        _ => panic!("expected ctrl"),
    }
}

#[test]
fn extract_drops_standard_and_keeps_pending_across_other_frames() {
    let packets = vec![
        rec(40, true, 2, 0, DEV, Some(setup_packet(0x00, 0x06, 0, 0, 8)), &[]),
        ctrl_in_submit(41, 0xC0, 0x07, 0x0010, 0x0020, 2),
        ctrl_out(42, 0x40, 0x06, 1, 2, &[7, 7, 7, 7]),
        ctrl_in_complete(41, &[0xca, 0xfe, 0xba, 0xbe]),
    ];
    let out = extract(&packets, DEV);
    assert_eq!(out.host_ops.len(), 2);
    match &out.host_ops[0] {
        HostOp::Ctrl(op) => assert_eq!(op.dir, CtrlDir::Out),
        _ => panic!("expected ctrl"),
    }
    match &out.host_ops[1] {
        HostOp::Ctrl(op) => {
            assert_eq!(op.dir, CtrlDir::In);
            assert_eq!(op.data, vec![0xca, 0xfe]);
            assert_eq!(op.frame, 2);
        }
        _ => panic!("expected ctrl"),
    }
}

#[test]
fn fmt_op_covers_ctrl_read_write_and_bulk() {
    let rd = ctrl_host(CtrlDir::In, 0x07, 0x1234, 0x5678, &[]);
    assert_eq!(fmt_op(&rd), "ctrl-RD breq=0x07 0x12345678 @f7");
    let wr = ctrl_host(CtrlDir::Out, 0x06, 0x0000, 0x0010, &[0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    assert_eq!(fmt_op(&wr), "ctrl-WR breq=0x06 0x00000010=aabbccdd @f7");
    let empty = ctrl_host(CtrlDir::Out, 0x42, 0x0001, 0x0000, &[]);
    assert_eq!(fmt_op(&empty), "ctrl-WR breq=0x42 0x00010000=(no data) @f7");
    assert_eq!(fmt_op(&bulk_host(0x08, &[1, 2])), "bulk-OUT ep=0x08 (2B) @f9");
}
