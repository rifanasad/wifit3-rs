//! `extract_ops` tests: ordering, completion pairing, windows, start trim.

use super::support::{
    DEV, OTHER_DEV, bulk_out, bulk_out_complete, ctrl_complete, ctrl_read, ctrl_write, parse,
    standard_ctrl,
};
use crate::porting::rtw88::{RegOp, Rtw88Error, extract_ops};

fn sample_records() -> Vec<Vec<u8>> {
    vec![
        standard_ctrl(0, DEV),
        ctrl_write(1, DEV, 0x0100, &[0xaa, 0xbb]),
        ctrl_complete(1, DEV, &[]),
        ctrl_read(2, DEV, 0x0104, 1),
        bulk_out_complete(2, DEV, 0x01),
        ctrl_complete(2, DEV, &[0x5a]),
        bulk_out(3, DEV, 0x01, &[1, 2, 3]),
        bulk_out_complete(3, DEV, 0x01),
        ctrl_write(4, OTHER_DEV, 0x0200, &[0xff]),
    ]
}

#[test]
fn extracts_writes_reads_and_bulk_in_frame_order() {
    let packets = parse(&sample_records());
    let ops = extract_ops(&packets, DEV, None, None).expect("ops should extract");
    assert_eq!(
        ops,
        vec![
            RegOp::Write { addr: 0x0100, width: 2, value: vec![0xaa, 0xbb], frame: 2 },
            RegOp::Read { addr: 0x0104, width: 1, value: vec![0x5a], frame: 4 },
            RegOp::Bulk { data: vec![1, 2, 3], frame: 7 },
        ]
    );
    assert_eq!(ops[0].frame(), 2);
    assert_eq!(ops[0].addr(), Some(0x0100));
    assert_eq!(ops[0].value_u64(), Some(0xbbaa));
    assert_eq!(ops[1].value_u64(), Some(0x5a));
    assert_eq!(ops[2].addr(), None);
    assert_eq!(ops[2].value_u64(), None);
}

#[test]
fn formats_ops_like_the_baseline() {
    let packets = parse(&sample_records());
    let ops = extract_ops(&packets, DEV, None, None).expect("ops");
    assert_eq!(ops[0].format_capture(), "W 0x0100/2=0xbbaa");
    assert_eq!(ops[1].format_capture(), "R 0x0104/1=0x5a");
    assert_eq!(ops[2].format_capture(), "bulk[3B]");
}

#[test]
fn start_addr_trims_the_preamble_and_missing_addr_is_typed() {
    let packets = parse(&sample_records());
    let ops = extract_ops(&packets, DEV, None, Some(0x0104)).expect("trimmed ops");
    assert_eq!(ops.len(), 2);
    assert_eq!(ops[0].addr(), Some(0x0104));
    assert_eq!(ops[1], RegOp::Bulk { data: vec![1, 2, 3], frame: 7 });

    let error = extract_ops(&packets, DEV, None, Some(0x9999)).expect_err("missing addr");
    assert!(matches!(error, Rtw88Error::StartRegisterNotFound { addr: 0x9999 }));
}

#[test]
fn window_is_inclusive_and_crops_unpaired_reads() {
    let packets = parse(&sample_records());
    let ops = extract_ops(&packets, DEV, Some((3, 6)), None).expect("windowed ops");
    assert_eq!(ops, vec![RegOp::Read { addr: 0x0104, width: 1, value: vec![0x5a], frame: 4 }]);

    // Frames 4..=5 hold the read submit (frame 4) and a bulk completion
    // (frame 5); the control completion on frame 6 falls outside the window,
    // so the read stays unpaired exactly as with the tshark frame filter.
    let cropped = extract_ops(&packets, DEV, Some((4, 5)), None).expect("cropped ops");
    assert!(cropped.is_empty());

    let empty = extract_ops(&packets, DEV, Some((50, 60)), None).expect("empty window");
    assert!(empty.is_empty());
}

#[test]
fn read_completion_ignores_interleaved_bulk_completion() {
    let records = vec![
        ctrl_read(7, DEV, 0x0300, 2),
        bulk_out_complete(8, DEV, 0x01),
        ctrl_complete(7, DEV, &[0x34, 0x12]),
    ];
    let packets = parse(&records);
    let ops = extract_ops(&packets, DEV, None, None).expect("ops");
    assert_eq!(
        ops,
        vec![RegOp::Read { addr: 0x0300, width: 2, value: vec![0x34, 0x12], frame: 1 }]
    );
    assert_eq!(ops[0].value_u64(), Some(0x1234));
}

#[test]
fn bulk_out_submit_uses_its_payload_even_when_empty() {
    let records = vec![bulk_out(1, DEV, 0x01, &[9, 8]), bulk_out(2, DEV, 0x01, &[])];
    let packets = parse(&records);
    let ops = extract_ops(&packets, DEV, None, None).expect("ops");
    assert_eq!(
        ops,
        vec![
            RegOp::Bulk { data: vec![9, 8], frame: 1 },
            RegOp::Bulk { data: Vec::new(), frame: 2 },
        ]
    );
}
