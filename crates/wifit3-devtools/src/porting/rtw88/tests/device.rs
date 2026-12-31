//! Device-level extraction tests: urb-id pairing, bulk ops, merge, device
//! detection and frame epochs.

use super::support::{
    DEV, OTHER_DEV, bulk_in_complete, bulk_in_submit, bulk_out, bulk_out_complete, ctrl_complete,
    ctrl_read, ctrl_write, parse, standard_ctrl,
};
use crate::porting::rtw88::{
    DeviceOp, Rtw88Error, extract_bulk_in_ops, extract_bulk_out_ops, extract_ctrl_ops,
    find_card_device, frame_epochs, merge_ops_by_frame,
};

fn control_records() -> Vec<Vec<u8>> {
    vec![
        standard_ctrl(0, DEV),
        ctrl_write(1, DEV, 0x0100, &[0xaa, 0xbb]),
        ctrl_read(2, DEV, 0x0200, 2),
        ctrl_complete(2, DEV, &[0x77, 0x88]),
        ctrl_complete(1, DEV, &[]),
        ctrl_write(3, OTHER_DEV, 0x0300, &[0x01]),
    ]
}

#[test]
fn ctrl_ops_pair_reads_by_urb_id_even_when_out_of_order() {
    let packets = parse(&control_records());
    let ops = extract_ctrl_ops(&packets, DEV, None, None).expect("ctrl ops");
    assert_eq!(
        ops,
        vec![
            DeviceOp::CtrlOut {
                breq: 5,
                wval: 0x0100,
                widx: 0,
                width: 2,
                data: vec![0xaa, 0xbb],
                frame: 2,
            },
            DeviceOp::CtrlIn {
                breq: 5,
                wval: 0x0200,
                widx: 0,
                width: 2,
                data: vec![0x77, 0x88],
                frame: 3,
            },
        ]
    );
    assert_eq!(ops[0].frame(), 2);
    assert!(ops[1].is_in());
    assert!(!ops[0].is_bulk());
}

#[test]
fn ctrl_ops_format_matches_baseline() {
    let packets = parse(&control_records());
    let ops = extract_ctrl_ops(&packets, DEV, None, None).expect("ctrl ops");
    assert_eq!(ops[0].format_capture(), "OUT 0x0100/pg0000/2=0xbbaa @f2");
    assert_eq!(ops[1].format_capture(), "IN 0x0200/pg0000/2=0x8877 @f3");
    let empty =
        DeviceOp::CtrlOut { breq: 5, wval: 0x0010, widx: 0, width: 0, data: Vec::new(), frame: 9 };
    assert_eq!(empty.format_capture(), "OUT 0x0010/pg0000/0 (no data) @f9");
    let bulk = DeviceOp::Bulk { data: vec![1, 2], frame: 4 };
    assert_eq!(bulk.format_capture(), "BULK[2B] @f4");
    assert!(bulk.is_bulk());
}

#[test]
fn ctrl_ops_window_and_start_predicate_trim() {
    let packets = parse(&control_records());
    let windowed = extract_ctrl_ops(&packets, DEV, Some((3, 4)), None).expect("windowed");
    assert_eq!(windowed.len(), 1);
    assert_eq!(windowed[0].frame(), 3);

    let predicate = |op: &DeviceOp| matches!(op, DeviceOp::CtrlIn { .. });
    let trimmed = extract_ctrl_ops(&packets, DEV, None, Some(&predicate)).expect("trimmed");
    assert_eq!(trimmed.len(), 1);
    assert!(trimmed[0].is_in());

    let never = |_: &DeviceOp| false;
    let error = extract_ctrl_ops(&packets, DEV, None, Some(&never)).expect_err("no anchor");
    assert!(matches!(error, Rtw88Error::StartAnchorNotFound));
}

#[test]
fn bulk_out_and_in_ops_keep_only_nonempty_payloads() {
    let records = vec![
        bulk_out(1, DEV, 0x01, &[1, 2]),
        bulk_out_complete(1, DEV, 0x01),
        bulk_out(2, DEV, 0x01, &[]),
        bulk_in_submit(3, DEV, 0x04),
        bulk_in_complete(3, DEV, 0x04, &[9, 8, 7]),
        bulk_in_submit(4, DEV, 0x04),
        bulk_in_complete(4, DEV, 0x04, &[]),
        bulk_out(5, OTHER_DEV, 0x01, &[0xff]),
    ];
    let packets = parse(&records);
    let out_ops = extract_bulk_out_ops(&packets, DEV, None);
    assert_eq!(out_ops, vec![DeviceOp::Bulk { data: vec![1, 2], frame: 1 }]);
    let windowed = extract_bulk_out_ops(&packets, DEV, Some((2, 8)));
    assert!(windowed.is_empty());
    let responses = extract_bulk_in_ops(&packets, DEV, None);
    assert_eq!(responses, vec![vec![9, 8, 7]]);
    let none = extract_bulk_in_ops(&packets, DEV, Some((1, 2)));
    assert!(none.is_empty());
}

#[test]
fn merge_sorts_ctrl_and_bulk_ops_by_frame() {
    let records = vec![
        ctrl_write(1, DEV, 0x0100, &[0x11]),
        bulk_out(2, DEV, 0x01, &[0x22]),
        ctrl_write(3, DEV, 0x0104, &[0x33]),
    ];
    let packets = parse(&records);
    let ctrl = extract_ctrl_ops(&packets, DEV, None, None).expect("ctrl");
    let bulk = extract_bulk_out_ops(&packets, DEV, None);
    let merged = merge_ops_by_frame(&[ctrl, bulk]);
    let frames: Vec<usize> = merged.iter().map(DeviceOp::frame).collect();
    assert_eq!(frames, vec![1, 2, 3]);
    assert!(matches!(merged[1], DeviceOp::Bulk { .. }));
}

#[test]
fn find_card_device_picks_most_vendor_traffic_with_first_seen_tie_break() {
    let records = vec![
        ctrl_write(1, DEV, 0x0100, &[1]),
        ctrl_write(2, OTHER_DEV, 0x0100, &[2]),
        ctrl_write(3, DEV, 0x0104, &[3]),
    ];
    let packets = parse(&records);
    assert_eq!(find_card_device(&packets).expect("device"), DEV);

    let tie = vec![ctrl_write(1, OTHER_DEV, 0x0100, &[1]), ctrl_write(2, DEV, 0x0100, &[2])];
    let packets = parse(&tie);
    assert_eq!(find_card_device(&packets).expect("tie"), OTHER_DEV);

    let empty = parse(&[standard_ctrl(1, DEV)]);
    let error = find_card_device(&empty).expect_err("no vendor traffic");
    assert!(matches!(error, Rtw88Error::NoVendorTraffic));
}

#[test]
fn frame_epochs_tracks_capture_timestamps() {
    let packets = parse(&[vec![0u8; 64], vec![0u8; 64]]);
    let (frames, epochs) = frame_epochs(&packets);
    assert_eq!(frames, vec![1, 2]);
    assert!((epochs[0] - 1.0).abs() < 1e-9);
    assert!((epochs[1] - 2.0).abs() < 1e-9);
}
