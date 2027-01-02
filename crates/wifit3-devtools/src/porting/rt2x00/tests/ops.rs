//! rt2x00 op extraction tests: card detection, ctrl pairing, windows and
//! bulk-OUT extraction.

use super::support::{
    DEV, OTHER_DEV, bulk_in_complete, bulk_out, bulk_out_complete_data, ctrl_complete, ctrl_read,
    ctrl_write, ctrl_write_value, parse, standard_descriptor,
};
use crate::porting::rt2x00::{
    CtrlDir, REQ_EEPROM_READ, REQ_MULTI_READ, REQ_MULTI_WRITE, Rt2x00Error, extract_bulk_out,
    extract_ops, find_card_device,
};

fn sample_records() -> Vec<Vec<u8>> {
    vec![
        ctrl_write(0x10, DEV, REQ_MULTI_WRITE, 0x0100, &[0x11, 0x22]),
        ctrl_complete(0x10, DEV, &[]),
        ctrl_read(0x11, DEV, REQ_MULTI_READ, 0x0104, 2),
        ctrl_complete(0x11, DEV, &[0x34, 0x12]),
        ctrl_write_value(0x12, DEV, 1, 0x0002),
        standard_descriptor(0x13, DEV),
        ctrl_write(0x14, DEV, REQ_MULTI_WRITE, 0x0120, &[]),
        ctrl_write(0x15, OTHER_DEV, REQ_MULTI_WRITE, 0x0100, &[0xff]),
        ctrl_read(0x16, DEV, REQ_EEPROM_READ, 0, 2),
        ctrl_complete(0x16, DEV, &[0xaa, 0xbb]),
    ]
}

#[test]
fn extracts_writes_reads_single_ops_and_skips_standard_requests() {
    let packets = parse(&sample_records());
    let ops = extract_ops(&packets, DEV, None, None).expect("ops");
    assert_eq!(ops.len(), 5);

    assert_eq!(
        ops[0],
        crate::porting::rt2x00::CtrlOp {
            dir: CtrlDir::Out,
            breq: REQ_MULTI_WRITE,
            wval: 0,
            addr: 0x0100,
            width: 2,
            data: vec![0x11, 0x22],
            frame: 1,
        }
    );
    assert_eq!(ops[0].format_capture(), "OUT req6 0x0100=0x2211 @f1");

    assert_eq!(ops[1].dir, CtrlDir::In);
    assert_eq!(ops[1].breq, REQ_MULTI_READ);
    assert_eq!(ops[1].addr, 0x0104);
    assert_eq!(ops[1].width, 2);
    assert_eq!(ops[1].data, vec![0x34, 0x12]);
    assert_eq!(ops[1].frame, 3);
    assert_eq!(ops[1].format_capture(), "IN req7 0x0104=0x1234 @f3");

    assert_eq!(ops[2].dir, CtrlDir::Out);
    assert_eq!(ops[2].breq, 1);
    assert_eq!(ops[2].wval, 2);
    assert_eq!(ops[2].width, 0);
    assert!(ops[2].data.is_empty());
    assert_eq!(ops[2].format_capture(), "OUT req1 0x0000 wVal=0x0002 @f5");

    assert_eq!(ops[3].addr, 0x0120);
    assert!(ops[3].data.is_empty());
    assert_eq!(ops[3].format_capture(), "OUT req6 0x0120 wVal=0x0000 @f7");

    assert_eq!(ops[4].dir, CtrlDir::In);
    assert_eq!(ops[4].breq, REQ_EEPROM_READ);
    assert_eq!(ops[4].data, vec![0xaa, 0xbb]);
    assert_eq!(ops[4].frame, 9);
}

#[test]
fn window_is_inclusive_and_crops_unpaired_reads() {
    let packets = parse(&sample_records());
    let ops = extract_ops(&packets, DEV, Some((3, 5)), None).expect("windowed ops");
    assert_eq!(ops.len(), 2);
    assert_eq!(ops[0].frame, 3);
    assert_eq!(ops[1].frame, 5);

    // Frame 4 (completion) is outside 3..=3, so the read stays unpaired and
    // is dropped exactly like the baseline's tshark frame filter.
    let cropped = extract_ops(&packets, DEV, Some((3, 3)), None).expect("cropped ops");
    assert!(cropped.is_empty());

    let empty = extract_ops(&packets, DEV, Some((50, 60)), None).expect("empty window");
    assert!(empty.is_empty());
}

#[test]
fn start_predicate_trims_and_missing_anchor_is_typed() {
    let packets = parse(&sample_records());
    let trimmed = extract_ops(&packets, DEV, None, Some(&|op| op.addr == 0x0120)).expect("trim");
    assert_eq!(trimmed.len(), 2);
    assert_eq!(trimmed[0].frame, 7);
    assert_eq!(trimmed[1].frame, 9);

    let missing = extract_ops(&packets, DEV, None, Some(&|op| op.addr == 0xffff))
        .expect_err("missing anchor");
    assert!(matches!(missing, Rt2x00Error::StartAnchorNotFound));
}

#[test]
fn find_card_device_counts_vendor_multi_requests_and_ignores_standard() {
    let records = vec![
        standard_descriptor(1, OTHER_DEV),
        standard_descriptor(2, OTHER_DEV),
        standard_descriptor(3, OTHER_DEV),
        ctrl_write(4, OTHER_DEV, REQ_MULTI_WRITE, 0x0100, &[1]),
        ctrl_write(5, DEV, REQ_MULTI_WRITE, 0x0100, &[1]),
        ctrl_read(6, DEV, REQ_MULTI_READ, 0x0104, 2),
    ];
    let packets = parse(&records);
    assert_eq!(find_card_device(&packets).expect("card"), DEV);

    // Tie goes to the device first seen.
    let tied = parse(&[
        ctrl_write(1, OTHER_DEV, REQ_MULTI_WRITE, 0x0100, &[1]),
        ctrl_write(2, DEV, REQ_MULTI_WRITE, 0x0100, &[1]),
    ]);
    assert_eq!(find_card_device(&tied).expect("tie"), OTHER_DEV);

    let none = parse(&[standard_descriptor(1, DEV)]);
    assert!(matches!(find_card_device(&none).expect_err("no traffic"), Rt2x00Error::NoCardTraffic));
}

#[test]
fn extracts_nonempty_bulk_out_submissions_per_device() {
    let records = vec![
        bulk_out(1, DEV, 1, &[1, 2, 3]),
        bulk_out(2, DEV, 1, &[]),
        bulk_in_complete(3, DEV, 1, &[9]),
        bulk_out(4, OTHER_DEV, 1, &[4]),
        bulk_out(5, DEV, 2, &[5, 6]),
        bulk_out_complete_data(6, DEV, 1, &[7]),
    ];
    let packets = parse(&records);
    let ops = extract_bulk_out(&packets, DEV);
    assert_eq!(ops.len(), 3);
    assert_eq!(ops[0].ep, 1);
    assert_eq!(ops[0].data, vec![1, 2, 3]);
    assert_eq!(ops[0].frame, 1);
    assert_eq!(ops[1].ep, 2);
    assert_eq!(ops[1].data, vec![5, 6]);
    assert_eq!(ops[1].frame, 5);
    // Baseline parity: bulk extraction does not filter urb type, so a
    // completion carrying `usb.capdata` is included too.
    assert_eq!(ops[2].ep, 1);
    assert_eq!(ops[2].data, vec![7]);
    assert_eq!(ops[2].frame, 6);

    assert!(extract_bulk_out(&packets, 9).is_empty());
}
