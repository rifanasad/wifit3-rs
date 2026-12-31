//! Waiver ordering and ledger accounting tests.

use super::super::*;
use super::common::*;

#[test]
fn waiver_set_first_covering_waiver_wins_per_kind() {
    let first = Waiver::new("first", "why one")
        .with_match(|op| op.idx == 0)
        .with_sub(|_, op| op.idx == 1)
        .with_extra(|port| port.is_bulk);
    let second = Waiver::new("second", "why two")
        .with_match(|_| true)
        .with_sub(|_, _| true)
        .with_extra(|_| true);
    let set = WaiverSet::with([first, second]);
    assert_eq!(set.waivers().len(), 2);
    let op0 = ctrl_op(0, 1, 0x40, 0x06, 0, 0, &[1]);
    let op1 = ctrl_op(1, 2, 0x40, 0x06, 0, 0, &[2]);
    let op2 = ctrl_op(2, 3, 0x40, 0x06, 0, 0, &[3]);
    assert_eq!(set.first_match(&op0).map(|w| w.name.as_str()), Some("first"));
    assert_eq!(set.first_match(&op2).map(|w| w.name.as_str()), Some("second"));
    let port = port_write(0, &[1]);
    assert_eq!(set.first_sub(&port, &op1).map(|w| w.name.as_str()), Some("first"));
    assert_eq!(set.first_sub(&port, &op2).map(|w| w.name.as_str()), Some("second"));
    let bulk =
        PortCall { is_bulk: true, is_in: false, breq: 0, addr: 0, payload: vec![1], ep: 0x08 };
    assert_eq!(set.first_extra(&bulk).map(|w| w.name.as_str()), Some("first"));
    assert_eq!(set.first_extra(&port).map(|w| w.name.as_str()), Some("second"));

    let mut built = WaiverSet::new();
    built.add(Waiver::new("added", "later").with_match(|_| true));
    assert_eq!(built.first_match(&op0).map(|w| w.name.as_str()), Some("added"));
    assert_eq!(built.waivers()[0].why, "later");
}

#[test]
fn ledger_credits_most_common_and_waiver_buckets() {
    let mut ledger = Ledger::new(10);
    ledger.credit("bringup", 2);
    ledger.credit("tune", 1);
    ledger.credit("bringup", 1);
    ledger.credit("rx", 1);
    assert_eq!(ledger.reproduced, 5);
    assert_eq!(ledger.coverage(), 50.0);
    assert_eq!(ledger.by_handler().len(), 3);
    assert_eq!(ledger.most_common(), vec![("bringup", 3), ("tune", 1), ("rx", 1)]);

    let waiver = Waiver::new("skip", "not emitted").with_match(|_| true);
    let op = ctrl_op(4, 9, 0x40, 0x06, 0, 0, &[1]);
    ledger.waive(&waiver, &op);
    ledger.waive(&waiver, &op);
    ledger.book_extra(&waiver);
    let bucket = ledger.bucket("skip").expect("bucket exists");
    assert_eq!(bucket.ops, vec![4, 4]);
    assert_eq!(bucket.frames, vec![9, 9]);
    assert_eq!(bucket.n_extra, 1);
    assert_eq!(bucket.why, "not emitted");
    assert_eq!(ledger.waived_count(), 3);
    assert_eq!(ledger.extras_count(), 1);
    assert_eq!(ledger.wire_waived(), 2);
    assert!(ledger.bucket("missing").is_none());
}

#[test]
fn ledger_empty_total_coverage_and_extra_only_bucket() {
    let mut ledger = Ledger::new(0);
    assert_eq!(ledger.coverage(), 0.0);
    assert!(ledger.most_common().is_empty());
    let waiver = Waiver::new("extra", "port only").with_extra(|_| true);
    ledger.book_extra(&waiver);
    assert_eq!(ledger.waived_count(), 1);
    assert_eq!(ledger.extras_count(), 1);
    assert_eq!(ledger.wire_waived(), 0);
    assert_eq!(ledger.bucket("extra").expect("bucket").ops, Vec::<usize>::new());
}
