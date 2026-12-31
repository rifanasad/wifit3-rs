//! Walk cursor, handler driving, divergence and response-continuation tests.

use super::super::*;
use super::common::*;

#[test]
fn walk_peek_matchable_waive_and_done() {
    let ops = vec![
        ctrl_op(0, 1, 0x40, 0x06, 0, 0, &[0]),
        ctrl_op(1, 2, 0xC0, 0x07, 0, 0, &[0x11]),
        ctrl_op(2, 3, 0x40, 0x06, 0, 0, &[2]),
    ];
    let ws =
        WaiverSet::with([Waiver::new("skip", "probe").with_match(|op| op.idx == 0 || op.idx == 2)]);
    let mut walk = Walk::new(capture(ops, vec![]), Some(ws), false);
    assert_eq!(walk.ops().len(), 3);
    assert_eq!(walk.peek().map(|op| op.idx), Some(0));
    assert_eq!(walk.peek_matchable().map(|op| op.idx), Some(1));
    assert!(!walk.done());
    assert_eq!(walk.waive_own(Some(1)), 1);
    assert_eq!(walk.i, 1);
    assert_eq!(walk.ledger.waived_count(), 1);
    let other = WaiverSet::with([Waiver::new("skip2", "probe2").with_match(|op| op.idx == 0)]);
    assert_eq!(walk.waive(&other, None), 0);
    walk.run::<(), &'static str>("read", |dev| {
        let got = dev.ctrl_transfer(0xC0u8, 0x07, 0, 0, 1u16)?;
        assert_eq!(got, CtrlResponse::Data(vec![0x11]));
        Ok(())
    })
    .unwrap();
    assert_eq!(walk.i, 2);
    assert_eq!(walk.ledger.reproduced, 1);
    assert_eq!(walk.waive_own(None), 1);
    assert!(walk.done());
    assert!(walk.peek().is_none());
    assert!(walk.peek_matchable().is_none());
    assert_eq!(walk.ledger.waived_count(), 2);
    assert_eq!(walk.ledger.coverage(), 100.0 * 1.0 / 3.0);
}

#[test]
fn walk_run_credits_handler_label_and_advances_cursor() {
    let ops = vec![ctrl_op(0, 1, 0xC0, 0x07, 0, 0, &[1, 2]), bulk_op(1, 2, 0x08, &[3, 4])];
    let mut walk = Walk::new(capture(ops, vec![]), None, false);
    let out = walk
        .run::<usize, &'static str>("bringup", |dev| {
            let data = match dev.ctrl_transfer(0xC0u8, 0x07, 0, 0, 2u16)? {
                CtrlResponse::Data(data) => data,
                CtrlResponse::Written(_) => panic!("expected read data"),
            };
            let written = dev.write(0x08, &[3, 4])?;
            Ok(data.len() + written)
        })
        .unwrap();
    assert_eq!(out, 4);
    assert_eq!(walk.i, 2);
    assert!(walk.done());
    assert_eq!(walk.ledger.reproduced, 2);
    assert_eq!(walk.ledger.coverage(), 100.0);
    assert_eq!(walk.ledger.by_handler(), &[("bringup".to_string(), 2)]);
    assert!(walk.ledger.frontier.is_none());
}

#[test]
fn walk_divergence_sets_frontier_rewinds_one_and_keeps_credit() {
    let ops = vec![
        ctrl_op(0, 1, 0xC0, 0x07, 0, 0, &[1, 2]),
        ctrl_op(1, 2, 0x40, 0x06, 0, 0x10, &[0xaa]),
        ctrl_op(2, 3, 0x40, 0x06, 0, 0x10, &[0xbb]),
    ];
    let mut walk = Walk::new(capture(ops, vec![]), None, false);
    let err = walk
        .run::<(), &'static str>("bringup", |dev| {
            let _ = dev.ctrl_transfer(0xC0u8, 0x07, 0, 0, 2u16)?;
            dev.ctrl_transfer(0x40u8, 0x06, 0, 0x10, &[0xbb][..])?;
            Ok(())
        })
        .unwrap_err();
    let WalkError::Divergence(div) = err else {
        panic!("expected divergence");
    };
    assert_eq!(div.op_index, Some(1));
    assert_eq!(div.message, "op #1: WRITE 0x00000010 value mismatch: port bb vs wire aa @f2");
    assert_eq!(walk.i, 1);
    assert_eq!(walk.ledger.reproduced, 1);
    assert_eq!(walk.ledger.frontier.as_ref().map(|op| op.idx), Some(1));
    assert_eq!(walk.ledger.frontier_reason, div.message);
    assert_eq!(walk.peek().map(|op| op.idx), Some(1));
}

#[test]
fn walk_divergence_on_first_op_leaves_cursor_at_zero() {
    let ops = vec![ctrl_op(0, 1, 0x40, 0x06, 0, 0, &[0xaa])];
    let mut walk = Walk::new(capture(ops, vec![]), None, false);
    let err = walk
        .run::<(), &'static str>("bringup", |dev| {
            dev.ctrl_transfer(0x40u8, 0x06, 0, 0, &[0xbb][..])?;
            Ok(())
        })
        .unwrap_err();
    assert!(matches!(err, WalkError::Divergence(_)));
    assert_eq!(walk.i, 0);
    assert_eq!(walk.ledger.frontier.as_ref().map(|op| op.idx), Some(0));
    assert_eq!(walk.ledger.reproduced, 0);
}

#[test]
fn walk_handler_error_advances_without_frontier() {
    let ops = vec![ctrl_op(0, 1, 0xC0, 0x07, 0, 0, &[1]), ctrl_op(1, 2, 0xC0, 0x07, 0, 1, &[2])];
    let mut walk = Walk::new(capture(ops, vec![]), None, false);
    let err = walk
        .run::<(), &'static str>("bringup", |dev| {
            let _ = dev.ctrl_transfer(0xC0u8, 0x07, 0, 0, 1u16)?;
            Err(WalkError::Handler("driver bug"))
        })
        .unwrap_err();
    assert_eq!(err, WalkError::Handler("driver bug"));
    assert_eq!(walk.i, 1);
    assert_eq!(walk.ledger.reproduced, 1);
    assert!(walk.ledger.frontier.is_none());
}

#[test]
fn walk_continue_responses_carries_position_across_phases() {
    let responses = vec![vec![1, 2], vec![3, 4]];
    let mut walk = Walk::new(capture(vec![], responses), None, true);
    let first = walk
        .run_with::<Vec<u8>, &'static str>("phase1", true, None, |dev| Ok(dev.read(0x85, 2)?))
        .unwrap();
    assert_eq!(first, vec![1, 2]);
    assert_eq!(walk.resp_i, 1);
    let second = walk
        .run_with::<Vec<u8>, &'static str>("phase2", true, None, |dev| Ok(dev.read(0x85, 2)?))
        .unwrap();
    assert_eq!(second, vec![3, 4]);
    assert_eq!(walk.resp_i, 2);
    let third = walk
        .run_with::<Vec<u8>, &'static str>("phase3", true, None, |dev| Ok(dev.read(0x85, 2)?))
        .unwrap_err();
    assert!(matches!(third, WalkError::Divergence(_)));
    assert_eq!(walk.resp_i, 2);
}

#[test]
fn walk_without_feed_responses_has_no_input_and_device_inherits_state() {
    let ops = vec![ctrl_op(0, 1, 0xC0, 0x07, 0, 0, &[1]), ctrl_op(1, 2, 0xC0, 0x07, 0, 0, &[2])];
    let mut walk = Walk::new(capture(ops, vec![vec![1, 2]]), None, false);
    let err = walk
        .run_with::<Vec<u8>, &'static str>("read", false, None, |dev| Ok(dev.read(0x85, 2)?))
        .unwrap_err();
    assert!(matches!(err, WalkError::Divergence(_)));
    assert_eq!(walk.resp_i, 0);
    walk.run::<(), &'static str>("noop", |_dev| Ok(())).unwrap();
    assert_eq!(walk.i, 0);
    let dev = walk.make_device(true, None);
    assert_eq!(dev.base(), 0);
    assert_eq!(dev.ops().len(), 2);
    assert!(dev.waivers().is_some());
    assert_eq!(dev.peek().map(|op| op.idx), Some(0));
}
