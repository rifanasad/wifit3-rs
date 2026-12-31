//! Waiver coverage and async-interleave tests for the verify device.

use std::cell::Cell;
use std::rc::Rc;

use super::super::*;
use super::common::*;

#[test]
fn replay_skip_waiver_consumes_before_next_match() {
    let ops =
        vec![ctrl_op(0, 1, 0x40, 0x06, 0, 0, &[0xaa]), ctrl_op(1, 2, 0x40, 0x06, 0, 0, &[0xbb])];
    let ws = WaiverSet::with([
        Waiver::new("boot", "kernel writes while probing").with_match(|op| op.idx == 0)
    ]);
    let mut dev = ReplayDevice::new(ops, vec![], 0, Some(Rc::new(ws)));
    assert_eq!(dev.ctrl_transfer(0x40u8, 0x06, 0, 0, &[0xbb][..]), Ok(CtrlResponse::Written(1)));
    assert_eq!(dev.position(), 2);
    assert_eq!(dev.matched(), 1);
    assert_eq!(dev.waived().len(), 1);
    assert_eq!(dev.waived()[0].name, "boot");
    assert_eq!(dev.waived()[0].why, "kernel writes while probing");
    assert_eq!((dev.waived()[0].op_index, dev.waived()[0].frame), (0, 1));
}

#[test]
fn replay_sub_waiver_accepts_ctrl_divergence_without_credit() {
    let port_ok = Rc::new(Cell::new(false));
    let seen = Rc::clone(&port_ok);
    let ws =
        WaiverSet::with([Waiver::new("sub", "deliberate rewrite").with_sub(move |port, op| {
            seen.set(port.addr == 0x10 && port.is_in == op.is_in && port.breq == 0x06);
            true
        })]);
    let ops = vec![ctrl_op(0, 1, 0x40, 0x06, 0, 0x10, &[0xaa])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, Some(Rc::new(ws)));
    let got = dev.ctrl_transfer(0x40u8, 0x06, 0, 0x10, &[0xbb][..]).unwrap();
    assert_eq!(got, CtrlResponse::Written(1));
    assert!(port_ok.get());
    assert_eq!(dev.matched(), 0);
    assert_eq!(dev.position(), 1);
    assert_eq!(dev.waived().len(), 1);
    assert_eq!(dev.waived()[0].name, "sub");

    let ws = WaiverSet::with([Waiver::new("rd", "read differs").with_sub(|_, _| true)]);
    let ops = vec![ctrl_op(0, 2, 0xC0, 0x07, 0, 0, &[7, 8])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, Some(Rc::new(ws)));
    let got = dev.ctrl_transfer(0xC0u8, 0x07, 0, 1, 2u16).unwrap();
    assert_eq!(got, CtrlResponse::Data(vec![7, 8]));
    assert_eq!(dev.waived().len(), 1);
}

#[test]
fn replay_extra_waiver_emits_without_consuming_wire_op() {
    let ws = WaiverSet::with([Waiver::new("extra", "port does its own reset")
        .with_extra(|port| port.is_bulk && port.ep == 0x09)]);
    let ops = vec![ctrl_op(0, 1, 0x40, 0x06, 0, 0, &[0xbb])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, Some(Rc::new(ws)));
    assert_eq!(dev.write(0x09, &[1, 2, 3]), Ok(3));
    assert_eq!(dev.position(), 0);
    assert_eq!(dev.matched(), 0);
    assert_eq!(dev.extra().len(), 1);
    assert_eq!(dev.extra()[0].name, "extra");
    assert!(dev.waived().is_empty());
    assert_eq!(dev.ctrl_transfer(0x40u8, 0x06, 0, 0, &[0xbb][..]), Ok(CtrlResponse::Written(1)));
    assert_eq!(dev.matched(), 1);
    assert_eq!(dev.extra().len(), 1);
}

#[test]
fn replay_extra_waiver_does_not_mask_a_wire_match_and_handles_reads() {
    let ws = WaiverSet::with([Waiver::new("extra", "covered").with_extra(|_| true)]);
    let ops = vec![bulk_op(0, 1, 0x09, &[1, 2, 3])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, Some(Rc::new(ws)));
    assert_eq!(dev.write(0x09, &[1, 2, 3]), Ok(3));
    assert_eq!(dev.matched(), 1);
    assert!(dev.extra().is_empty());

    let ws = WaiverSet::with([Waiver::new("extra", "covered").with_extra(|port| !port.is_bulk)]);
    let mut dev = ReplayDevice::new(vec![], vec![], 0, Some(Rc::new(ws)));
    let got = dev.ctrl_transfer(0xC0u8, 0x07, 0, 0, 4u16).unwrap();
    assert_eq!(got, CtrlResponse::Data(vec![0, 0, 0, 0]));
    assert_eq!(dev.extra().len(), 1);
    assert_eq!(dev.matched(), 0);
}

#[test]
fn replay_write_sub_waiver_accepts_wrong_endpoint() {
    let ws = WaiverSet::with([Waiver::new("rewrite", "different pipe")
        .with_sub(|port, op| port.is_bulk && port.ep == 0x08 && op.ep == 0x05)]);
    let ops = vec![bulk_op(0, 1, 0x05, &[1, 2])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, Some(Rc::new(ws)));
    assert_eq!(dev.write(0x08, &[9]), Ok(1));
    assert_eq!(dev.matched(), 0);
    assert_eq!(dev.waived().len(), 1);
    assert_eq!(dev.waived()[0].name, "rewrite");
}

#[test]
fn async_interleave_drains_spliced_ops_once() {
    let calls = Rc::new(Cell::new(0usize));
    let seen = Rc::clone(&calls);
    let hook = move |dev: &mut ReplayDevice| -> Result<(), Divergence> {
        seen.set(seen.get() + 1);
        dev.write(0x08, &[9, 9])?;
        Ok(())
    };
    let ops = vec![bulk_op(0, 1, 0x08, &[9, 9]), ctrl_op(1, 2, 0x40, 0x06, 0, 0x10, &[1, 2])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, None);
    dev.set_async_interleave(Some(Box::new(hook)));
    let got = dev.ctrl_transfer(0x40u8, 0x06, 0, 0x10, &[1u8, 2][..]).unwrap();
    assert_eq!(got, CtrlResponse::Written(2));
    assert_eq!(calls.get(), 1);
    assert_eq!(dev.matched(), 2);
    assert_eq!(dev.position(), 2);
}

#[test]
fn async_interleave_is_reentrancy_guarded() {
    let calls = Rc::new(Cell::new(0usize));
    let seen = Rc::clone(&calls);
    let hook = move |dev: &mut ReplayDevice| -> Result<(), Divergence> {
        seen.set(seen.get() + 1);
        dev.ctrl_transfer(0x40u8, 0x06, 1, 0x10, &[1u8][..])?;
        Ok(())
    };
    let ops =
        vec![ctrl_op(0, 1, 0x40, 0x06, 1, 0x10, &[1]), ctrl_op(1, 2, 0x40, 0x06, 1, 0x10, &[2])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, None);
    dev.set_async_interleave(Some(Box::new(hook)));
    let got = dev.ctrl_transfer(0x40u8, 0x06, 1, 0x10, &[2u8][..]).unwrap();
    assert_eq!(got, CtrlResponse::Written(1));
    assert_eq!(calls.get(), 1);
    assert_eq!(dev.matched(), 2);
    assert_eq!(dev.position(), 2);
}

#[test]
fn async_interleave_error_propagates_and_hook_survives() {
    let calls = Rc::new(Cell::new(0usize));
    let seen = Rc::clone(&calls);
    let hook = move |dev: &mut ReplayDevice| -> Result<(), Divergence> {
        let n = seen.get() + 1;
        seen.set(n);
        if n == 1 {
            return Err(Divergence::new("hook failed", None));
        }
        dev.write(0x08, &[9, 9])?;
        Ok(())
    };
    let ops = vec![bulk_op(0, 1, 0x08, &[9, 9]), ctrl_op(1, 2, 0x40, 0x06, 0, 0x10, &[1, 2])];
    let mut dev = ReplayDevice::new(ops, vec![], 0, None);
    dev.set_async_interleave(Some(Box::new(hook)));
    let err = dev.ctrl_transfer(0x40u8, 0x06, 0, 0x10, &[1u8, 2][..]).unwrap_err();
    assert_eq!(err.to_string(), "hook failed");
    assert_eq!(dev.position(), 0);
    let got = dev.ctrl_transfer(0x40u8, 0x06, 0, 0x10, &[1u8, 2][..]).unwrap();
    assert_eq!(got, CtrlResponse::Written(2));
    assert_eq!(calls.get(), 2);
    assert_eq!(dev.position(), 2);
    assert_eq!(dev.matched(), 2);
}
