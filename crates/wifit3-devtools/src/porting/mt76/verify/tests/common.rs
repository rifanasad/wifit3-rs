//! Shared builders for the mt76 verify tests.

use std::rc::Rc;

use super::super::{Capture, Op, OpClass, PortCall, reqtype};
use crate::porting::mt76::record::RawRecord;
use crate::porting::testutil::{UsbRecord, setup_packet};

pub(super) const DEV: u8 = 3;

pub(super) fn rec(
    urb: u64,
    submit: bool,
    xfer: u8,
    ep: u8,
    dev: u8,
    setup: Option<[u8; 8]>,
    payload: &[u8],
) -> RawRecord {
    let mut record = UsbRecord::new(urb, submit, xfer, ep, dev);
    if let Some(setup) = setup {
        record = record.setup(setup);
    }
    RawRecord::new(0, record.encode(payload))
}

pub(super) fn ctrl_out(urb: u64, bm: u8, breq: u8, wval: u16, widx: u16, data: &[u8]) -> RawRecord {
    rec(urb, true, 2, 0, DEV, Some(setup_packet(bm, breq, wval, widx, data.len() as u16)), data)
}

pub(super) fn ctrl_submit(
    urb: u64,
    bm: u8,
    breq: u8,
    wval: u16,
    widx: u16,
    wlen: u16,
) -> RawRecord {
    rec(urb, true, 2, 0, DEV, Some(setup_packet(bm, breq, wval, widx, wlen)), &[])
}

pub(super) fn complete(urb: u64, xfer: u8, ep: u8, data: &[u8]) -> RawRecord {
    rec(urb, false, xfer, ep, DEV, None, data)
}

pub(super) fn bulk(urb: u64, submit: bool, ep: u8, data: &[u8]) -> RawRecord {
    rec(urb, submit, 3, ep, DEV, None, data)
}

pub(super) fn ctrl_op(
    idx: usize,
    frame: usize,
    bm: u8,
    breq: u8,
    wval: u16,
    widx: u16,
    data: &[u8],
) -> Op {
    Op {
        idx,
        frame,
        cls: OpClass::Ctrl,
        reqtype: reqtype(bm),
        is_in: bm & 0x80 != 0,
        bm,
        breq,
        wval,
        widx,
        wlen: data.len() as u16,
        ep: 0,
        data: data.to_vec(),
    }
}

pub(super) fn bulk_op(idx: usize, frame: usize, ep: u8, data: &[u8]) -> Op {
    Op {
        idx,
        frame,
        cls: OpClass::Bulk,
        reqtype: "",
        is_in: false,
        bm: 0,
        breq: 0,
        wval: 0,
        widx: 0,
        wlen: 0,
        ep,
        data: data.to_vec(),
    }
}

pub(super) fn capture(ops: Vec<Op>, responses: Vec<Vec<u8>>) -> Capture {
    Capture { dev: DEV, ops: Rc::new(ops), responses }
}

pub(super) fn port_write(addr: u32, data: &[u8]) -> PortCall {
    PortCall { is_bulk: false, is_in: false, breq: 0x06, addr, payload: data.to_vec(), ep: 0 }
}
