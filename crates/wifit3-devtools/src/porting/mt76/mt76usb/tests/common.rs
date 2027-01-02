//! Shared builders for the mt76usb tests.

use super::super::{BulkOp, CtrlDir, CtrlOp, HostOp};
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

pub(super) fn ctrl_in_submit(
    urb: u64,
    bm: u8,
    breq: u8,
    wval: u16,
    widx: u16,
    wlen: u16,
) -> RawRecord {
    rec(urb, true, 2, 0, DEV, Some(setup_packet(bm, breq, wval, widx, wlen)), &[])
}

pub(super) fn ctrl_in_complete(urb: u64, data: &[u8]) -> RawRecord {
    rec(urb, false, 2, 0, DEV, None, data)
}

pub(super) fn bulk(urb: u64, submit: bool, ep: u8, data: &[u8]) -> RawRecord {
    rec(urb, submit, 3, ep, DEV, None, data)
}

pub(super) fn ctrl_host(dir: CtrlDir, breq: u8, wval: u16, widx: u16, data: &[u8]) -> HostOp {
    HostOp::Ctrl(CtrlOp {
        dir,
        breq,
        wval,
        widx,
        wlen: data.len() as u16,
        data: data.to_vec(),
        frame: 7,
    })
}

pub(super) fn bulk_host(ep: u8, data: &[u8]) -> HostOp {
    HostOp::Bulk(BulkOp { ep, data: data.to_vec(), frame: 9 })
}
