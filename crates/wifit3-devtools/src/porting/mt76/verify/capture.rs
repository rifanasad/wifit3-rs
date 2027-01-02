//! Capture extraction for the mt76 verify engine.

use std::collections::HashMap;
use std::rc::Rc;

use super::super::record::{
    MIN_RECORD, OFF_DATA, OFF_DEV, OFF_EP, OFF_LEN_CAP, OFF_SETUP, OFF_TYPE, OFF_XFER, RawRecord,
    URB_COMPLETE, URB_SUBMIT, XFER_BULK, XFER_CTRL, payload, u16_le, u32_le,
};
use super::op::{Op, OpClass, reqtype};

/// Byte offsets into a usbmon `mon_bin` record.
pub struct UsbmonOff;

impl UsbmonOff {
    pub const TYPE: usize = OFF_TYPE;
    pub const XFER: usize = OFF_XFER;
    pub const EP: usize = OFF_EP;
    pub const DEV: usize = OFF_DEV;
    pub const LEN_CAP: usize = OFF_LEN_CAP;
    pub const SETUP: usize = OFF_SETUP;
    pub const DATA: usize = OFF_DATA;
}

/// The op stream and device-to-host responses from one capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    pub dev: u8,
    pub ops: Rc<Vec<Op>>,
    pub responses: Vec<Vec<u8>>,
}

/// Devnum issuing the most vendor control submits (the wifi device), or
/// `None`. Works for both mt76 register dialects; enumeration requests are
/// excluded so a hub cannot win. Ties go to the device first seen.
pub fn busiest_vendor_devnum(packets: &[RawRecord]) -> Option<u8> {
    let mut counts: Vec<(u8, usize)> = Vec::new();
    for record in packets {
        let bytes = &record.bytes;
        if bytes.len() < MIN_RECORD || bytes[OFF_XFER] != XFER_CTRL || bytes[OFF_TYPE] != URB_SUBMIT
        {
            continue;
        }
        if reqtype(bytes[OFF_SETUP]) == "vendor" {
            let dev = bytes[OFF_DEV];
            match counts.iter_mut().find(|(seen, _)| *seen == dev) {
                Some((_, count)) => *count += 1,
                None => counts.push((dev, 1)),
            }
        }
    }
    let mut best: Option<(u8, usize)> = None;
    for &(dev, count) in &counts {
        if best.is_none_or(|(_, best_count)| count > best_count) {
            best = Some((dev, count));
        }
    }
    best.map(|(dev, _)| dev)
}

/// Demux device `dev`: control reads/writes and bulk-OUTs become the ordered
/// op stream; device-to-host bulk completions become `responses`.
pub fn extract(packets: &[RawRecord], dev: u8) -> Capture {
    let mut ops: Vec<Op> = Vec::new();
    let mut responses: Vec<Vec<u8>> = Vec::new();
    let mut pending: HashMap<[u8; 8], usize> = HashMap::new();
    let mut idx = 0usize;

    for (index, record) in packets.iter().enumerate() {
        let frame_no = index + 1;
        let bytes = &record.bytes;
        if bytes.len() < MIN_RECORD || bytes[OFF_DEV] != dev {
            continue;
        }
        let utype = bytes[OFF_TYPE];
        let xfer = bytes[OFF_XFER];
        let ep = bytes[OFF_EP];
        let mut urb = [0u8; 8];
        urb.copy_from_slice(&bytes[..8]);

        if xfer == XFER_CTRL {
            if utype == URB_SUBMIT {
                let bm = bytes[OFF_SETUP];
                let breq = bytes[OFF_SETUP + 1];
                let wval = u16_le(bytes, OFF_SETUP + 2);
                let widx = u16_le(bytes, OFF_SETUP + 4);
                let wlen = u16_le(bytes, OFF_SETUP + 6);
                let is_in = bm & 0x80 != 0;
                let data =
                    if is_in { Vec::new() } else { payload(bytes, OFF_DATA, usize::from(wlen)) };
                let position = ops.len();
                ops.push(Op {
                    idx,
                    frame: frame_no,
                    cls: OpClass::Ctrl,
                    reqtype: reqtype(bm),
                    is_in,
                    bm,
                    breq,
                    wval,
                    widx,
                    wlen,
                    ep: 0,
                    data,
                });
                idx += 1;
                if is_in {
                    pending.insert(urb, position);
                }
            } else if utype == URB_COMPLETE {
                if let Some(position) = pending.remove(&urb) {
                    let wlen = ops[position].wlen;
                    ops[position].data = payload(bytes, OFF_DATA, usize::from(wlen));
                }
            }
        } else if xfer == XFER_BULK {
            let lencap = u32_le(bytes, OFF_LEN_CAP) as usize;
            let data = payload(bytes, OFF_DATA, lencap);
            if utype == URB_SUBMIT && ep & 0x80 == 0 {
                ops.push(Op {
                    idx,
                    frame: frame_no,
                    cls: OpClass::Bulk,
                    reqtype: "",
                    is_in: false,
                    bm: 0,
                    breq: 0,
                    wval: 0,
                    widx: 0,
                    wlen: 0,
                    ep,
                    data,
                });
                idx += 1;
            } else if utype == URB_COMPLETE && ep & 0x80 != 0 && lencap > 0 {
                responses.push(data);
            }
        }
    }

    Capture { dev, ops: Rc::new(ops), responses }
}
