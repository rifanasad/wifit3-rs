//! mt76usb op extraction and formatting.
//!
//! Family wire format: vendor control requests (`bmRequestType` type field
//! `0x40`) and class requests (`0x20`) are host ops; standard enumeration
//! requests are dropped. `bRequest` 0x06/0x07 (MULTI_WRITE/READ) collide with
//! standard enumeration requests and are identified by the type field.
//! Control IN completions feed the read op; bulk-OUT submissions on the TX
//! endpoints plus MCU out (0x08) enter the op stream; EP 0x85 IN completions
//! carrying data become MCU responses.

use std::collections::HashMap;

use super::super::record::{
    MIN_RECORD, OFF_DATA, OFF_DEV, OFF_EP, OFF_LEN_CAP, OFF_SETUP, OFF_TYPE, OFF_XFER, RawRecord,
    URB_COMPLETE, URB_SUBMIT, XFER_BULK, XFER_CTRL, hex, payload, u16_le, u32_le,
};

/// Vendor requests that carry a host-issued register/FW/EEPROM op.
pub const VENDOR_BREQ: [u8; 9] = [0x06, 0x46, 0x66, 0x42, 0x01, 0x07, 0x47, 0x63, 0x09];
/// Bulk-OUT endpoint carrying in-band commands and firmware.
pub const EP_MCU_OUT: u8 = 0x08;
/// Bulk-IN endpoint carrying MCU command responses.
pub const EP_RESP_IN: u8 = 0x85;
/// Bulk-IN endpoint carrying received packets (ignored).
pub const EP_RX_IN: u8 = 0x84;
/// Bulk-OUT endpoints carrying AC/HCCA TX frames.
pub const EP_TX_OUT: [u8; 5] = [0x04, 0x05, 0x06, 0x07, 0x09];

pub const REQ_MULTI_WRITE: u8 = 0x06;
pub const REQ_MULTI_READ: u8 = 0x07;

/// Direction of a recorded control op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtrlDir {
    In,
    Out,
}

impl CtrlDir {
    pub fn as_str(self) -> &'static str {
        match self {
            CtrlDir::In => "IN",
            CtrlDir::Out => "OUT",
        }
    }
}

/// One recorded control op (write data from the submit, read data from the
/// completion).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtrlOp {
    pub dir: CtrlDir,
    pub breq: u8,
    pub wval: u16,
    pub widx: u16,
    pub wlen: u16,
    pub data: Vec<u8>,
    pub frame: usize,
}

/// One recorded bulk-OUT op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkOp {
    pub ep: u8,
    pub data: Vec<u8>,
    pub frame: usize,
}

/// One host-to-device op the port must reproduce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostOp {
    Ctrl(CtrlOp),
    Bulk(BulkOp),
}

impl HostOp {
    pub fn is_bulk(&self) -> bool {
        matches!(self, HostOp::Bulk(_))
    }

    pub fn is_ctrl(&self) -> bool {
        matches!(self, HostOp::Ctrl(_))
    }

    pub fn data(&self) -> &[u8] {
        match self {
            HostOp::Ctrl(op) => &op.data,
            HostOp::Bulk(op) => &op.data,
        }
    }

    pub fn frame(&self) -> usize {
        match self {
            HostOp::Ctrl(op) => op.frame,
            HostOp::Bulk(op) => op.frame,
        }
    }
}

/// Result of [`extract`]: ordered host ops and EP-0x85 MCU responses.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Extract {
    pub host_ops: Vec<HostOp>,
    pub responses: Vec<Vec<u8>>,
}

fn is_vendor(bm: u8) -> bool {
    (bm & 0x60) == 0x40
}

fn is_class(bm: u8) -> bool {
    (bm & 0x60) == 0x20
}

/// Device issuing the most vendor MULTI_WRITE/READ (0x06/0x07) control
/// submits; ties go to the device first seen.
pub fn detect_card(packets: &[RawRecord]) -> Option<u8> {
    let mut counts: Vec<(u8, usize)> = Vec::new();
    for record in packets {
        let bytes = &record.bytes;
        if bytes.len() < MIN_RECORD || bytes[OFF_XFER] != XFER_CTRL || bytes[OFF_TYPE] != URB_SUBMIT
        {
            continue;
        }
        let bm = bytes[OFF_SETUP];
        let breq = bytes[OFF_SETUP + 1];
        if is_vendor(bm) && (breq == REQ_MULTI_WRITE || breq == REQ_MULTI_READ) {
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

/// Demux device `dev` into the strict cursor's structures.
pub fn extract(packets: &[RawRecord], dev: u8) -> Extract {
    let mut host_ops: Vec<HostOp> = Vec::new();
    let mut responses: Vec<Vec<u8>> = Vec::new();
    let mut pending: HashMap<[u8; 8], CtrlOp> = HashMap::new();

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
                if !is_vendor(bm) && !is_class(bm) {
                    continue;
                }
                let wval = u16_le(bytes, OFF_SETUP + 2);
                let widx = u16_le(bytes, OFF_SETUP + 4);
                let wlen = u16_le(bytes, OFF_SETUP + 6);
                if bm & 0x80 != 0 {
                    pending.insert(
                        urb,
                        CtrlOp {
                            dir: CtrlDir::In,
                            breq,
                            wval,
                            widx,
                            wlen,
                            data: Vec::new(),
                            frame: frame_no,
                        },
                    );
                } else {
                    let data = payload(bytes, OFF_DATA, usize::from(wlen));
                    host_ops.push(HostOp::Ctrl(CtrlOp {
                        dir: CtrlDir::Out,
                        breq,
                        wval,
                        widx,
                        wlen,
                        data,
                        frame: frame_no,
                    }));
                }
            } else if utype == URB_COMPLETE {
                if let Some(mut op) = pending.remove(&urb) {
                    op.data = payload(bytes, OFF_DATA, usize::from(op.wlen));
                    host_ops.push(HostOp::Ctrl(op));
                }
            }
        } else if xfer == XFER_BULK {
            let lencap = u32_le(bytes, OFF_LEN_CAP) as usize;
            let data = payload(bytes, OFF_DATA, lencap);
            if utype == URB_SUBMIT
                && ep & 0x80 == 0
                && (EP_TX_OUT.contains(&ep) || ep == EP_MCU_OUT)
            {
                host_ops.push(HostOp::Bulk(BulkOp { ep, data, frame: frame_no }));
            } else if utype == URB_COMPLETE && ep == EP_RESP_IN && lencap > 0 {
                responses.push(data);
            }
        }
    }

    Extract { host_ops, responses }
}

/// One-line rendering used in divergence messages.
pub fn fmt_op(op: &HostOp) -> String {
    match op {
        HostOp::Bulk(bulk) => {
            format!("bulk-OUT ep=0x{:02x} ({}B) @f{}", bulk.ep, bulk.data.len(), bulk.frame)
        }
        HostOp::Ctrl(ctrl) => {
            let addr = (u32::from(ctrl.wval) << 16) | u32::from(ctrl.widx);
            match ctrl.dir {
                CtrlDir::In => {
                    format!("ctrl-RD breq=0x{:02x} 0x{addr:08x} @f{}", ctrl.breq, ctrl.frame)
                }
                CtrlDir::Out => {
                    let val = if ctrl.data.is_empty() {
                        "(no data)".to_string()
                    } else {
                        hex(&ctrl.data[..ctrl.data.len().min(4)])
                    };
                    format!("ctrl-WR breq=0x{:02x} 0x{addr:08x}={val} @f{}", ctrl.breq, ctrl.frame)
                }
            }
        }
    }
}
