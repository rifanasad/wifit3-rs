//! Control/bulk op extraction for the rt2x00 family.
//!
//! Family wire format (`rt2x00usb`): `bRequest` 6 = USB_MULTI_WRITE, 7 =
//! USB_MULTI_READ, 9 = USB_EEPROM_READ, 1 = USB_DEVICE_MODE, 2 =
//! USB_SINGLE_WRITE. `bmRequestType` 0x40 is OUT (data on the submit), 0xC0
//! is IN (data on the completion); the register address rides in `wIndex`
//! and `wValue` is zero for register access. `bRequest` 6 is also standard
//! GET_DESCRIPTOR, so the extractor filters on `bmRequestType` 0x40/0xC0.

use super::Rt2x00Error;
use super::capture::UsbPacket;

/// `USB_MULTI_WRITE` register write request.
pub const REQ_MULTI_WRITE: u8 = 6;
/// `USB_MULTI_READ` register read request.
pub const REQ_MULTI_READ: u8 = 7;
/// `USB_EEPROM_READ` one-shot request.
pub const REQ_EEPROM_READ: u8 = 9;

const BM_WRITE: u8 = 0x40;
const BM_READ: u8 = 0xC0;
const XFER_CONTROL: u8 = 2;
const XFER_BULK: u8 = 3;

/// Direction of a recorded control transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtrlDir {
    /// Device-to-host read (`bmRequestType` 0xC0).
    In,
    /// Host-to-device write (`bmRequestType` 0x40).
    Out,
}

impl CtrlDir {
    /// `"IN"` / `"OUT"` as rendered in divergence messages.
    pub fn as_str(self) -> &'static str {
        match self {
            CtrlDir::In => "IN",
            CtrlDir::Out => "OUT",
        }
    }
}

/// One recorded rt2x00 `ctrl_transfer` op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtrlOp {
    pub dir: CtrlDir,
    pub breq: u8,
    pub wval: u16,
    /// Register address (`wIndex`).
    pub addr: u16,
    /// Transfer length (`wLength`).
    pub width: u16,
    /// Write payload from the submit or read response from the completion.
    pub data: Vec<u8>,
    pub frame: usize,
}

impl CtrlOp {
    /// The baseline's `ReplayDevice._fmt`.
    pub fn format_capture(&self) -> String {
        let body = if self.data.is_empty() {
            format!(" wVal=0x{:04x}", self.wval)
        } else {
            format!("=0x{}", format_le_hex(&self.data, (self.data.len() * 2).max(2)))
        };
        format!("{} req{} 0x{:04x}{body} @f{}", self.dir.as_str(), self.breq, self.addr, self.frame)
    }
}

/// One bulk-OUT submission (host->chip TX frame).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkOutOp {
    pub ep: u8,
    pub data: Vec<u8>,
    pub frame: usize,
}

/// `int.from_bytes(bytes, 'little')` rendered in lowercase hex padded on the
/// left to at least `min_digits` (trailing zero bytes trimmed).
fn format_le_hex(bytes: &[u8], min_digits: usize) -> String {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == 0 {
        end -= 1;
    }
    let mut out = String::new();
    if end == 0 {
        out.push('0');
    } else {
        for &byte in bytes[..end].iter().rev() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    while out.len() < min_digits {
        out.insert(0, '0');
    }
    out
}

fn in_window(packet: &UsbPacket, window: Option<(usize, usize)>) -> bool {
    match window {
        Some((first, last)) => packet.frame >= first && packet.frame <= last,
        None => true,
    }
}

/// Device issuing the most rt2x00 register transfers (`bRequest` 6/7 with
/// vendor `bmRequestType` 0x40/0xC0) == the card.
///
/// Ties go to the device first seen, matching `Counter.most_common` on an
/// insertion-ordered dict. No matching traffic returns
/// [`Rt2x00Error::NoCardTraffic`] instead of `SystemExit`.
pub fn find_card_device(packets: &[UsbPacket]) -> Result<u8, Rt2x00Error> {
    let mut counts: Vec<(u8, usize)> = Vec::new();
    for packet in packets {
        if packet.transfer_type != XFER_CONTROL || !packet.is_submit() || !packet.has_setup() {
            continue;
        }
        let brt = packet.bm_request_type();
        let breq = packet.b_request();
        if (brt == BM_WRITE || brt == BM_READ)
            && (breq == REQ_MULTI_WRITE || breq == REQ_MULTI_READ)
        {
            match counts.iter_mut().find(|(dev, _)| *dev == packet.device) {
                Some((_, count)) => *count += 1,
                None => counts.push((packet.device, 1)),
            }
        }
    }
    let mut best: Option<(u8, usize)> = None;
    for &(dev, count) in &counts {
        if best.is_none_or(|(_, best_count)| count > best_count) {
            best = Some((dev, count));
        }
    }
    best.map(|(dev, _)| dev).ok_or(Rt2x00Error::NoCardTraffic)
}

/// Ordered control ops for `dev` within `window`, optionally trimmed to
/// begin at the first op for which `start` returns true.
///
/// Submit ('S') and its completion ('C') are adjacent because the driver
/// issues one transfer at a time: write data is on the submit, read data is
/// on the completion. Standard requests (e.g. GET_DESCRIPTOR, which shares
/// `bRequest` 6 with USB_MULTI_WRITE but uses `bmRequestType` 0x80) are
/// skipped. A missing start anchor returns [`Rt2x00Error::StartAnchorNotFound`]
/// instead of `SystemExit`.
pub fn extract_ops(
    packets: &[UsbPacket],
    dev: u8,
    window: Option<(usize, usize)>,
    start: Option<&dyn Fn(&CtrlOp) -> bool>,
) -> Result<Vec<CtrlOp>, Rt2x00Error> {
    let mut ops: Vec<CtrlOp> = Vec::new();
    let mut pending: Option<CtrlOp> = None;

    for packet in packets {
        if packet.device != dev
            || packet.transfer_type != XFER_CONTROL
            || !in_window(packet, window)
        {
            continue;
        }
        if packet.is_submit() {
            if !packet.has_setup() {
                continue;
            }
            let brt = packet.bm_request_type();
            if brt != BM_WRITE && brt != BM_READ {
                continue;
            }
            let is_read = brt == BM_READ;
            let op = CtrlOp {
                dir: if is_read { CtrlDir::In } else { CtrlDir::Out },
                breq: packet.b_request(),
                wval: packet.w_value(),
                addr: packet.w_index(),
                width: packet.w_length(),
                data: if is_read { Vec::new() } else { packet.data.clone() },
                frame: packet.frame,
            };
            if is_read {
                pending = Some(op);
            } else {
                ops.push(op);
            }
        } else if packet.is_complete() {
            if let Some(mut op) = pending.take() {
                op.data = packet.data.clone();
                ops.push(op);
            }
        }
    }

    if let Some(predicate) = start {
        return match ops.iter().position(predicate) {
            Some(index) => Ok(ops.split_off(index)),
            None => Err(Rt2x00Error::StartAnchorNotFound),
        };
    }
    Ok(ops)
}

/// Ordered bulk-OUT submissions (host->chip TX frames) for `dev`.
///
/// Each op is the TXINFO+TXWI+802.11+pad payload the driver wrote to a
/// non-IN bulk endpoint; empty payloads are skipped like the baseline's
/// `usb.capdata` presence filter.
pub fn extract_bulk_out(packets: &[UsbPacket], dev: u8) -> Vec<BulkOutOp> {
    let mut out = Vec::new();
    for packet in packets {
        if packet.device != dev || packet.transfer_type != XFER_BULK || packet.direction_in() {
            continue;
        }
        if !packet.data.is_empty() {
            out.push(BulkOutOp {
                ep: packet.endpoint,
                data: packet.data.clone(),
                frame: packet.frame,
            });
        }
    }
    out
}
