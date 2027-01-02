//! Device-level (ctrl_transfer) op extraction and capture helpers.

use std::collections::HashMap;

use super::Rtw88Error;
use super::ops::{RTW_VENDOR_REQ, format_le_hex};
use super::usbmon::UsbPacket;

const BM_WRITE: u8 = 0x40;
const BM_READ: u8 = 0xC0;
const XFER_CONTROL: u8 = 2;
const XFER_BULK: u8 = 3;

/// One op of the device-level capture stream (`extract_ctrl_ops` /
/// `extract_bulk_out_ops`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceOp {
    /// Vendor 0x05 control read; `data` is the completion response.
    CtrlIn { breq: u8, wval: u16, widx: u16, width: u16, data: Vec<u8>, frame: usize },
    /// Vendor 0x05 control write; `data` is the submit payload.
    CtrlOut { breq: u8, wval: u16, widx: u16, width: u16, data: Vec<u8>, frame: usize },
    /// Bulk-OUT packet.
    Bulk { data: Vec<u8>, frame: usize },
}

impl DeviceOp {
    /// Capture frame number of the op.
    pub fn frame(&self) -> usize {
        match self {
            DeviceOp::CtrlIn { frame, .. }
            | DeviceOp::CtrlOut { frame, .. }
            | DeviceOp::Bulk { frame, .. } => *frame,
        }
    }

    /// True for a bulk-OUT op.
    pub fn is_bulk(&self) -> bool {
        matches!(self, DeviceOp::Bulk { .. })
    }

    /// True for a control IN (read) op.
    pub fn is_in(&self) -> bool {
        matches!(self, DeviceOp::CtrlIn { .. })
    }

    /// The baseline's `ReplayDevice._fmt`.
    pub fn format_capture(&self) -> String {
        match self {
            DeviceOp::Bulk { data, frame } => format!("BULK[{}B] @f{frame}", data.len()),
            DeviceOp::CtrlIn { wval, widx, width, data, frame, .. }
            | DeviceOp::CtrlOut { wval, widx, width, data, frame, .. } => {
                let dir = if matches!(self, DeviceOp::CtrlIn { .. }) { "IN" } else { "OUT" };
                let body = if data.is_empty() {
                    " (no data)".to_string()
                } else {
                    format!("=0x{}", format_le_hex(data, (data.len() * 2).max(2)))
                };
                format!("{dir} 0x{wval:04x}/pg{widx:04x}/{width}{body} @f{frame}")
            }
        }
    }
}

fn in_window(packet: &UsbPacket, window: Option<(usize, usize)>) -> bool {
    match window {
        Some((first, last)) => packet.frame >= first && packet.frame <= last,
        None => true,
    }
}

/// Device-level vendor-0x05 control op stream for `dev`, urb-id paired.
///
/// `start` trims the stream to the first matching op; when it matches nothing
/// the baseline raises `SystemExit`, here [`Rtw88Error::StartAnchorNotFound`].
pub fn extract_ctrl_ops(
    packets: &[UsbPacket],
    dev: u8,
    window: Option<(usize, usize)>,
    start: Option<&dyn Fn(&DeviceOp) -> bool>,
) -> Result<Vec<DeviceOp>, Rtw88Error> {
    let mut ops: Vec<DeviceOp> = Vec::new();
    let mut pending: HashMap<u64, usize> = HashMap::new();

    for packet in packets {
        if packet.device != dev
            || packet.transfer_type != XFER_CONTROL
            || !in_window(packet, window)
        {
            continue;
        }
        if packet.is_submit() {
            let brt = packet.bm_request_type();
            if brt != BM_WRITE && brt != BM_READ {
                continue;
            }
            if packet.b_request() != RTW_VENDOR_REQ {
                continue;
            }
            let breq = packet.b_request();
            let wval = packet.w_value();
            let widx = packet.w_index();
            let width = packet.w_length();
            let frame = packet.frame;
            if brt == BM_READ {
                ops.push(DeviceOp::CtrlIn { breq, wval, widx, width, data: Vec::new(), frame });
                pending.insert(packet.urb_id, ops.len() - 1);
            } else {
                ops.push(DeviceOp::CtrlOut {
                    breq,
                    wval,
                    widx,
                    width,
                    data: packet.data.clone(),
                    frame,
                });
            }
        } else if packet.is_complete() {
            if let Some(index) = pending.remove(&packet.urb_id) {
                if let DeviceOp::CtrlIn { data, .. } = &mut ops[index] {
                    *data = packet.data.clone();
                }
            }
        }
    }

    if let Some(predicate) = start {
        return match ops.iter().position(predicate) {
            Some(index) => Ok(ops.split_off(index)),
            None => Err(Rtw88Error::StartAnchorNotFound),
        };
    }
    Ok(ops)
}

/// Ordered bulk-OUT submit ops for `dev` (nonempty payloads only, matching
/// the baseline's `usb.capdata` filter).
pub fn extract_bulk_out_ops(
    packets: &[UsbPacket],
    dev: u8,
    window: Option<(usize, usize)>,
) -> Vec<DeviceOp> {
    let mut ops = Vec::new();
    for packet in packets {
        if packet.device != dev
            || packet.transfer_type != XFER_BULK
            || packet.direction_in()
            || !in_window(packet, window)
        {
            continue;
        }
        if !packet.data.is_empty() {
            ops.push(DeviceOp::Bulk { data: packet.data.clone(), frame: packet.frame });
        }
    }
    ops
}

/// Ordered device->host bulk-IN payloads for `dev` (nonempty `usb.capdata`).
pub fn extract_bulk_in_ops(
    packets: &[UsbPacket],
    dev: u8,
    window: Option<(usize, usize)>,
) -> Vec<Vec<u8>> {
    let mut responses = Vec::new();
    for packet in packets {
        if packet.device != dev
            || packet.transfer_type != XFER_BULK
            || !packet.direction_in()
            || !in_window(packet, window)
        {
            continue;
        }
        if !packet.data.is_empty() {
            responses.push(packet.data.clone());
        }
    }
    responses
}

/// Stable merge of multiple op lists into frame order.
pub fn merge_ops_by_frame(op_lists: &[Vec<DeviceOp>]) -> Vec<DeviceOp> {
    let mut merged: Vec<DeviceOp> = op_lists.iter().flat_map(|list| list.iter().cloned()).collect();
    merged.sort_by_key(DeviceOp::frame);
    merged
}

/// Device issuing the most vendor (`bRequest` 0x05) control transfers.
///
/// Ties go to the device first seen, matching `Counter.most_common` on an
/// insertion-ordered dict. No matching traffic returns
/// [`Rtw88Error::NoVendorTraffic`] instead of `SystemExit`.
pub fn find_card_device(packets: &[UsbPacket]) -> Result<u8, Rtw88Error> {
    let mut counts: Vec<(u8, usize)> = Vec::new();
    for packet in packets {
        if packet.transfer_type != XFER_CONTROL || !packet.has_setup() {
            continue;
        }
        let brt = packet.bm_request_type();
        if (brt == BM_WRITE || brt == BM_READ) && packet.b_request() == RTW_VENDOR_REQ {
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
    best.map(|(dev, _)| dev).ok_or(Rtw88Error::NoVendorTraffic)
}

/// `(frame_numbers, epochs)` across the whole capture, mirroring the
/// baseline's `frame_epochs`.
pub fn frame_epochs(packets: &[UsbPacket]) -> (Vec<usize>, Vec<f64>) {
    packets.iter().map(|packet| (packet.frame, packet.epoch)).unzip()
}
