//! Register/bulk op extraction: the Rust port of `extract_ops`.
//!
//! The tshark filter `(usb.transfer_type==0x02 || (usb.transfer_type==0x03
//! && usb.endpoint_address.direction==0))` becomes a predicate over the
//! native usbmon packets. Control vendor writes (bmRequestType 0x40,
//! bRequest 0x05) carry the value on the submit; reads (0xC0) take it from
//! the next control completion (the baseline pairs them by adjacency, not by
//! urb id); bulk-OUT submits carry their payload on the submit.

use super::Rtw88Error;
use super::usbmon::UsbPacket;

/// rtw88-family vendor register access `bRequest`.
pub const RTW_VENDOR_REQ: u8 = 0x05;
const BM_WRITE: u8 = 0x40;
const BM_READ: u8 = 0xC0;
const XFER_CONTROL: u8 = 2;
const XFER_BULK: u8 = 3;

/// One op of the register/bulk replay stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegOp {
    /// Control read; `value` holds the completion response bytes.
    Read { addr: u16, width: u16, value: Vec<u8>, frame: usize },
    /// Control write; `value` holds the submit data bytes.
    Write { addr: u16, width: u16, value: Vec<u8>, frame: usize },
    /// Bulk-OUT packet.
    Bulk { data: Vec<u8>, frame: usize },
}

impl RegOp {
    /// Capture frame number of the op.
    pub fn frame(&self) -> usize {
        match self {
            RegOp::Read { frame, .. } | RegOp::Write { frame, .. } | RegOp::Bulk { frame, .. } => {
                *frame
            }
        }
    }

    /// Register address for read/write ops; `None` for bulk.
    pub fn addr(&self) -> Option<u16> {
        match self {
            RegOp::Read { addr, .. } | RegOp::Write { addr, .. } => Some(*addr),
            RegOp::Bulk { .. } => None,
        }
    }

    /// Little-endian integer value of a read/write op, truncated to 64 bits.
    ///
    /// The baseline's Python int is arbitrary precision; register reads and
    /// the scalar `read8/16/32` surface only ever use up to 4 bytes, while
    /// wide writes go through [`super::ReplayTransport::write_n`] which
    /// compares the raw bytes instead.
    pub fn value_u64(&self) -> Option<u64> {
        match self {
            RegOp::Read { value, .. } | RegOp::Write { value, .. } => Some(le_bytes_to_u64(value)),
            RegOp::Bulk { .. } => None,
        }
    }

    /// The baseline's `ReplayTransport._fmt`.
    pub fn format_capture(&self) -> String {
        match self {
            RegOp::Bulk { data, .. } => format!("bulk[{}B]", data.len()),
            RegOp::Read { addr, width, value, .. } => format!(
                "R 0x{addr:04x}/{width}=0x{}",
                format_le_hex(value, usize::from(*width) * 2)
            ),
            RegOp::Write { addr, width, value, .. } => format!(
                "W 0x{addr:04x}/{width}=0x{}",
                format_le_hex(value, usize::from(*width) * 2)
            ),
        }
    }
}

/// Little-endian integer of `bytes` folded into `u64` (first eight bytes).
pub(super) fn le_bytes_to_u64(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for (index, &byte) in bytes.iter().take(8).enumerate() {
        value |= u64::from(byte) << (index * 8);
    }
    value
}

/// `int.from_bytes(bytes, 'little')` rendered in lowercase hex and padded on
/// the left to at least `min_digits`.
pub(super) fn format_le_hex(bytes: &[u8], min_digits: usize) -> String {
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

/// Ordered register/bulk ops for `dev` within `window`, optionally trimmed to
/// begin at the first op touching `start_addr`.
///
/// Typed difference vs the baseline: a missing start register returns
/// [`Rtw88Error::StartRegisterNotFound`] instead of `SystemExit`.
pub fn extract_ops(
    packets: &[UsbPacket],
    dev: u8,
    window: Option<(usize, usize)>,
    start_addr: Option<u16>,
) -> Result<Vec<RegOp>, Rtw88Error> {
    let mut ops = Vec::new();
    let mut pending: Option<(u16, u16, usize)> = None;

    for packet in packets {
        if packet.device != dev || !in_window(packet, window) {
            continue;
        }
        let bulk_out = packet.transfer_type == XFER_BULK && !packet.direction_in();
        if packet.transfer_type != XFER_CONTROL && !bulk_out {
            continue;
        }
        if packet.is_submit() {
            if packet.transfer_type == XFER_BULK {
                ops.push(RegOp::Bulk { data: packet.data.clone(), frame: packet.frame });
            } else if packet.transfer_type == XFER_CONTROL && packet.b_request() == RTW_VENDOR_REQ {
                let addr = packet.w_value();
                let width = packet.w_length();
                match packet.bm_request_type() {
                    BM_WRITE => ops.push(RegOp::Write {
                        addr,
                        width,
                        value: packet.data.clone(),
                        frame: packet.frame,
                    }),
                    BM_READ => pending = Some((addr, width, packet.frame)),
                    _ => {}
                }
            }
        } else if packet.is_complete() && packet.transfer_type == XFER_CONTROL {
            if let Some((addr, width, frame)) = pending.take() {
                ops.push(RegOp::Read { addr, width, value: packet.data.clone(), frame });
            }
        }
    }

    match start_addr {
        None => Ok(ops),
        Some(target) => match ops.iter().position(|op| op.addr() == Some(target)) {
            Some(index) => Ok(ops[index..].to_vec()),
            None => Err(Rtw88Error::StartRegisterNotFound { addr: target }),
        },
    }
}
