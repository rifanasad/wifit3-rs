//! Replay-diff engine for rt2x00-family USB ports (Ralink RT2500USB /
//! RT2800USB).
//!
//! Rust port of `scripts/porting/rt2x00_pcap_replay.py`. Reconstructs the
//! ordered USB control conversation a Ralink rt2x00 driver had with the chip
//! from a usbmon capture, then replays at the `ctrl_transfer` layer so the
//! real chip transport drives a [`ReplayDevice`] unchanged: recorded reads
//! return the chip's values and writes must be byte-identical or a
//! [`Divergence`] is raised at the first mismatch. The capture is read
//! natively (pcap/pcapng) through the shared [`crate::porting::usbmon`]
//! reader instead of tshark.
//!
//! Family-specific wire format: `bRequest` 6 = USB_MULTI_WRITE, 7 =
//! USB_MULTI_READ, 9 = USB_EEPROM_READ, 1 = USB_DEVICE_MODE, 2 =
//! USB_SINGLE_WRITE; `bmRequestType` 0x40 = OUT/write, 0xC0 = IN/read; the
//! register address rides in `wIndex`.

pub mod capture;
pub mod coverage;
pub mod error;
pub mod ops;
pub mod replay;

#[cfg(test)]
mod tests;

pub use capture::{
    RawFrame, USB_HEADER_LEN, UsbPacket, frame_epochs, load_capture, parse_capture, parse_frames,
    parse_usbmon_record,
};
pub use coverage::audit_coverage;
pub use error::{Divergence, Rt2x00Error};
pub use ops::{
    BulkOutOp, CtrlDir, CtrlOp, REQ_EEPROM_READ, REQ_MULTI_READ, REQ_MULTI_WRITE, extract_bulk_out,
    extract_ops, find_card_device,
};
pub use replay::{AbsorbFn, CtrlArg, CtrlResponse, ReplayDevice};
