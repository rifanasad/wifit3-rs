//! Native pcap/pcapng + usbmon capture access for the rt2x00 replay engine.
//!
//! The parsing lives in [`crate::porting::usbmon`]; this module exposes the
//! rt2x00-facing entry points with [`Rt2x00Error`] and the timeline helper
//! `frame_epochs`. The Python baseline shells out to tshark; the Rust port
//! reads the capture natively and rejects non-usbmon link types.

use std::path::Path;

use super::Rt2x00Error;
use crate::porting::usbmon;

pub use crate::porting::usbmon::{RawFrame, USB_HEADER_LEN, UsbPacket};

/// Parses a capture (pcap or pcapng) into raw packet records.
pub fn parse_frames(data: &[u8]) -> Result<Vec<RawFrame>, Rt2x00Error> {
    usbmon::parse_frames(data).map_err(Rt2x00Error::from)
}

/// Decodes one raw usbmon record.
pub fn parse_usbmon_record(frame: usize, epoch: f64, raw: &[u8]) -> Result<UsbPacket, Rt2x00Error> {
    usbmon::parse_usbmon_record(frame, epoch, raw).map_err(Rt2x00Error::from)
}

/// Parses every packet of a usbmon capture held in memory.
pub fn parse_capture(data: &[u8]) -> Result<Vec<UsbPacket>, Rt2x00Error> {
    usbmon::parse_capture(data).map_err(Rt2x00Error::from)
}

/// Reads `path` and parses it as a usbmon capture.
pub fn load_capture(path: &Path) -> Result<Vec<UsbPacket>, Rt2x00Error> {
    usbmon::load_capture(path).map_err(Rt2x00Error::from)
}

/// `(frame_numbers, epochs)` across the whole capture, mirroring the
/// baseline's `frame_epochs` (every frame in capture order).
pub fn frame_epochs(packets: &[UsbPacket]) -> (Vec<usize>, Vec<f64>) {
    packets.iter().map(|packet| (packet.frame, packet.epoch)).unzip()
}
