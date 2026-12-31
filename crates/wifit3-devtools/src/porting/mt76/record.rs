//! Native capture access and raw usbmon record helpers shared by the mt76
//! engines.
//!
//! The Python baselines parse pcapng Enhanced Packet Blocks themselves and
//! read fixed offsets inside each usbmon `mon_bin` record. The Rust port
//! delegates framing to [`crate::porting::usbmon`] (supporting both classic
//! pcap and pcapng, little- or big-endian, and rejecting non-usbmon link
//! types) and keeps the baseline's raw-record offsets below.

use std::path::Path;

use super::Mt76Error;
use crate::porting::usbmon;

/// Shortest record the scripts accept: through the 8-byte setup packet.
pub const MIN_RECORD: usize = 48;
/// usbmon record offset of `type` (`'S'` submit / `'C'` complete).
pub const OFF_TYPE: usize = 8;
/// usbmon record offset of `xfer_type` (2 control / 3 bulk).
pub const OFF_XFER: usize = 9;
/// usbmon record offset of the endpoint (bit 7 = IN).
pub const OFF_EP: usize = 10;
/// usbmon record offset of the device address.
pub const OFF_DEV: usize = 11;
/// usbmon record offset of `len_cap`.
pub const OFF_LEN_CAP: usize = 36;
/// usbmon record offset of the setup packet.
pub const OFF_SETUP: usize = 40;
/// usbmon record offset of the payload.
pub const OFF_DATA: usize = 64;

pub const URB_SUBMIT: u8 = b'S';
pub const URB_COMPLETE: u8 = b'C';
pub const XFER_CTRL: u8 = 2;
pub const XFER_BULK: u8 = 3;

/// One raw capture record: the 1-based capture frame number and the raw
/// usbmon `mon_bin` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRecord {
    pub frame: usize,
    pub bytes: Vec<u8>,
}

impl RawRecord {
    pub fn new(frame: usize, bytes: Vec<u8>) -> Self {
        Self { frame, bytes }
    }
}

/// Parses a capture (pcap or pcapng) into raw records; each frame number is
/// assigned by the engine from its position in this list.
pub fn parse_pcapng(data: &[u8]) -> Result<Vec<RawRecord>, Mt76Error> {
    let frames = usbmon::parse_frames(data).map_err(Mt76Error::from)?;
    Ok(frames.into_iter().map(|frame| RawRecord::new(frame.number, frame.data)).collect())
}

/// Reads `path` and parses it as a usbmon capture.
pub fn load_pcapng(path: &Path) -> Result<Vec<RawRecord>, Mt76Error> {
    let data = std::fs::read(path).map_err(Mt76Error::Io)?;
    parse_pcapng(&data)
}

/// Little-endian `u16` at `offset` (caller guarantees the bytes exist).
pub fn u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

/// Little-endian `u32` at `offset` (caller guarantees the bytes exist).
pub fn u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
}

/// Python slice `bytes[start:start + min(max_len, len - start)]`, which is
/// empty when `start >= len` or `max_len == 0`.
pub fn payload(bytes: &[u8], start: usize, max_len: usize) -> Vec<u8> {
    if start >= bytes.len() || max_len == 0 {
        return Vec::new();
    }
    let available = bytes.len() - start;
    let len = max_len.min(available);
    bytes[start..start + len].to_vec()
}

/// Lowercase hex encoding of `data`.
pub fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
