//! Shared native pcap/pcapng + usbmon `mon_bin` reader.
//!
//! Both the rtw88 and rt2x00 replay engines read captures through this module
//! instead of invoking `tshark`: [`capture`] parses pcap/pcapng records into
//! [`RawFrame`]s and [`packet`] decodes the Linux usbmon binary header and
//! payload into [`UsbPacket`]s. Link types other than usbmon 189/220 are
//! rejected with a typed error.

use std::fmt;
use std::io;
use std::path::Path;

pub mod capture;
pub mod packet;

pub use capture::{RawFrame, parse_frames};
pub use packet::{USB_HEADER_LEN, UsbPacket, parse_usbmon_record};

/// Error raised while reading a usbmon capture or decoding its records.
#[derive(Debug)]
pub enum UsbmonError {
    /// Underlying file could not be read.
    Io(io::Error),
    /// Input is neither a classic pcap nor a pcapng file with valid framing.
    MalformedCapture { offset: usize, reason: &'static str },
    /// Link type is not usbmon (`189` or `220`).
    UnsupportedLinktype { linktype: u32 },
    /// A frame record ends before its declared payload length.
    TruncatedRecord { frame: usize, needed: usize },
    /// A usbmon record is shorter than the 64-byte `mon_bin_hdr`.
    MalformedRecord { frame: usize, len: usize },
}

impl fmt::Display for UsbmonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UsbmonError::Io(err) => write!(f, "I/O error: {err}"),
            UsbmonError::MalformedCapture { offset, reason } => {
                write!(f, "malformed capture at byte {offset}: {reason}")
            }
            UsbmonError::UnsupportedLinktype { linktype } => {
                write!(f, "unsupported capture link type {linktype} (expected usbmon 189/220)")
            }
            UsbmonError::TruncatedRecord { frame, needed } => {
                write!(f, "frame {frame} is truncated: need {needed} more bytes")
            }
            UsbmonError::MalformedRecord { frame, len } => {
                write!(f, "usbmon record in frame {frame} is {len} bytes (expected >= 64)")
            }
        }
    }
}

impl std::error::Error for UsbmonError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UsbmonError::Io(err) => Some(err),
            _ => None,
        }
    }
}

/// Parses every packet of a usbmon capture held in memory.
pub fn parse_capture(data: &[u8]) -> Result<Vec<UsbPacket>, UsbmonError> {
    let frames: Vec<RawFrame> = parse_frames(data)?;
    frames
        .into_iter()
        .map(|frame| parse_usbmon_record(frame.number, frame.epoch, &frame.data))
        .collect()
}

/// Reads `path` and parses it as a usbmon capture.
pub fn load_capture(path: &Path) -> Result<Vec<UsbPacket>, UsbmonError> {
    let data = std::fs::read(path).map_err(UsbmonError::Io)?;
    parse_capture(&data)
}
