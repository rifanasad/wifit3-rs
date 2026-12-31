//! Error types for the rtw88 replay engine.

use std::fmt;
use std::io;

use crate::porting::usbmon::UsbmonError;

/// Error raised while reading a capture or building the op stream.
#[derive(Debug)]
pub enum Rtw88Error {
    /// Underlying file could not be read.
    Io(io::Error),
    /// Input is neither a classic pcap nor a pcapng file with the usbmon link
    /// type.
    MalformedCapture { offset: usize, reason: &'static str },
    /// Link type is not usbmon (`189` or `220`).
    UnsupportedLinktype { linktype: u32 },
    /// A frame record ends before its declared payload length.
    TruncatedRecord { frame: usize, needed: usize },
    /// A urbm on record is shorter than the 64-byte `mon_bin_hdr`.
    MalformedRecord { frame: usize, len: usize },
    /// No vendor (bRequest 0x05) control traffic found for any device.
    NoVendorTraffic,
    /// `start_addr` does not appear in the extracted op list.
    StartRegisterNotFound { addr: u16 },
    /// A start predicate matched no op.
    StartAnchorNotFound,
}

impl fmt::Display for Rtw88Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rtw88Error::Io(err) => write!(f, "I/O error: {err}"),
            Rtw88Error::MalformedCapture { offset, reason } => {
                write!(f, "malformed capture at byte {offset}: {reason}")
            }
            Rtw88Error::UnsupportedLinktype { linktype } => {
                write!(f, "unsupported capture link type {linktype} (expected usbmon 189/220)")
            }
            Rtw88Error::TruncatedRecord { frame, needed } => {
                write!(f, "frame {frame} is truncated: need {needed} more bytes")
            }
            Rtw88Error::MalformedRecord { frame, len } => {
                write!(f, "usbmon record in frame {frame} is {len} bytes (expected >= 64)")
            }
            Rtw88Error::NoVendorTraffic => {
                write!(f, "no Realtek vendor (bRequest 0x05) traffic in capture")
            }
            Rtw88Error::StartRegisterNotFound { addr } => {
                write!(f, "start register 0x{addr:04x} not found in capture")
            }
            Rtw88Error::StartAnchorNotFound => write!(f, "start anchor not found in capture"),
        }
    }
}

impl From<UsbmonError> for Rtw88Error {
    fn from(error: UsbmonError) -> Self {
        match error {
            UsbmonError::Io(err) => Rtw88Error::Io(err),
            UsbmonError::MalformedCapture { offset, reason } => {
                Rtw88Error::MalformedCapture { offset, reason }
            }
            UsbmonError::UnsupportedLinktype { linktype } => {
                Rtw88Error::UnsupportedLinktype { linktype }
            }
            UsbmonError::TruncatedRecord { frame, needed } => {
                Rtw88Error::TruncatedRecord { frame, needed }
            }
            UsbmonError::MalformedRecord { frame, len } => {
                Rtw88Error::MalformedRecord { frame, len }
            }
        }
    }
}

impl std::error::Error for Rtw88Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Rtw88Error::Io(err) => Some(err),
            _ => None,
        }
    }
}

/// First op where the port's emitted traffic differs from the capture.
///
/// The Python baseline raises `Divergence(AssertionError)`; the message
/// formats match it, including the `op#N frame F:` prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    pub message: String,
}

impl Divergence {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }
}

impl fmt::Display for Divergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Divergence {}

/// Error returned by [`super::ReplayDevice::read`] when the recorded
/// bulk-IN FIFO is drained.
///
/// The Python baseline raises a pyusb `USBError(errno=110)` (Linux
/// `ETIMEDOUT`) so `read_rx_burst` treats the drained pipe as a timeout; the
/// Rust port returns this typed error instead of depending on pyusb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayReadError {
    Timeout,
}

impl fmt::Display for ReplayReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("replay bulk-IN FIFO drained (timeout)")
    }
}

impl std::error::Error for ReplayReadError {}
