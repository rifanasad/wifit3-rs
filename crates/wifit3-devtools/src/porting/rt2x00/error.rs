//! Error types for the rt2x00 replay engine.

use std::fmt;
use std::io;

use crate::porting::usbmon::UsbmonError;

/// Error raised while reading a capture or building the op stream.
#[derive(Debug)]
pub enum Rt2x00Error {
    /// Underlying file could not be read.
    Io(io::Error),
    /// Capture framing or usbmon decoding failed.
    Capture(UsbmonError),
    /// No rt2x00 (`bRequest` 6/7) vendor traffic found in the capture.
    NoCardTraffic,
    /// A start predicate matched no op.
    StartAnchorNotFound,
}

impl From<UsbmonError> for Rt2x00Error {
    fn from(error: UsbmonError) -> Self {
        match error {
            UsbmonError::Io(err) => Rt2x00Error::Io(err),
            other => Rt2x00Error::Capture(other),
        }
    }
}

impl fmt::Display for Rt2x00Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rt2x00Error::Io(err) => write!(f, "I/O error: {err}"),
            Rt2x00Error::Capture(err) => err.fmt(f),
            Rt2x00Error::NoCardTraffic => {
                write!(f, "no rt2x00 (bRequest 6/7) traffic in capture")
            }
            Rt2x00Error::StartAnchorNotFound => write!(f, "start anchor not found in capture"),
        }
    }
}

impl std::error::Error for Rt2x00Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Rt2x00Error::Io(err) => Some(err),
            Rt2x00Error::Capture(err) => Some(err),
            _ => None,
        }
    }
}

/// First op where the port's emitted traffic differs from the capture.
///
/// The Python baseline raises `Divergence(AssertionError)`; the message
/// formats match it byte for byte.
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
