//! Shared capture-read errors for the mt76 replay engines.

use std::fmt;
use std::io;

use crate::porting::usbmon::UsbmonError;

/// Error raised while reading a capture for an mt76 replay engine.
#[derive(Debug)]
pub enum Mt76Error {
    /// Underlying file could not be read.
    Io(io::Error),
    /// Capture framing or usbmon framing failed.
    Capture(UsbmonError),
}

impl From<UsbmonError> for Mt76Error {
    fn from(error: UsbmonError) -> Self {
        match error {
            UsbmonError::Io(err) => Mt76Error::Io(err),
            other => Mt76Error::Capture(other),
        }
    }
}

impl fmt::Display for Mt76Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Mt76Error::Io(err) => write!(f, "I/O error: {err}"),
            Mt76Error::Capture(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for Mt76Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Mt76Error::Io(err) => Some(err),
            Mt76Error::Capture(err) => Some(err),
        }
    }
}
