//! Error type for the mt76usb strict replay engine.

use std::fmt;

/// Raised at the first op the port does not reproduce byte-for-byte.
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
