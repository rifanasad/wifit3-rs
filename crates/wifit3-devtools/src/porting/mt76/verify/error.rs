//! Error type for the single-cursor mt76 verify engine.

use std::fmt;

/// Raised at the first op the port does not reproduce byte-for-byte.
///
/// Carries the wire op index so a [`super::Walk`] can render a trace around
/// it. The Python baseline raises `Divergence(AssertionError)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    pub message: String,
    pub op_index: Option<usize>,
}

impl Divergence {
    pub fn new(message: impl Into<String>, op_index: Option<usize>) -> Self {
        Self { message: message.into(), op_index }
    }
}

impl fmt::Display for Divergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Divergence {}
