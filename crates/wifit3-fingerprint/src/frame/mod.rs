//! 802.11 frame fingerprint: parse the identifying IEs of a management frame into
//! a diffable structure.
//!
//! Mirrors `scripts/id/frame.py`: only allowlisted IEs are kept, each decoded to
//! a lossless plain value, so diff is `==` on values and one recursive
//! formatter renders any depth. Pure parsing: no I/O, no network, no spawn.

pub mod caps;
pub mod caps_he;
pub mod caps_wrap;
pub mod capsdec;
pub mod decode;
pub mod flags;
pub mod fmt;
pub mod types;
pub mod vendor;
pub mod vocab;
pub mod walk;

#[cfg(test)]
mod tests;

pub use caps_he::{HeColorCaps, HeMacCaps, HeOpCaps, HePhyCaps};
pub use caps_wrap::{ExtCaps, HtCaps, VhtCaps};
pub use fmt::{fmt_value, format_ies, render};
pub use types::{Dict, Frame, FrameDiff, FrameError, FrameIes, IeKey, Value};
pub use vocab::{Akm, Cipher, ExtIE, IE, Labeled, Suite};
pub use walk::parse_ies;
