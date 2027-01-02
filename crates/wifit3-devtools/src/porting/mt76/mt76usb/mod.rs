//! Rust port of `scripts/porting/mt76usb_pcap_replay.py`.
//!
//! Strict single-cursor replay-diff engine for the mt76-USB family
//! (MT76x2U / MT76x0U): every vendor/class control op (reads included) and
//! every bulk-OUT frame on the TX/MCU endpoints is matched positionally
//! against the wire; only EP-0x85 MCU responses are fed back. The capture is
//! read through the shared native pcap/pcapng reader in
//! [`crate::porting::usbmon`] instead of spawning tshark, and path-based
//! errors surface as [`Mt76Error`] rather than interpreter exceptions.

pub mod error;
pub mod ops;
pub mod replay;

#[cfg(test)]
mod tests;

pub use super::error::Mt76Error;
pub use super::record::{RawRecord, load_pcapng, parse_pcapng};
pub use error::Divergence;
pub use ops::{
    BulkOp, CtrlDir, CtrlOp, EP_MCU_OUT, EP_RESP_IN, EP_RX_IN, EP_TX_OUT, Extract, HostOp,
    REQ_MULTI_READ, REQ_MULTI_WRITE, VENDOR_BREQ, detect_card, extract, fmt_op,
};
pub use replay::{CtrlArg, CtrlResponse, ReplayDevice};
