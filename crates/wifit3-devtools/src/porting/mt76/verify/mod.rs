//! Rust port of `scripts/porting/mt76_verify_replay.py`.
//!
//! Single-cursor replay engine for the mt76-USB family (connac MT7921AU/MT7925U
//! and the MULTI_WRITE MT76x0U/MT76x2U). It drives a real port handler over a
//! captured usbmon op stream and reports which ops matched, which were waived
//! by name, and the first that did not. Per-chip wiring (handler dispatch,
//! waiver construction) belongs to the caller.
//!
//! Typed differences vs the Python baseline:
//! - capture frames are read through the shared native pcap/pcapng reader in
//!   [`crate::porting::usbmon`] (classic pcap and pcapng, either endianness),
//!   not the baseline's pcapng-only parser; path errors surface as
//!   [`Mt76Error`] instead of interpreter exceptions;
//! - `ReplayDevice::ctrl_transfer` takes [`CtrlArg`] and returns
//!   [`CtrlResponse`] instead of Python's polymorphic int-or-bytes values, and
//!   drops the no-op `timeout` parameter;
//! - `Walk::run_with` is the synchronous equivalent of `run_async` (there is
//!   no async runtime in this crate); the interleave hook returns
//!   [`Divergence`] so a failure inside the callback propagates like the
//!   baseline's exception;
//! - `Walk::report` writes to any [`std::io::Write`] sink and returns the exit
//!   code instead of printing to stdout; a zero total with waived extras
//!   reports a 0.0% waived share instead of raising a division error;
//! - handler failures other than [`Divergence`] are wrapped in
//!   [`WalkError::Handler`] and still advance the cursor like the baseline's
//!   non-Divergence exception path.

pub mod capture;
pub mod error;
pub mod ledger;
pub mod op;
pub mod replay;
pub mod waiver;
pub mod walk;

#[cfg(test)]
mod tests;

pub use super::error::Mt76Error;
pub use super::record::{RawRecord, load_pcapng, parse_pcapng};
pub use capture::{Capture, UsbmonOff, busiest_vendor_devnum, extract};
pub use error::Divergence;
pub use ledger::{Ledger, WaiverBucket};
pub use op::{Op, OpClass, PortCall, reqtype};
pub use replay::{
    AsyncInterleave, CtrlArg, CtrlResponse, FakeInterface, ReplayDevice, WaivedExtra, WaivedOp,
};
pub use waiver::{Waiver, WaiverSet};
pub use walk::{Walk, WalkError};
