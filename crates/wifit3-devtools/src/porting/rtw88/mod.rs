//! Replay-diff engine for rtw88-family USB ports.
//!
//! Rust port of `scripts/porting/rtw88_pcap_replay.py`: reconstructs the
//! ordered control/bulk-OUT conversation a Realtek rtw88-family driver had
//! with the chip from a usbmon capture, then replays the chip's recorded read
//! responses so a port can drive its bring-up with no hardware. The capture
//! is read natively (pcap/pcapng) instead of through tshark.
//!
//! Family-specific: vendor register access is `bRequest` 0x05 with the
//! 0x40/0xC0 write/read direction split.

pub mod capture;
pub mod coverage;
pub mod device;
pub mod error;
pub mod ops;
pub mod replay;
pub mod replay_device;
pub mod usbmon;

#[cfg(test)]
mod tests;

pub use capture::{RawFrame, parse_frames};
pub use coverage::audit_coverage;
pub use device::{
    DeviceOp, extract_bulk_in_ops, extract_bulk_out_ops, extract_ctrl_ops, find_card_device,
    frame_epochs, merge_ops_by_frame,
};
pub use error::{Divergence, ReplayReadError, Rtw88Error};
pub use ops::{RegOp, extract_ops};
pub use replay::ReplayTransport;
pub use replay_device::{CtrlArg, CtrlResponse, ReplayDevice};
pub use usbmon::{UsbPacket, load_capture, parse_capture, parse_usbmon_record};
