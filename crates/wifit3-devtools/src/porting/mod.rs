//! Maintainer tooling ported from `scripts/porting/`.
//!
//! Baseline modules live here: `peek_frame.py` dumps selected frames of a
//! pcapng usbmon capture, `pcap_slicer.py` maps the phase boundaries of a
//! `main.log` onto capture frames, `rtw88_pcap_replay.py` and
//! `rt2x00_pcap_replay.py` extract and replay their family's USB op stream,
//! and `mt76usb_pcap_replay.py` / `mt76_verify_replay.py` ([`mt76`]) cover
//! the mt76-USB family (strict replay plus the waiver/ledger verify walk).
//! The replay engines share the native pcap/pcapng + usbmon reader in
//! [`usbmon`]. All are pure functions over bytes or files with an injectable
//! sink, so they are testable without a capture on disk; the binary-facing
//! wrappers (if any) belong to the crate that calls them.

pub mod mt76;
pub mod peek;
pub mod rt2x00;
pub mod rtw88;
pub mod slicer;
pub mod usbmon;

#[cfg(test)]
pub(crate) mod testutil;

pub use peek::{PeekError, PeekReport, format_frame, peek_bytes, peek_file, peek_string};
pub use slicer::{
    Phase, Segment, parse_log, parse_log_str, render_pcap_report, render_table, slice_frames,
    slice_pcap, write_segment_pcaps,
};
