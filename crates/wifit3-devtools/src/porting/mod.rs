//! Maintainer tooling ported from `scripts/porting/`.
//!
//! Two baseline scripts live here: `peek_frame.py` dumps selected frames of a
//! pcapng usbmon capture and `pcap_slicer.py` maps the phase boundaries of a
//! `main.log` onto capture frames. Both are pure functions over bytes or
//! files with an injectable sink, so they are testable without a capture on
//! disk; the binary-facing wrappers (if any) belong to the crate that calls
//! them.

pub mod peek;
pub mod slicer;

#[cfg(test)]
pub(crate) mod testutil;

pub use peek::{PeekError, PeekReport, format_frame, peek_bytes, peek_file, peek_string};
pub use slicer::{
    Phase, Segment, parse_log, parse_log_str, render_pcap_report, render_table, slice_frames,
    slice_pcap, write_segment_pcaps,
};
