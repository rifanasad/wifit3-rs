//! Port of `scripts/porting/pcap_slicer.py`: map the phase boundaries of a
//! capture log onto capture frames.
//!
//! The baseline shells out to `tshark` for `(frame.number, frame.time_epoch)`
//! and prints one table row per phase, where each phase owns the frames from
//! its epoch up to (but not including) the next phase's epoch. This port reads
//! the pcap/pcapng with `wifit3-storage`'s reader, so no external process is
//! spawned and the frame numbers are the 1-based positions in the frame list.
//!
//! Typed differences vs the baseline:
//! * `tshark` is replaced by the workspace reader. That reader keeps 802.11,
//!   radiotap and Prism records and drops other link types, so a capture
//!   containing them yields fewer frames than `tshark` would number; for the
//!   802.11 captures this tool is meant for the numbering is identical.
//! * The reader returns microseconds-resolution epochs even for pcapng
//!   nanosecond captures (the sub-microsecond fraction is lost), and the
//!   sliced files are written as classic little-endian 802.11 pcaps, so a
//!   radiotap input does not keep its radiotap header.
//! * The baseline writes no files: it only prints the table. [`write_segment_pcaps`]
//!   is an additive helper for callers that need the sliced pcaps; the table
//!   renderer reproduces the baseline's stdout exactly.
//! * A log line that contains `Running:` without trailing whitespace, or
//!   `FAST-HOP set channel` without a channel token, makes the baseline abort
//!   the whole parse; this port skips that single line instead.

use std::io;
use std::path::{Path, PathBuf};

use wifit3_storage::{PcapFrame, pcap_frames, write_pcap};

mod parse;

pub use parse::{parse_log, parse_log_str};

/// One `(epoch, label)` phase boundary, as emitted by the capture tool.
#[derive(Debug, Clone, PartialEq)]
pub struct Phase {
    /// Absolute epoch seconds, taken from the first `[<epoch>]` on the line.
    pub epoch: f64,
    /// The phase label printed in the table.
    pub cmd: String,
}

/// Label of the `INSERT THE USB CARD NOW` marker.
pub const HARDWARE_PLUGIN_LABEL: &str = "<hardware_plugin_and_initialization>";
/// Label of an airodump start line.
pub const AIRODUMP_START_LABEL: &str = "<AIRODUMP --band abg, native 250ms hop START>";
/// Label of an airodump stop line.
pub const AIRODUMP_STOP_LABEL: &str = "<AIRODUMP STOP>";

/// One phase's slice of the capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub phase_index: usize,
    /// 1-based frame number of the first frame; `None` when the phase starts
    /// after the last frame (the baseline prints `N/A`).
    pub start_frame: Option<usize>,
    /// 1-based frame number of the last frame; `None` in the same case.
    pub end_frame: Option<usize>,
    /// Number of frames in the segment; 0 for a phase past the end of the
    /// capture or one whose end precedes its start.
    pub count: usize,
}

/// Binary search for the first epoch not below `target` (the baseline's
/// `bisect_left`); the frame epochs are capture order and therefore sorted.
fn lower_bound(epochs: &[f64], target: f64) -> usize {
    let (mut low, mut high) = (0usize, epochs.len());
    while low < high {
        let mid = low + (high - low) / 2;
        if epochs[mid] < target {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    low
}

/// Splits `frames` into one segment per phase, using the same bisect
/// boundaries as the baseline: a phase owns the frames from its epoch up to
/// the next phase's epoch, and the last phase runs to the end of the capture.
pub fn slice_frames(frames: &[PcapFrame], phases: &[Phase]) -> Vec<Segment> {
    let epochs: Vec<f64> = frames.iter().map(|(_, timestamp)| *timestamp).collect();
    let mut segments = Vec::with_capacity(phases.len());

    for (index, phase) in phases.iter().enumerate() {
        let end_epoch = phases.get(index + 1).map_or(f64::INFINITY, |next| next.epoch);
        let start_idx = lower_bound(&epochs, phase.epoch);
        if start_idx >= epochs.len() {
            segments.push(Segment {
                phase_index: index,
                start_frame: None,
                end_frame: None,
                count: 0,
            });
            continue;
        }

        let end_idx_raw = lower_bound(&epochs, end_epoch) as i64 - 1;
        let (end_idx, count) = if end_idx_raw < 0 {
            // The baseline indexes frames[-1] here, i.e. the last frame, with
            // a count of 0; keep both, without the negative index.
            (epochs.len() - 1, 0)
        } else {
            let end_idx = (end_idx_raw as usize).min(epochs.len() - 1);
            (end_idx, (end_idx + 1).saturating_sub(start_idx))
        };

        segments.push(Segment {
            phase_index: index,
            start_frame: Some(start_idx + 1),
            end_frame: Some(end_idx + 1),
            count,
        });
    }

    segments
}

/// Renders the table the baseline prints, header and separator included.
///
/// `frames` and `phases` must be non-empty for a meaningful table; with empty
/// inputs the header is still returned. Use [`render_pcap_report`] for the
/// file-backed flow with the baseline's "no frames"/"no phases" messages.
pub fn render_table(frames: &[PcapFrame], phases: &[Phase]) -> String {
    let segments = slice_frames(frames, phases);
    let mut out = String::new();
    out.push_str(&format!(
        "{:<52} | {:<15} | {:<12} | {:<10} | {:<8}\n",
        "Phase", "Start Epoch", "Start Frame", "End Frame", "Frames"
    ));
    out.push_str(&"-".repeat(108));
    out.push('\n');

    for (segment, phase) in segments.iter().zip(phases) {
        let start_frame =
            segment.start_frame.map_or_else(|| "N/A".to_string(), |frame| frame.to_string());
        let end_frame =
            segment.end_frame.map_or_else(|| "N/A".to_string(), |frame| frame.to_string());
        out.push_str(&format!(
            "{:<52} | {:<15.3} | {:<12} | {:<10} | {:<8}\n",
            phase.cmd, phase.epoch, start_frame, end_frame, segment.count
        ));
    }
    out
}

/// Reads the pcap/pcapng at `path` into `(frame, epoch)` pairs with the 802.11
/// header stripped, as [`wifit3_storage::pcap::pcap_frames`] does.
pub fn load_frames(pcap_path: &Path) -> io::Result<Vec<PcapFrame>> {
    let data = std::fs::read(pcap_path)?;
    Ok(pcap_frames(&data))
}

/// Reads the capture and returns the per-phase segments; a missing or
/// unreadable file is an [`io::Error`].
pub fn slice_pcap(pcap_path: &Path, phases: &[Phase]) -> io::Result<Vec<Segment>> {
    Ok(slice_frames(&load_frames(pcap_path)?, phases))
}

/// The baseline's stdout for a capture and a phase list: the table, or its
/// "No frames parsed from pcap." / "No 'Running:' command timestamps found in
/// log." message when the corresponding input is empty.
pub fn render_pcap_report(pcap_path: &Path, phases: &[Phase]) -> io::Result<String> {
    let frames = load_frames(pcap_path)?;
    if frames.is_empty() {
        return Ok("No frames parsed from pcap.\n".to_string());
    }
    if phases.is_empty() {
        return Ok("No 'Running:' command timestamps found in log.\n".to_string());
    }
    Ok(render_table(&frames, phases))
}

/// Writes one classic little-endian 802.11 pcap per non-empty segment under
/// `dir`, named `<prefix>_segment_<NN>.pcap` (phase number, zero-padded to
/// two digits, starting at 1). Returns the written paths; segments without
/// frames are skipped.
///
/// Additive to the baseline: `pcap_slicer.py` only prints the table and writes
/// no files. The output uses [`write_pcap`], i.e. classic pcap with
/// `LINKTYPE_IEEE802_11`, so a radiotap or pcapng input does not keep its
/// link header; the 802.11 frames and their epoch order do.
pub fn write_segment_pcaps(
    dir: &Path,
    prefix: &str,
    frames: &[PcapFrame],
    phases: &[Phase],
) -> io::Result<Vec<PathBuf>> {
    let segments = slice_frames(frames, phases);
    let mut written = Vec::new();
    for segment in &segments {
        if segment.count == 0 {
            continue;
        }
        let (Some(start), Some(end)) = (segment.start_frame, segment.end_frame) else {
            continue;
        };
        let start = start - 1;
        let end = end.min(frames.len());
        if start >= end {
            continue;
        }
        let path = dir.join(format!("{prefix}_segment_{:02}.pcap", segment.phase_index + 1));
        write_pcap(&path, &frames[start..end])?;
        written.push(path);
    }
    Ok(written)
}

#[cfg(test)]
mod tests;
