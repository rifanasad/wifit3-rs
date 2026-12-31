//! Tests for the `pcap_slicer.py` port: phase parsing and frame segmentation
//! on synthetic classic pcap and pcapng captures.

use std::path::PathBuf;

use super::super::testutil::{classic_pcap, epb, interface, section};
use super::{
    Phase, Segment, parse_log, parse_log_str, render_table, slice_frames, write_segment_pcaps,
};

const LINKTYPE_802_11: u32 = 105;

fn phase(epoch: f64, cmd: &str) -> Phase {
    Phase { epoch, cmd: cmd.to_string() }
}

fn segment(index: usize, start: Option<usize>, end: Option<usize>, count: usize) -> Segment {
    Segment { phase_index: index, start_frame: start, end_frame: end, count }
}

fn frames_802_11(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            // A minimal 802.11 data frame: 24-byte header + 4-byte body.
            let mut frame = vec![0u8; 28];
            frame[0] = 0x08;
            frame[1] = 0x00;
            frame[12..14].copy_from_slice(&(index as u16).to_le_bytes());
            frame
        })
        .collect()
}

fn classic_capture(frames: &[Vec<u8>]) -> Vec<u8> {
    let records: Vec<(u32, u32, &[u8])> = frames
        .iter()
        .enumerate()
        .map(|(index, frame)| (100 + index as u32, 0, frame.as_slice()))
        .collect();
    classic_pcap(true, LINKTYPE_802_11, &records)
}

fn pcapng_capture(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut data = section(true);
    data.extend_from_slice(&interface(true, LINKTYPE_802_11 as u16, true));
    for (index, frame) in frames.iter().enumerate() {
        data.extend_from_slice(&epb(true, 0, (100 + index) as u64 * 1_000_000, frame));
    }
    data
}

fn write_temp(name: &str, data: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "wifit3-devtools-slicer-{}-{}",
        std::process::id(),
        name
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("capture.pcap");
    std::fs::write(&path, data).expect("write");
    path
}

#[test]
fn parses_all_five_phase_kinds_from_the_first_epoch() {
    let log = "\
[1000.000] boot: starting capture
[1001.500] [1001.500] INSERT THE USB CARD NOW
[1002.000] Running: airmon-ng start wlan0mon
[1003.250] [1003.250] [AIRODUMP] start --band abg
[1004.000] [AIRODUMP] stopped
[1005.000] FAST-HOP set channel 6
[1006.000] this line has no phase marker
  [1007.000] indented epochs are ignored
[1008.000] Running: aireplay-ng --test wlan0mon
";

    let phases = parse_log_str(log);
    let labels: Vec<&str> = phases.iter().map(|phase| phase.cmd.as_str()).collect();
    assert_eq!(
        labels,
        vec![
            "<hardware_plugin_and_initialization>",
            "airmon-ng start wlan0mon",
            "<AIRODUMP --band abg, native 250ms hop START>",
            "<AIRODUMP STOP>",
            "fast-hop 0.25s -> ch 6",
            "aireplay-ng --test wlan0mon",
        ]
    );
    let epochs: Vec<f64> = phases.iter().map(|phase| phase.epoch).collect();
    assert_eq!(epochs, vec![1001.5, 1002.0, 1003.25, 1004.0, 1005.0, 1008.0]);
}

#[test]
fn a_second_inline_epoch_does_not_become_the_phase_epoch() {
    let phases = parse_log_str("[42.500] [42.999] [AIRODUMP] start\n");
    assert_eq!(phases.len(), 1);
    assert_eq!(phases[0].epoch, 42.5);
    assert_eq!(phases[0].cmd, "<AIRODUMP --band abg, native 250ms hop START>");
}

#[test]
fn parse_log_reads_a_file() {
    let dir = std::env::temp_dir().join(format!(
        "wifit3-devtools-slicer-log-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("main.log");
    std::fs::write(&path, "[1.000] Running: iw dev wlan0 info\n").expect("write");

    let phases = parse_log(&path).expect("parse log");
    assert_eq!(phases, vec![phase(1.0, "iw dev wlan0 info")]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn skips_lines_the_baseline_aborts_on() {
    // `Running:` without trailing whitespace: the baseline's regex misses and
    // the script aborts; the port skips the line.
    let phases = parse_log_str("[1.000] Running:\n[2.000] Running: iw dev wlan0 info\n");
    assert_eq!(phases, vec![phase(2.0, "iw dev wlan0 info")]);

    // `FAST-HOP set channel` without a channel token.
    let phases = parse_log_str("[1.000] FAST-HOP set channel\n[2.000] FAST-HOP set channel 11\n");
    assert_eq!(phases, vec![phase(2.0, "fast-hop 0.25s -> ch 11")]);
}

#[test]
fn segments_split_the_capture_at_the_phase_epochs() {
    let frames = frames_802_11(5);
    let data = classic_capture(&frames);
    let phases = vec![phase(100.5, "first"), phase(102.5, "second"), phase(1000.0, "past-end")];

    let segments = slice_frames(&wifit3_storage::pcap::pcap_frames(&data), &phases);

    assert_eq!(
        segments,
        vec![
            // 100.5 -> frames 2..=3 (101, 102)
            segment(0, Some(2), Some(3), 2),
            // 102.5 -> frames 4..=5 (103, 104)
            segment(1, Some(4), Some(5), 2),
            // past the end of the capture
            segment(2, None, None, 0),
        ]
    );
}

#[test]
fn the_last_phase_runs_to_the_end_of_the_capture() {
    let frames = frames_802_11(3);
    let phases = vec![phase(100.0, "only"), phase(101.0, "second")];

    let segments =
        slice_frames(&wifit3_storage::pcap::pcap_frames(&classic_capture(&frames)), &phases);

    assert_eq!(segments[0].count, 1); // frame 1 only
    assert_eq!(segments[0].start_frame, Some(1));
    assert_eq!(segments[0].end_frame, Some(1));
    assert_eq!(segments[1].count, 2); // frames 2..=3
    assert_eq!(segments[1].start_frame, Some(2));
    assert_eq!(segments[1].end_frame, Some(3));
}

#[test]
fn slices_both_pcap_and_pcapng() {
    let frames = frames_802_11(4);
    let classic = classic_capture(&frames);
    let pcapng = pcapng_capture(&frames);
    let phases = vec![phase(100.5, "first"), phase(102.0, "second")];

    let classic_segments = slice_frames(&wifit3_storage::pcap::pcap_frames(&classic), &phases);
    let pcapng_segments = slice_frames(&wifit3_storage::pcap::pcap_frames(&pcapng), &phases);

    assert_eq!(classic_segments, pcapng_segments);
    // Phase 0 is [100.5, 102.0): frame 2 (epoch 101) only; phase 1 owns
    // frames 3..=4 (epochs 102, 103).
    assert_eq!(classic_segments[0].count, 1);
    assert_eq!(classic_segments[1].count, 2);
}

#[test]
fn render_table_matches_the_baseline_layout() {
    let frames = frames_802_11(5);
    let phases = vec![phase(100.5, "first phase"), phase(102.5, "second phase")];
    let table =
        render_table(&wifit3_storage::pcap::pcap_frames(&classic_capture(&frames)), &phases);

    let lines: Vec<&str> = table.lines().collect();
    assert_eq!(lines.len(), 4);

    // Column widths: 52 / 15 / 12 / 10 / 8, joined by " | ".
    let fields: Vec<&str> = lines[0].split(" | ").collect();
    assert_eq!(fields.len(), 5);
    assert_eq!(fields[0].len(), 52);
    assert_eq!(fields[1].len(), 15);
    assert_eq!(fields[2].len(), 12);
    assert_eq!(fields[3].len(), 10);
    assert_eq!(fields[4].len(), 8);
    assert!(lines[1].bytes().all(|b| b == b'-'));
    assert_eq!(lines[1].len(), 108);

    assert!(lines[2].starts_with("first phase"), "{}", lines[2]);
    assert!(lines[2].contains("100.500"), "{}", lines[2]);
    let fields: Vec<&str> = lines[2].split(" | ").collect();
    assert_eq!(fields.len(), 5);
    assert_eq!(fields[1].trim(), "100.500");
    assert_eq!(fields[2].trim(), "2");
    assert_eq!(fields[3].trim(), "3");
    assert_eq!(fields[4].trim(), "2");

    assert!(lines[3].starts_with("second phase"), "{}", lines[3]);
    assert!(lines[3].contains("102.500"), "{}", lines[3]);
    let fields: Vec<&str> = lines[3].split(" | ").collect();
    assert_eq!(fields[2].trim(), "4");
    assert_eq!(fields[3].trim(), "5");
    assert_eq!(fields[4].trim(), "2");
}

#[test]
fn writes_one_pcap_per_non_empty_segment() {
    let frames = frames_802_11(5);
    let phases = vec![phase(100.5, "first"), phase(102.5, "second"), phase(1000.0, "past-end")];
    let path = write_temp("segments", &classic_capture(&frames));
    let frames_loaded = wifit3_storage::pcap::pcap_frames(&std::fs::read(&path).expect("read"));

    let dir = path.parent().expect("parent");
    let written = write_segment_pcaps(dir, "out", &frames_loaded, &phases).expect("write segments");

    // The past-end phase has no frames and produces no file.
    assert_eq!(written.len(), 2);
    assert!(written[0].ends_with("out_segment_01.pcap"));
    assert!(written[1].ends_with("out_segment_02.pcap"));

    let first = wifit3_storage::pcap::read_pcap(&written[0]);
    assert_eq!(first.len(), 2);
    assert_eq!(first[0].0, frames[1]);
    assert_eq!(first[1].0, frames[2]);
    assert_eq!(first[0].1, 101.0);
    assert_eq!(first[1].1, 102.0);

    let second = wifit3_storage::pcap::read_pcap(&written[1]);
    assert_eq!(second.len(), 2);
    assert_eq!(second[0].0, frames[3]);
    assert_eq!(second[1].0, frames[4]);
    assert_eq!(second[1].1, 104.0);
}

#[test]
fn slice_pcap_errors_on_a_missing_file() {
    let missing = PathBuf::from("/nonexistent/wifit3/capture.pcap");
    assert!(super::slice_pcap(&missing, &[phase(1.0, "x")]).is_err());
}
