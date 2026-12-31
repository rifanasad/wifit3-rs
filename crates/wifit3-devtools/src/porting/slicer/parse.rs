//! Phase-boundary parsing for capture logs.

use std::io;
use std::path::Path;

use super::{AIRODUMP_START_LABEL, AIRODUMP_STOP_LABEL, HARDWARE_PLUGIN_LABEL, Phase};

/// Parses the leading `[<epoch>]` of a line, as the baseline's
/// `^\[(\d+\.\d+)\]` does: digits on both sides of the dot, anchored at the
/// start of the line. Returns the epoch and the byte offset just past the
/// closing bracket, which is where the baseline starts its `rest`.
fn leading_epoch(line: &str) -> Option<(f64, usize)> {
    let rest = line.strip_prefix('[')?;
    let whole_end = rest.find('.')?;
    let whole = &rest[..whole_end];
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let after_dot = &rest[whole_end + 1..];
    let close = after_dot.find(']')?;
    let fraction = &after_dot[..close];
    if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let epoch: f64 = format!("{whole}.{fraction}").parse().ok()?;
    // 1 for '[' + whole_end + 1 for the dot + close + 1 for ']'.
    let offset = 1 + (whole_end + 1) + (close + 1);
    Some((epoch, offset))
}

/// Extracts the phase boundaries from log text, in file order.
///
/// Recognises the marker, `Running:` commands, the airodump start/stop pair
/// and each fast-hop line, using the first epoch on the line. Lines without a
/// leading epoch, and lines that match no phase, are ignored. All five phase
/// kinds are checked in the baseline's order, so a line carrying several
/// markers takes the earliest one.
pub fn parse_log_str(text: &str) -> Vec<Phase> {
    let mut phases = Vec::new();
    for line in text.lines() {
        let Some((epoch, after)) = leading_epoch(line) else {
            continue;
        };
        let rest = &line[after..];

        if line.contains("INSERT THE USB CARD NOW") {
            phases.push(Phase { epoch, cmd: HARDWARE_PLUGIN_LABEL.to_string() });
        } else if let Some(pos) = rest.find("Running:") {
            let tail = &rest[pos + "Running:".len()..];
            // The baseline's `Running:\s+(.*)` needs at least one whitespace
            // character; without it the regex misses and the script aborts,
            // so the line is skipped here instead.
            let stripped = tail.trim_start();
            if stripped.len() == tail.len() {
                continue;
            }
            phases.push(Phase { epoch, cmd: stripped.trim_end().to_string() });
        } else if rest.contains("[AIRODUMP] start") {
            phases.push(Phase { epoch, cmd: AIRODUMP_START_LABEL.to_string() });
        } else if rest.contains("[AIRODUMP] stopped") {
            phases.push(Phase { epoch, cmd: AIRODUMP_STOP_LABEL.to_string() });
        } else if let Some(pos) = rest.find("FAST-HOP set channel") {
            let after = &rest[pos + "FAST-HOP set channel".len()..];
            // The baseline's pattern requires exactly one space before the
            // channel token; without it the regex misses and the script
            // aborts, so the line is skipped here instead.
            let Some(after_space) = after.strip_prefix(' ') else {
                continue;
            };
            let token = after_space.split(|c: char| c.is_whitespace()).next().unwrap_or("");
            if token.is_empty() {
                continue;
            }
            phases.push(Phase { epoch, cmd: format!("fast-hop 0.25s -> ch {token}") });
        }
    }
    phases
}

/// Reads `path` and extracts its phase boundaries; a read or UTF-8 error is
/// returned as [`io::Error`] instead of the baseline's printed message and
/// partial list.
pub fn parse_log(path: &Path) -> io::Result<Vec<Phase>> {
    let text = std::fs::read_to_string(path)?;
    Ok(parse_log_str(&text))
}
