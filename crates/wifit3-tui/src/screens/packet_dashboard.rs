//! Packet dashboard: multi-row sparkline state and plain-text rendering.
//!
//! Mirrors `focus_v2/packet_dashboard.py` without Rich/Textual: history is a
//! 256-sample ring per row, live sampling diffs cumulative `packet_stats`
//! snapshots, and the unbound fallback generates deterministic fake samples.
//! Colours are kept as names in [`DashboardRow`] but not rendered; a flat row
//! is reported through [`PacketDashboard::row_dimmed`] instead of a dim style.
//! Python's `hash()` is salted per process, so the fake generator seeds each
//! row's phase deterministically from its key bytes (documented typed diff).
//!
//! State and sampling live here; the plain-text rendering lives in `render`.

use std::collections::{BTreeMap, VecDeque};

use super::iface::round_ties_even;

pub const HISTORY: usize = 256;
pub const SAMPLE_S: f64 = 0.4;
pub const LABEL_W: usize = 6;
pub const NUM_W: usize = 5;
pub const GUTTER: usize = LABEL_W + 1 + 1 + NUM_W;

mod render;
mod rows;

pub use rows::*;
#[allow(unused_imports)]
pub use wifit3_types::AccessPoint;

#[derive(Debug, Clone)]
pub struct PacketDashboard {
    rows: Vec<DashboardRow>,
    hist: BTreeMap<&'static str, VecDeque<u64>>,
    t: u64,
    bssid: Option<String>,
    prev: Option<BTreeMap<String, u64>>,
    footer: Option<Vec<String>>,
}

impl PacketDashboard {
    pub fn new(rows: Vec<DashboardRow>) -> Self {
        let hist = rows.iter().map(|row| (row.key, VecDeque::from(vec![0; HISTORY]))).collect();
        Self { rows, hist, t: 0, bssid: None, prev: None, footer: None }
    }

    pub fn rows(&self) -> &[DashboardRow] {
        &self.rows
    }

    pub fn footer(&self) -> Option<&[String]> {
        self.footer.as_deref()
    }

    pub fn is_live(&self) -> bool {
        self.bssid.is_some()
    }

    pub fn history(&self, key: &str) -> Option<Vec<u64>> {
        self.hist.get(key).map(|ring| ring.iter().copied().collect())
    }

    /// Point at a target: swap rows, clear history and footer, bind the live
    /// BSSID and seed the previous cumulative snapshot (when bound).
    pub fn reconfigure(
        &mut self,
        rows: Vec<DashboardRow>,
        bssid: Option<&str>,
        prev: Option<BTreeMap<String, u64>>,
    ) {
        self.hist = rows.iter().map(|row| (row.key, VecDeque::from(vec![0; HISTORY]))).collect();
        self.rows = rows;
        self.bssid = bssid.map(str::to_string);
        self.prev = if self.bssid.is_some() { prev } else { None };
        self.footer = None;
    }

    /// Set (or clear) the centered footer lines; no-op when unchanged.
    pub fn set_footer(&mut self, lines: Option<Vec<String>>) -> bool {
        let footer = lines.filter(|lines| !lines.is_empty());
        if footer == self.footer {
            return false;
        }
        self.footer = footer;
        true
    }

    /// One sampling tick: live diff when bound to a BSSID, fake otherwise.
    pub fn tick(&mut self, live_snapshot: Option<&BTreeMap<String, u64>>) {
        if self.bssid.is_some() {
            if let Some(snapshot) = live_snapshot {
                self.sample_live(snapshot);
            }
        } else {
            self.sample_fake();
        }
    }

    /// Diff a cumulative packet-stats snapshot into per-window deltas. The
    /// first snapshot only seeds `prev`; later ones append `max(0, snap-prev)`.
    pub fn sample_live(&mut self, snapshot: &BTreeMap<String, u64>) {
        if let Some(prev) = &self.prev {
            for row in &self.rows {
                let current = snapshot.get(row.key).copied().unwrap_or(0);
                let before = prev.get(row.key).copied().unwrap_or(0);
                let delta = current.saturating_sub(before);
                if let Some(ring) = self.hist.get_mut(row.key) {
                    ring.push_back(delta);
                    while ring.len() > HISTORY {
                        ring.pop_front();
                    }
                }
            }
        }
        self.prev = Some(snapshot.clone());
    }

    pub fn sample_fake(&mut self) {
        self.t += 1;
        for row in self.rows.clone() {
            let phase = row.key.bytes().fold(0u32, |acc, b| acc + u32::from(b)) % 7;
            let wobble = 0.8 + 0.4 * ((self.t as f64) / 4.0 + f64::from(phase)).sin();
            let mut sample = row.peak as f64 * SAMPLE_S * wobble;
            let pulse =
                matches!(row.key, "inject" | "deauth" | "eapol") && matches!(self.t % 11, 0 | 1);
            if pulse {
                sample += row.peak as f64 * SAMPLE_S * 0.8;
            }
            let value = round_ties_even(sample).max(0) as u64;
            if let Some(ring) = self.hist.get_mut(row.key) {
                ring.push_back(value);
                while ring.len() > HISTORY {
                    ring.pop_front();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
