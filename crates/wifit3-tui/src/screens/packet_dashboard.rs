//! Packet dashboard: multi-row sparkline state and plain-text rendering.
//!
//! Mirrors `focus_v2/packet_dashboard.py` without Rich/Textual: history is a
//! 256-sample ring per row, live sampling diffs cumulative `packet_stats`
//! snapshots, and the unbound fallback generates deterministic fake samples.
//! Colours are kept as names in [`DashboardRow`] but not rendered; a flat row
//! is reported through [`PacketDashboard::row_dimmed`] instead of a dim style.
//! Python's `hash()` is salted per process, so the fake generator seeds each
//! row's phase deterministically from its key bytes (documented typed diff).

use std::collections::{BTreeMap, VecDeque};

use wifit3_types::AccessPoint;

use super::iface::round_ties_even;

pub const HISTORY: usize = 256;
pub const SAMPLE_S: f64 = 0.4;
pub const LABEL_W: usize = 6;
pub const NUM_W: usize = 5;
pub const GUTTER: usize = LABEL_W + 1 + 1 + NUM_W;
const BLOCKS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashboardRow {
    pub key: &'static str,
    pub label: &'static str,
    pub color: &'static str,
    pub peak: u64,
    pub as_rate: bool,
}

const BEACON: DashboardRow =
    DashboardRow { key: "beacon", label: "beacon", color: "cyan", peak: 10, as_rate: true };
const DATA: DashboardRow =
    DashboardRow { key: "data", label: "data", color: "blue", peak: 240, as_rate: true };
const WEP_IV: DashboardRow =
    DashboardRow { key: "wep_iv", label: "wep iv", color: "green", peak: 120, as_rate: true };
const EAPOL: DashboardRow =
    DashboardRow { key: "eapol", label: "eapol", color: "green", peak: 4, as_rate: false };
const INJECT: DashboardRow =
    DashboardRow { key: "inject", label: "inject", color: "orange1", peak: 30, as_rate: true };
const DEAUTH: DashboardRow =
    DashboardRow { key: "deauth", label: "deauth", color: "red", peak: 12, as_rate: true };

/// The 5 dashboard rows for this target's family.
pub fn dashboard_rows(ap: &AccessPoint) -> Vec<DashboardRow> {
    let enc = ap.encryption.to_ascii_uppercase();
    let mut rows = vec![BEACON, DATA];
    if enc == "WEP" {
        rows.push(WEP_IV);
    } else if !enc.is_empty() && enc != "OPEN" {
        rows.push(EAPOL);
    }
    rows.extend([INJECT, DEAUTH]);
    rows
}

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

    pub fn bar_width(width: usize) -> usize {
        width.saturating_sub(GUTTER).max(4)
    }

    fn col(value: u64, peak: u64, levels: u64) -> i64 {
        if value == 0 {
            return 0;
        }
        let scaled = (value as f64 / peak.max(1) as f64) * levels as f64;
        round_ties_even(scaled).clamp(1, levels as i64)
    }

    fn window(&self, key: &str, bar_width: usize) -> Vec<u64> {
        self.hist
            .get(key)
            .map(|ring| {
                let skip = ring.len().saturating_sub(bar_width);
                ring.iter().skip(skip).copied().collect()
            })
            .unwrap_or_default()
    }

    fn recent(&self, key: &str) -> Vec<u64> {
        self.hist
            .get(key)
            .map(|ring| {
                let skip = ring.len().saturating_sub(6);
                ring.iter().skip(skip).copied().collect()
            })
            .unwrap_or_default()
    }

    /// A row is dimmed whole when nothing was sampled in the drawn window.
    pub fn row_dimmed(&self, key: &str, width: usize) -> bool {
        let window = self.window(key, Self::bar_width(width));
        !window.iter().any(|&value| value != 0)
    }

    fn number(&self, row: &DashboardRow) -> String {
        let recent = self.recent(row.key);
        if row.as_rate {
            let sum: u64 = recent.iter().sum();
            let avg =
                if recent.is_empty() { 0.0 } else { sum as f64 / (recent.len() as f64 * SAMPLE_S) };
            format!("{avg:.0}/s")
        } else {
            recent.iter().sum::<u64>().to_string()
        }
    }

    fn format_row(label: &str, cells: &str, num: &str, bar_width: usize) -> String {
        format!("{label:>6} {cells:>bar_width$} {num:<5}")
    }

    fn clip_ellipsis(line: &str, width: usize) -> String {
        let count = line.chars().count();
        if count <= width {
            return line.to_string();
        }
        if width == 0 {
            return String::new();
        }
        let mut out: String = line.chars().take(width - 1).collect();
        out.push('…');
        out
    }

    /// Render plain-text lines for a `width`-wide, optionally `height`-tall
    /// content area (`two_rows` mirrors the `-tall` breakpoint).
    pub fn render(&self, width: usize, height: Option<usize>, two_rows: bool) -> Vec<String> {
        let width = if width == 0 { 50 } else { width };
        let bar_width = Self::bar_width(width);
        let mut lines = Vec::new();
        for row in &self.rows {
            let window = self.window(row.key, bar_width);
            let peak = window.iter().copied().max().unwrap_or(0).max(1);
            let num = self.number(row);
            if two_rows {
                let upper: String = window
                    .iter()
                    .map(|&value| {
                        let index = (Self::col(value, peak, 16) - 8).max(0) as usize;
                        BLOCKS[index.min(8)]
                    })
                    .collect();
                let lower: String = window
                    .iter()
                    .map(|&value| {
                        let index = Self::col(value, peak, 16).clamp(1, 8) as usize;
                        BLOCKS[index.min(8)]
                    })
                    .collect();
                lines.push(Self::format_row("", &upper, "", bar_width));
                lines.push(Self::format_row(row.label, &lower, &num, bar_width));
            } else {
                let cells: String = window
                    .iter()
                    .map(|&value| {
                        let index = Self::col(value, peak, 8).clamp(1, 8) as usize;
                        BLOCKS[index.min(8)]
                    })
                    .collect();
                lines.push(Self::format_row(row.label, &cells, &num, bar_width));
            }
        }
        if let Some(footer) = &self.footer {
            for line in footer {
                let lead = width.saturating_sub(line.chars().count()) / 2;
                lines.push(format!("{}{}", " ".repeat(lead), Self::clip_ellipsis(line, width)));
            }
        }
        let total_height = height.unwrap_or(lines.len());
        let pad = total_height.saturating_sub(lines.len()) / 2;
        let mut out = vec![String::new(); pad];
        out.append(&mut lines);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifit3_types::Bssid;

    fn ap_with_encryption(encryption: &str) -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse("00:00:00:00:00:01").expect("bssid"));
        ap.encryption = encryption.to_string();
        ap
    }

    #[test]
    fn rows_follow_encryption_family() {
        let wep = dashboard_rows(&ap_with_encryption("WEP"));
        let keys: Vec<&str> = wep.iter().map(|row| row.key).collect();
        assert_eq!(keys, ["beacon", "data", "wep_iv", "inject", "deauth"]);
        let wpa = dashboard_rows(&ap_with_encryption("WPA2"));
        assert!(wpa.iter().any(|row| row.key == "eapol"));
        assert!(!wpa.iter().any(|row| row.key == "wep_iv"));
        let open = dashboard_rows(&ap_with_encryption("OPEN"));
        assert_eq!(open.len(), 4);
        let empty = dashboard_rows(&ap_with_encryption(""));
        assert_eq!(empty.len(), 4);
        assert!(!wpa[2].as_rate);
        assert_eq!(wpa[2].peak, 4);
        assert_eq!(wpa[0].color, "cyan");
    }

    #[test]
    fn fake_samples_are_deterministic_and_pulse() {
        let rows = dashboard_rows(&ap_with_encryption("WPA2"));
        let mut a = PacketDashboard::new(rows.clone());
        let mut b = PacketDashboard::new(rows);
        for _ in 0..11 {
            a.sample_fake();
            b.sample_fake();
        }
        assert_eq!(a.history("inject"), b.history("inject"));
        assert_eq!(a.history("inject").expect("hist").last().copied(), Some(21));
        assert_eq!(a.history("data").expect("hist").len(), HISTORY);
    }

    #[test]
    fn live_sampling_diffs_snapshots_and_drops_negative() {
        let rows = dashboard_rows(&ap_with_encryption("WPA2"));
        let mut dash = PacketDashboard::new(rows.clone());
        let mut first = BTreeMap::new();
        first.insert("beacon".to_string(), 100u64);
        dash.reconfigure(rows, Some("00:00:00:00:00:01"), Some(first.clone()));
        dash.tick(Some(&first));
        assert_eq!(dash.history("beacon").expect("hist").last().copied(), Some(0));
        let mut second = BTreeMap::new();
        second.insert("beacon".to_string(), 105u64);
        dash.tick(Some(&second));
        assert_eq!(dash.history("beacon").expect("hist").last().copied(), Some(5));
        let mut regressed = BTreeMap::new();
        regressed.insert("beacon".to_string(), 90u64);
        dash.tick(Some(&regressed));
        assert_eq!(dash.history("beacon").expect("hist").last().copied(), Some(0));
    }

    #[test]
    fn render_one_row_two_row_footer_and_padding() {
        let rows = vec![BEACON];
        let mut dash = PacketDashboard::new(rows);
        let one = dash.render(20, None, false);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].chars().count(), 20);
        assert!(one[0].starts_with("beacon "));
        assert!(dash.row_dimmed("beacon", 20));
        let two = dash.render(20, None, true);
        assert_eq!(two.len(), 2);
        assert_eq!(two[0].chars().count(), 20);
        assert!(dash.set_footer(Some(vec!["status".to_string()])));
        assert!(!dash.set_footer(Some(vec!["status".to_string()])));
        let padded = dash.render(20, Some(8), false);
        assert_eq!(padded.len(), 5);
        assert_eq!(padded[0], "");
        assert!(padded[3].trim_start().starts_with("beacon"));
        assert!(dash.set_footer(None));
        assert!(!dash.set_footer(Some(Vec::new())));
    }
}
