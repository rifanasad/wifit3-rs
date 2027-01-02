use super::super::iface::round_ties_even;
use super::{DashboardRow, GUTTER, PacketDashboard, SAMPLE_S};

const BLOCKS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

impl PacketDashboard {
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
