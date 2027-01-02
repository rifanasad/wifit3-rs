//! Focus event log band: bottom-left, bordered, capped at 500 lines.
//!
//! Mirrors `focus_v2/log_band.py` (`border_title = "LOG"`, `max_lines=500`,
//! seeded with initial lines, live `write`, `clear`).

use std::collections::VecDeque;

pub const TITLE: &str = "LOG";
pub const MAX_LINES: usize = 500;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogBand {
    lines: VecDeque<String>,
}

impl LogBand {
    pub fn new(initial: &[String]) -> Self {
        let mut band = Self::default();
        for line in initial {
            band.write(line.clone());
        }
        band
    }

    pub fn title(&self) -> &'static str {
        TITLE
    }

    pub fn lines(&self) -> Vec<String> {
        self.lines.iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// Append a line, dropping the oldest once past the 500-line cap.
    pub fn write(&mut self, line: impl Into<String>) {
        self.lines.push_back(line.into());
        while self.lines.len() > MAX_LINES {
            self.lines.pop_front();
        }
    }

    pub fn clear(&mut self) {
        self.lines.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_writes_and_clears() {
        let mut band = LogBand::new(&["one".to_string(), "two".to_string()]);
        assert_eq!(band.title(), "LOG");
        assert_eq!(band.lines(), vec!["one", "two"]);
        band.write("three");
        assert_eq!(band.len(), 3);
        band.clear();
        assert!(band.is_empty());
    }

    #[test]
    fn caps_at_500_lines() {
        let mut band = LogBand::new(&[]);
        for index in 0..505 {
            band.write(index.to_string());
        }
        assert_eq!(band.len(), MAX_LINES);
        let lines = band.lines();
        assert_eq!(lines.first().map(String::as_str), Some("5"));
        assert_eq!(lines.last().map(String::as_str), Some("504"));
    }
}
