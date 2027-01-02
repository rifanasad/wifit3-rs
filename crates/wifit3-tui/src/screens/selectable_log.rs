//! Selectable log widget (plan §11.2 increment 8): the port of the
//! baseline's `selectable_rich_log.py` — keyboard selection over the log
//! band with a copy surface for the clipboard seam.
//!
//! Typed differences from the baseline: selection markers are plain text
//! (`▸`/space) instead of Rich reverse-video (colorless per ADR-0003), and
//! writing a line clears the selection — the bounded band shifts its indices
//! (`LogBand` drops the oldest line past the cap), so a live selection would
//! point at the wrong rows.

use super::log_band::LogBand;

/// One selection: `anchor` is where it started, `head` where it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    pub anchor: usize,
    pub head: usize,
}

impl Selection {
    /// The inclusive, normalized `(start, end)` row range.
    pub fn range(self) -> (usize, usize) {
        (self.anchor.min(self.head), self.anchor.max(self.head))
    }

    /// Whether `index` falls inside the selection.
    pub fn contains(self, index: usize) -> bool {
        let (start, end) = self.range();
        (start..=end).contains(&index)
    }
}

/// Marker prefix for a selected row (plain-text stand-in for Rich highlight).
pub const SELECTED_MARKER: &str = "▸ ";
/// Marker prefix for an unselected row (aligns with the selected marker).
pub const PLAIN_MARKER: &str = "  ";

#[derive(Debug, Clone, Default)]
pub struct SelectableLog {
    band: LogBand,
    selection: Option<Selection>,
}

impl SelectableLog {
    /// Seed the widget with initial lines (the band's 500-line cap applies).
    pub fn with_lines(lines: &[String]) -> Self {
        Self { band: LogBand::new(lines), selection: None }
    }

    /// Append a line; any selection is cleared because the band may shift.
    pub fn write(&mut self, line: impl Into<String>) {
        self.band.write(line);
        self.selection = None;
    }

    pub fn len(&self) -> usize {
        self.band.len()
    }

    pub fn is_empty(&self) -> bool {
        self.band.is_empty()
    }

    pub fn lines(&self) -> Vec<String> {
        self.band.lines()
    }

    /// Drop every line and the selection.
    pub fn clear(&mut self) {
        self.band.clear();
        self.selection = None;
    }

    /// The caret row: the selection head when selecting, else the last line.
    pub fn cursor(&self) -> usize {
        self.selection
            .map(|selection| selection.head)
            .unwrap_or_else(|| self.band.len().saturating_sub(1))
    }

    /// Begin a selection at the caret (no-op on an empty log).
    pub fn select_start(&mut self) {
        if self.band.is_empty() {
            return;
        }
        let caret = self.cursor();
        self.selection = Some(Selection { anchor: caret, head: caret });
    }

    /// Move the selection head by `delta` rows (clamped to the log); starts a
    /// selection at the caret when none is active.
    pub fn move_head(&mut self, delta: i64) {
        if self.band.is_empty() {
            return;
        }
        let caret = self.cursor() as i64;
        let last = self.band.len() as i64 - 1;
        let head = (caret + delta).clamp(0, last) as usize;
        let anchor = self.selection.map_or(caret as usize, |s| s.anchor);
        self.selection = Some(Selection { anchor, head });
    }

    pub fn clear_selection(&mut self) {
        self.selection = None;
    }

    /// The active selection, if any.
    pub fn selection(&self) -> Option<Selection> {
        self.selection
    }

    /// The selected rows joined with newlines — the clipboard payload.
    pub fn selected_text(&self) -> Option<String> {
        let selection = self.selection?;
        let (start, end) = selection.range();
        let lines = self.band.lines();
        if start >= lines.len() {
            return None;
        }
        Some(lines[start..=end].join("\n"))
    }

    /// Render every row with its selection marker (`▸` selected, space plain).
    pub fn render(&self) -> Vec<String> {
        self.band
            .lines()
            .iter()
            .enumerate()
            .map(|(index, line)| {
                let selected = self.selection.is_some_and(|s| s.contains(index));
                format!("{}{line}", if selected { SELECTED_MARKER } else { PLAIN_MARKER })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded() -> SelectableLog {
        SelectableLog::with_lines(&["one".to_string(), "two".to_string(), "three".to_string()])
    }

    #[test]
    fn select_start_then_move_extends_and_normalizes() {
        let mut log = seeded();
        log.select_start(); // caret = last row (2)
        log.move_head(-2); // head = 0, anchor = 2
        let selection = log.selection().expect("selection");
        assert_eq!(selection.range(), (0, 2), "range normalizes anchor>head");
        assert!(selection.contains(1));
        assert!(!Selection { anchor: 5, head: 5 }.contains(4));
    }

    #[test]
    fn move_head_without_selection_starts_one_at_the_caret() {
        let mut log = seeded();
        log.move_head(-1); // no selection yet: anchor=head=caret(2) → head 1
        assert_eq!(log.selection().map(|s| s.range()), Some((1, 2)));
    }

    #[test]
    fn move_head_clamps_at_both_ends() {
        let mut log = seeded();
        log.select_start();
        log.move_head(-99);
        assert_eq!(log.selection().map(|s| s.head), Some(0));
        log.move_head(99);
        assert_eq!(log.selection().map(|s| s.head), Some(2));
    }

    #[test]
    fn selected_text_joins_the_range() {
        let mut log = seeded();
        log.select_start();
        log.move_head(-2);
        assert_eq!(log.selected_text().as_deref(), Some("one\ntwo\nthree"));
    }

    #[test]
    fn write_clears_the_selection_because_rows_shift() {
        let mut log = seeded();
        log.select_start();
        assert!(log.selection().is_some());
        log.write("four");
        assert_eq!(log.selection(), None, "a shifted band invalidates rows");
        assert_eq!(log.selected_text(), None);
    }

    #[test]
    fn render_marks_only_selected_rows() {
        let mut log = seeded();
        log.select_start();
        log.move_head(-1); // rows 1..=2
        assert_eq!(
            log.render(),
            [
                format!("{PLAIN_MARKER}one"),
                format!("{SELECTED_MARKER}two"),
                format!("{SELECTED_MARKER}three"),
            ]
        );
    }

    #[test]
    fn empty_log_ignores_selection_operations() {
        let mut log = SelectableLog::default();
        log.select_start();
        log.move_head(1);
        assert_eq!(log.selection(), None);
        assert_eq!(log.selected_text(), None);
        assert!(log.render().is_empty());
    }

    #[test]
    fn clear_drops_lines_and_selection() {
        let mut log = seeded();
        log.select_start();
        log.clear();
        assert!(log.is_empty());
        assert_eq!(log.selection(), None);
    }
}
