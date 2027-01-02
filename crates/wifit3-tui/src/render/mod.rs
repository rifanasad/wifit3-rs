//! Render backend foundation (plan §11.2, ADR-0003): map headless screen
//! state onto ratatui widgets and draw into ratatui `Buffer`s — fully
//! headless (no TTY required), giving the render lane a testable seam before
//! the crossterm terminal adapter (raw mode, restore-on-failure) lands.

pub mod content;
pub mod event_pump;
pub mod splash;
pub mod terminal;
pub mod terminal_backend;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;

/// Extract the rendered text of each row of `area`, right-trimmed, so
/// snapshot tests assert plain strings without a terminal.
pub fn buffer_lines(buf: &Buffer, area: Rect) -> Vec<String> {
    let mut lines = Vec::new();
    for y in area.top()..area.bottom() {
        let mut row = String::new();
        for x in area.left()..area.right() {
            row.push_str(buf[(x, y)].symbol());
        }
        lines.push(row.trim_end().to_string());
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::widgets::{Paragraph, Widget};

    #[test]
    fn buffer_lines_returns_trimmed_rows() {
        let area = Rect::new(0, 0, 12, 2);
        let mut buf = Buffer::empty(area);
        Paragraph::new("hello   ").render(Rect::new(0, 0, 12, 1), &mut buf);
        let lines = buffer_lines(&buf, area);
        assert_eq!(lines, vec!["hello".to_string(), String::new()]);
    }
}
