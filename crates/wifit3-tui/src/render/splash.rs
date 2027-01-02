//! Splash screen rendering (baseline `SplashView`): one paragraph line per
//! device — the headless mirror of what the 11.2 terminal lane will later
//! draw inside a bordered block. Plain text per the crate convention; the
//! DeviceState colour palette is a theme-role concern for the render lane.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::widgets::{Paragraph, Widget};

use crate::screens::DeviceRow;

/// Column width the device name occupies before its status (baseline splash
/// rows render `name` + state text; the padding keeps statuses aligned).
/// Shared with the app content mapper (`app::content`).
pub const NAME_WIDTH: usize = 24;

/// Render one `name  status` line per device, capped at `area.height` rows —
/// extra devices stay in the model (scrolling is a render-lane concern).
/// The status wording is the model's own (`DeviceRow::status`).
pub fn render_devices(buf: &mut Buffer, area: Rect, rows: &[DeviceRow]) {
    for (index, row) in rows.iter().enumerate() {
        if index >= area.height as usize {
            break;
        }
        Paragraph::new(format!(
            "{:<NAME_WIDTH$} {}",
            row.name,
            row.status(),
            NAME_WIDTH = NAME_WIDTH
        ))
        .render(Rect::new(area.left(), area.top() + index as u16, area.width, 1), buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::buffer_lines;
    use crate::screens::DeviceState;

    #[test]
    fn renders_one_line_per_device_with_model_status() {
        let rows = [
            DeviceRow::new("card0", DeviceState::Ready),
            DeviceRow::new("card1", DeviceState::NeedsSetup),
            DeviceRow::new("card2", DeviceState::Busy),
            DeviceRow::new("card3", DeviceState::Error("no permission".to_string())),
        ];
        let area = Rect::new(0, 0, 48, 4);
        let mut buf = Buffer::empty(area);
        render_devices(&mut buf, area, &rows);
        let lines = buffer_lines(&buf, area);
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with("card0") && lines[0].contains("ready"));
        assert!(lines[1].contains("needs setup"));
        assert!(lines[2].contains("busy"));
        assert!(lines[3].contains("error: no permission"));
    }

    #[test]
    fn caps_at_area_height() {
        let rows = [
            DeviceRow::new("first", DeviceState::Ready),
            DeviceRow::new("second", DeviceState::Ready),
        ];
        // a 1-row area renders only the first device; the second stays in the
        // model (scrolling is a render-lane concern).
        let area = Rect::new(0, 0, 32, 1);
        let mut buf = Buffer::empty(area);
        render_devices(&mut buf, area, &rows);
        let lines = buffer_lines(&buf, area);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("first"));
    }
}
