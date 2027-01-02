//! Terminal backend (plan §11.2 increment 3): presents [`ViewState`] frames
//! to the terminal through the [`TerminalOps`] seam. This increment renders
//! minimal chrome (a header line plus a modal/stack detail line); the
//! per-screen widget mappings land in later increments. The whole path is
//! injectable: tests drive it with a capturing ops double, exactly like the
//! runtime's own headless tests do.

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::widgets::{Paragraph, Widget};

use crate::ctx::ViewState;
use crate::render::terminal::TerminalOps;
use crate::runtime::{Backend, RuntimeError};

#[cfg(test)]
mod tests;

/// [`Backend`] implementation drawing through the terminal ops seam.
pub struct TerminalBackend<Ops: TerminalOps> {
    ops: Ops,
}

impl<Ops: TerminalOps> TerminalBackend<Ops> {
    pub fn new(ops: Ops) -> Self {
        Self { ops }
    }

    /// Mutable access to the operation seam (tests inspect captured frames).
    pub fn ops(&mut self) -> &mut Ops {
        &mut self.ops
    }
}

impl<Ops: TerminalOps> Backend for TerminalBackend<Ops> {
    fn present(&mut self, view: &ViewState) -> Result<(), RuntimeError> {
        // Re-query the size every frame: resizes land between frames.
        let (columns, rows) = self.ops.size().map_err(|_| RuntimeError::BackendPresent)?;
        if columns == 0 || rows == 0 {
            return Err(RuntimeError::BackendPresent);
        }
        let area = Rect::new(0, 0, columns, rows);
        let mut buf = Buffer::empty(area);
        render_chrome(&mut buf, area, view);
        self.ops.draw(&buf).map_err(|_| RuntimeError::BackendPresent)?;
        Ok(())
    }
}

/// Minimal chrome: a header line (screen · focus · modals · theme) and a
/// detail line (the open modal id, else the screen stack). Plain text per
/// the crate convention — colour/styling is a theme-role concern for the
/// render lane, and the screen bodies map widget-by-widget in later
/// increments.
fn render_chrome(buf: &mut Buffer, area: Rect, view: &ViewState) {
    let focus = view.focus.as_deref().unwrap_or("-");
    let header = format!(
        "{} · focus {} · modals {} · theme {}",
        view.screen, focus, view.modal_depth, view.theme
    );
    let detail = match view.modal {
        Some(modal) => format!("modal: {modal}"),
        None => view.screen_stack.join(" → "),
    };
    Paragraph::new(header).render(Rect::new(area.left(), area.top(), area.width, 1), buf);
    if area.height > 1 {
        Paragraph::new(detail).render(Rect::new(area.left(), area.top() + 1, area.width, 1), buf);
    }
}
