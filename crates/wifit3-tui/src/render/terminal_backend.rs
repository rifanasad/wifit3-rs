//! Terminal backend (plan §11.2 increment 3+4): presents [`ViewState`]
//! frames to the terminal through the [`TerminalOps`] seam. A frame is the
//! chrome (screen · focus · modals · theme header + screen-stack detail
//! line), optional body lines from a [`ContentSource`] (the app handler's
//! screen models wire through that seam in later increments), and — when a
//! modal is open — a centered bordered overlay box. Everything stays
//! headlessly testable through the injectable ops.

use ratatui::buffer::Buffer;
use ratatui::layout::{Alignment, Rect};
use ratatui::widgets::{Block, Paragraph, Widget};

use crate::ctx::ViewState;
use crate::render::content::{ContentSource, NoContent, ScreenContent};
use crate::render::terminal::TerminalOps;
use crate::runtime::{Backend, RuntimeError};

#[cfg(test)]
mod tests;

/// [`Backend`] implementation drawing chrome + body content + the modal
/// overlay through the terminal ops seam.
pub struct TerminalBackend<Ops: TerminalOps, C: ContentSource = NoContent> {
    ops: Ops,
    content: C,
}

impl<Ops: TerminalOps> TerminalBackend<Ops, NoContent> {
    pub fn new(ops: Ops) -> Self {
        Self { ops, content: NoContent }
    }
}

impl<Ops: TerminalOps, C: ContentSource> TerminalBackend<Ops, C> {
    /// Backend with a content source (screen body lines under the chrome).
    pub fn with_content(ops: Ops, content: C) -> Self {
        Self { ops, content }
    }

    /// Mutable access to the operation seam (tests inspect captured frames).
    pub fn ops(&mut self) -> &mut Ops {
        &mut self.ops
    }
}

impl<'a, Ops: TerminalOps, C: ContentSource> TerminalBackend<&'a mut Ops, C> {
    /// Backend borrowing its operations — e.g. from the [`TerminalGuard`]
    /// that owns them for the session (plan §11.2 increment 6).
    pub fn borrow(ops: &'a mut Ops, content: C) -> Self {
        Self { ops, content }
    }
}

impl<Ops: TerminalOps, C: ContentSource> Backend for TerminalBackend<Ops, C> {
    fn present(&mut self, view: &ViewState) -> Result<(), RuntimeError> {
        // Re-query the size every frame: resizes land between frames.
        let (columns, rows) = self.ops.size().map_err(|_| RuntimeError::BackendPresent)?;
        if columns == 0 || rows == 0 {
            return Err(RuntimeError::BackendPresent);
        }
        let area = Rect::new(0, 0, columns, rows);
        let mut buf = Buffer::empty(area);
        render_chrome(&mut buf, area, view);
        let body = self.content.content_for(view);
        render_body(&mut buf, area, &body);
        render_modal_overlay(&mut buf, area, view);
        self.ops.draw(&buf).map_err(|_| RuntimeError::BackendPresent)?;
        Ok(())
    }
}

/// Minimal chrome: a header line (screen · focus · modals · theme) and the
/// screen-stack detail line. With a modal open the overlay box replaces the
/// detail line (the box carries the modal id; the header carries the count).
/// Plain text per the crate convention — colour/styling is a theme-role
/// concern for the render lane.
fn render_chrome(buf: &mut Buffer, area: Rect, view: &ViewState) {
    let focus = view.focus.as_deref().unwrap_or("-");
    let header = format!(
        "{} · focus {} · modals {} · theme {}",
        view.screen, focus, view.modal_depth, view.theme
    );
    Paragraph::new(header).render(Rect::new(area.left(), area.top(), area.width, 1), buf);
    if area.height > 1 && view.modal.is_none() {
        Paragraph::new(view.screen_stack.join(" → "))
            .render(Rect::new(area.left(), area.top() + 1, area.width, 1), buf);
    }
}

/// Body content lines under the chrome, clipped to the area.
fn render_body(buf: &mut Buffer, area: Rect, content: &ScreenContent) {
    for (index, line) in content.lines.iter().enumerate() {
        let y = area.top() + 2 + index as u16;
        if y >= area.bottom() {
            break;
        }
        Paragraph::new(line.as_str()).render(Rect::new(area.left(), y, area.width, 1), buf);
    }
}

/// The modal overlay: a centered bordered box carrying the modal id, drawn
/// last so it sits above chrome and body. Skipped on terminals too small
/// to host it (the header's modal count still reports the open modal).
fn render_modal_overlay(buf: &mut Buffer, area: Rect, view: &ViewState) {
    let Some(modal) = view.modal else { return };
    if area.width < 12 || area.height < 4 {
        return;
    }
    let box_w = area.width.saturating_sub(4).min(32);
    let box_h = 3u16;
    let box_x = area.left() + (area.width - box_w) / 2;
    let box_y = area.top() + (area.height - box_h) / 2;
    Block::bordered().render(Rect::new(box_x, box_y, box_w, box_h), buf);
    Paragraph::new(format!("modal: {modal}"))
        .alignment(Alignment::Center)
        .render(Rect::new(box_x + 1, box_y + 1, box_w - 2, 1), buf);
}
