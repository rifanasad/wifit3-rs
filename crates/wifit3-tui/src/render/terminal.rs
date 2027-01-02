//! crossterm terminal adapter (ADR-0003 / plan §11.2): owns raw mode and
//! the alternate screen for a terminal session and restores both on drop —
//! including failure paths. Every terminal operation goes through the
//! [`TerminalOps`] seam so the guard logic is fully testable headlessly
//! (plan §11.5 terminal-restore failure injection); [`CrosstermOps`] is the
//! real implementation.

use std::io;

use ratatui::buffer::{Buffer, Cell};

#[cfg(test)]
mod tests;

/// The terminal operations the adapter needs, behind a trait so tests can
/// inject failures at every stage (plan §11.5).
pub trait TerminalOps {
    /// Enable raw mode (key events arrive unbuffered).
    fn enable_raw_mode(&mut self) -> io::Result<()>;
    /// Enter the alternate screen (the app gets a clean surface).
    fn enter_alternate_screen(&mut self) -> io::Result<()>;
    /// Leave the alternate screen.
    fn leave_alternate_screen(&mut self) -> io::Result<()>;
    /// Disable raw mode.
    fn disable_raw_mode(&mut self) -> io::Result<()>;
    /// Current terminal size as `(columns, rows)`.
    fn size(&mut self) -> io::Result<(u16, u16)>;
    /// Present one rendered frame.
    fn draw(&mut self, buf: &Buffer) -> io::Result<()>;
}

/// The real terminal implementation: crossterm raw mode/screen commands and
/// ratatui's crossterm backend for frames (plan §11.2, ADR-0003).
pub struct CrosstermOps {
    out: std::io::Stdout,
    backend: ratatui::backend::CrosstermBackend<std::io::Stdout>,
}

impl CrosstermOps {
    pub fn new() -> Self {
        Self {
            out: std::io::stdout(),
            backend: ratatui::backend::CrosstermBackend::new(std::io::stdout()),
        }
    }
}

impl Default for CrosstermOps {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalOps for CrosstermOps {
    fn enable_raw_mode(&mut self) -> io::Result<()> {
        crossterm::terminal::enable_raw_mode()
    }

    fn enter_alternate_screen(&mut self) -> io::Result<()> {
        crossterm::execute!(self.out, crossterm::terminal::EnterAlternateScreen)
    }

    fn leave_alternate_screen(&mut self) -> io::Result<()> {
        crossterm::execute!(self.out, crossterm::terminal::LeaveAlternateScreen)
    }

    fn disable_raw_mode(&mut self) -> io::Result<()> {
        crossterm::terminal::disable_raw_mode()
    }

    fn size(&mut self) -> io::Result<(u16, u16)> {
        crossterm::terminal::size()
    }

    fn draw(&mut self, buf: &Buffer) -> io::Result<()> {
        use ratatui::backend::Backend;
        self.backend.draw(buffer_cells(buf))?;
        self.backend.flush()?;
        Ok(())
    }
}

/// The `(x, y, &Cell)` iterator ratatui 0.29's `Backend::draw` consumes,
/// walking the buffer's own area so only rendered cells are presented.
pub fn buffer_cells<'a>(buf: &'a Buffer) -> impl Iterator<Item = (u16, u16, &'a Cell)> + 'a {
    let area = buf.area;
    (area.top()..area.bottom())
        .flat_map(move |y| (area.left()..area.right()).map(move |x| (x, y, &buf[(x, y)])))
}

/// Passthrough for borrowed ops: a `TerminalBackend` can draw through a
/// `&mut Ops` it borrows (e.g. from the session's terminal guard) instead of
/// owning the operations.
impl<Ops: TerminalOps + ?Sized> TerminalOps for &mut Ops {
    fn enable_raw_mode(&mut self) -> io::Result<()> {
        (*self).enable_raw_mode()
    }
    fn enter_alternate_screen(&mut self) -> io::Result<()> {
        (*self).enter_alternate_screen()
    }
    fn leave_alternate_screen(&mut self) -> io::Result<()> {
        (*self).leave_alternate_screen()
    }
    fn disable_raw_mode(&mut self) -> io::Result<()> {
        (*self).disable_raw_mode()
    }
    fn size(&mut self) -> io::Result<(u16, u16)> {
        (*self).size()
    }
    fn draw(&mut self, buf: &Buffer) -> io::Result<()> {
        (*self).draw(buf)
    }
}

/// RAII guard: activates a terminal session (raw mode, then alternate
/// screen) and restores both on drop — including panic paths. Restore
/// errors are recorded, never panicked: a broken restore must not mask the
/// original failure or panic.
pub struct TerminalGuard<Ops: TerminalOps> {
    ops: Ops,
    raw_mode: bool,
    alternate: bool,
    restore_errors: Vec<String>,
}

impl<Ops: TerminalOps> TerminalGuard<Ops> {
    pub fn new(ops: Ops) -> Self {
        Self { ops, raw_mode: false, alternate: false, restore_errors: Vec::new() }
    }

    /// Activate: raw mode first, then the alternate screen. On failure,
    /// undo whatever was already applied and return the error.
    pub fn activate(&mut self) -> io::Result<()> {
        self.ops.enable_raw_mode()?;
        self.raw_mode = true;
        if let Err(err) = self.ops.enter_alternate_screen() {
            self.restore();
            return Err(err);
        }
        self.alternate = true;
        Ok(())
    }

    /// Mutable access to the operation seam (frames, size, …).
    pub fn ops(&mut self) -> &mut Ops {
        &mut self.ops
    }

    /// Whether the session is fully active.
    pub fn is_active(&self) -> bool {
        self.raw_mode && self.alternate
    }

    /// Restore the terminal state (idempotent; records errors instead of
    /// panicking).
    pub fn restore(&mut self) {
        if self.alternate {
            if let Err(err) = self.ops.leave_alternate_screen() {
                self.restore_errors.push(format!("leave alternate screen: {err}"));
            }
            self.alternate = false;
        }
        if self.raw_mode {
            if let Err(err) = self.ops.disable_raw_mode() {
                self.restore_errors.push(format!("disable raw mode: {err}"));
            }
            self.raw_mode = false;
        }
    }

    /// Restore failures recorded so far (empty on a clean session).
    pub fn restore_errors(&self) -> &[String] {
        &self.restore_errors
    }
}

impl<Ops: TerminalOps> Drop for TerminalGuard<Ops> {
    fn drop(&mut self) {
        self.restore();
    }
}
