//! Terminal session wiring (plan §11.2 increment 6): the one place that
//! combines the terminal guard, the event pump, the backend and the runtime
//! loop. [`run_terminal_session`] is fully injectable (ops + poller are
//! generic), so the whole session path is headlessly testable;
//! [`run_default_tui`] is the crossterm wiring the binary's `--tui` entry
//! calls.

use std::io;
use std::sync::mpsc::SyncSender;
use std::thread::JoinHandle;
use std::time::Duration;

use crate::app::SharedApp;
use crate::events::{DEFAULT_EVENT_CAPACITY, Event, event_channel};
use crate::render::content::ContentSource;
use crate::render::event_pump::{CrosstermEventPoller, EventPoller, spawn_event_pump};
use crate::render::terminal::{CrosstermOps, TerminalGuard, TerminalOps};
use crate::render::terminal_backend::TerminalBackend;
use crate::runtime::{AppRuntime, EventHandler, RunReport, RuntimeError};

#[cfg(test)]
mod tests;

/// Event-pump poll timeout (the crossterm poll blocks this long per tick).
const DEFAULT_POLL_TIMEOUT: Duration = Duration::from_millis(250);
/// Default runtime tick interval for the default session.
const DEFAULT_TICK_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("terminal activation failed: {0}")]
    Terminal(#[source] io::Error),
    #[error(transparent)]
    Runtime(#[from] RuntimeError),
}

/// What one session produced: the runtime's run report plus the pump handle.
/// The pump thread is detached by default — it ends on the next poll after
/// the event channel closes (the runtime's receiver dropped) or when polling
/// fails; process exit reclaims it otherwise.
pub struct SessionReport {
    pub run: RunReport,
    pub pump: JoinHandle<()>,
}

impl std::fmt::Debug for SessionReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionReport")
            .field("run", &self.run)
            .field("pump_thread", &self.pump.thread())
            .finish()
    }
}

/// One complete terminal session: activate the guard (raw mode, then
/// alternate screen), spawn the event pump, run the runtime to completion
/// through a backend borrowing the guard's ops, then restore the terminal.
/// Activation failure returns before the pump starts; a runtime failure
/// still restores the terminal (and leaves the pump to end on its own).
pub fn run_terminal_session<H, C, Ops, P>(
    runtime: &mut AppRuntime<H>,
    guard: &mut TerminalGuard<Ops>,
    content: C,
    poller: P,
    sender: SyncSender<Event>,
    max_steps: usize,
) -> Result<SessionReport, SessionError>
where
    H: EventHandler,
    C: ContentSource,
    Ops: TerminalOps,
    P: EventPoller + Send + 'static,
{
    guard.activate().map_err(SessionError::Terminal)?;
    let pump = spawn_event_pump(poller, sender, DEFAULT_POLL_TIMEOUT);
    // Interactive sessions block between events: an idle step waits for the
    // pump (or the tick deadline) instead of spinning the render loop.
    runtime.set_idle_wait(true);
    let result = {
        let mut backend = TerminalBackend::borrow(guard.ops(), content);
        runtime.run(&mut backend, max_steps)
    };
    // The backend's borrow of the guard's ops ends with the block above;
    // restore explicitly (the guard would also restore on drop).
    guard.restore();
    match result {
        Ok(run) => Ok(SessionReport { run, pump }),
        Err(err) => Err(SessionError::Runtime(err)),
    }
}

/// Wire and run the default interactive session: a splash-first `SharedApp`
/// runtime over the crossterm terminal. Device seeding for the splash list
/// comes with the hardware lane — the session starts with an empty device
/// list (chrome + modal flow only).
pub fn run_default_tui(
    clipboard: Option<Box<dyn crate::clipboard::Clipboard + Send>>,
) -> Result<SessionReport, SessionError> {
    let app = SharedApp::new();
    if let Some(clipboard) = clipboard {
        app.lock().set_clipboard(clipboard);
    }
    let (sender, receiver) = event_channel(DEFAULT_EVENT_CAPACITY);
    let mut runtime =
        AppRuntime::with_defaults(app.clone(), "splash", receiver, DEFAULT_TICK_INTERVAL)
            .map_err(SessionError::Runtime)?;
    let mut guard = TerminalGuard::new(CrosstermOps::new());
    run_terminal_session(&mut runtime, &mut guard, app, CrosstermEventPoller, sender, usize::MAX)
}
