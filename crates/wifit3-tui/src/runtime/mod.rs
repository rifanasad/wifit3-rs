//! Runtime event loop and framework state (ADR-0003 seam: terminal I/O and
//! rendering live in separate lanes; this loop is testable headless).
//!
//! The runtime owns the screen router, modal stack, focus tree, keymap, theme
//! registry and bounded event channel. The app handler owns domain state and
//! receives a [`Ctx`] for framework mutations. Events are drained and applied
//! without blocking by default; `set_idle_wait` lets interactive sessions
//! block until the next event or tick deadline (see `wait`). The backend
//! presents one derived view per step.
//!
//! The screen lifecycle hooks live in `lifecycle`, the quit/modal-result/
//! presentation seam in `quit`.

mod contract;
mod lifecycle;
#[cfg(test)]
mod lifecycle_tests;
mod quit;
mod session;
#[cfg(test)]
mod tests;
mod wait;

pub use contract::{Backend, ControlFlow, EventHandler, RunReport, RuntimeError, StepStatus};
pub use session::{SessionError, SessionReport, run_default_tui, run_terminal_session};

use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use crate::ctx::{Ctx, ViewState, view_state};
use crate::events::{Event, Tick};
use crate::focus::{FocusTree, KeyMap};
use crate::modal::ModalStack;
use crate::router::ScreenRouter;
use crate::theme::ThemeRegistry;

/// Maximum number of application events drained per step. Bounding the drain
/// keeps tick scheduling, modal delivery, presentation and quit handling fair
/// while a producer floods the bounded channel.
pub const MAX_EVENTS_PER_STEP: usize = 32;

/// Runtime with framework state and a bounded event channel.
pub struct AppRuntime<H> {
    handler: H,
    router: ScreenRouter,
    modals: ModalStack,
    focus: FocusTree,
    keys: KeyMap,
    theme: ThemeRegistry,
    events: Receiver<Event>,
    tick_interval: Duration,
    tick_id: u64,
    last_tick: Instant,
    present_count: u64,
    mounted: Vec<&'static str>,
    idle_wait: bool,
    events_closed: bool,
}

impl<H: EventHandler> AppRuntime<H> {
    /// Create a runtime from explicit framework pieces.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        handler: H,
        router: ScreenRouter,
        focus: FocusTree,
        keys: KeyMap,
        theme: ThemeRegistry,
        events: Receiver<Event>,
        tick_interval: Duration,
    ) -> Self {
        let now = Instant::now();
        Self {
            handler,
            router,
            modals: ModalStack::new(),
            focus,
            keys,
            theme,
            events,
            tick_interval,
            tick_id: 0,
            last_tick: now,
            present_count: 0,
            mounted: Vec::new(),
            idle_wait: false,
            events_closed: false,
        }
    }

    /// Create a runtime with default empty focus/keymap/theme and `start` as
    /// the only screen.
    pub fn with_defaults(
        handler: H,
        start: &'static str,
        events: Receiver<Event>,
        tick_interval: Duration,
    ) -> Result<Self, RuntimeError> {
        let router = ScreenRouter::new(start)?;
        Ok(Self::new(
            handler,
            router,
            FocusTree::new("root"),
            KeyMap::new(),
            ThemeRegistry::new(),
            events,
            tick_interval,
        ))
    }

    /// The app handler (for parity assertions after a run).
    pub fn handler(&self) -> &H {
        &self.handler
    }

    /// Current screen id.
    pub fn current_screen(&self) -> &'static str {
        self.router.current_id()
    }

    /// Screens the runtime currently considers mounted (bottom-to-top).
    pub fn mounted_screens(&self) -> &[&'static str] {
        self.mounted.as_slice()
    }

    /// Number of open modals.
    pub fn modal_depth(&self) -> usize {
        self.modals.depth()
    }

    /// Current focus id, if any.
    pub fn current_focus(&self) -> Option<&str> {
        self.focus.current()
    }

    /// Active modal focus trap scope, if any.
    pub fn focus_trap(&self) -> Option<&str> {
        self.focus.trap()
    }

    /// Active theme registry.
    pub fn theme(&self) -> &ThemeRegistry {
        &self.theme
    }

    /// Execute one iteration: drain up to [`MAX_EVENTS_PER_STEP`] events, poll
    /// modal results, run one tick when due, then present the derived view.
    pub fn step(&mut self, backend: &mut dyn Backend) -> Result<StepStatus, RuntimeError> {
        self.reconcile_screens()?;
        let mut drained = 0usize;
        while drained < MAX_EVENTS_PER_STEP {
            let event = if drained == 0 && self.idle_wait {
                self.wait_first_event()
            } else {
                self.events.try_recv().ok()
            };
            let Some(event) = event else {
                break;
            };
            drained += 1;
            if self.dispatch(event)? == ControlFlow::Quit {
                return self.quit_frame(backend);
            }
        }

        if self.poll_modals()? == ControlFlow::Quit {
            return self.quit_frame(backend);
        }

        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last_tick);
        if elapsed >= self.tick_interval {
            self.last_tick = now;
            self.tick_id += 1;
            let tick = Tick { id: self.tick_id, elapsed };
            if self.dispatch(Event::Tick(tick))? == ControlFlow::Quit {
                return self.quit_frame(backend);
            }
        }

        self.present(backend)?;
        Ok(StepStatus::Continue)
    }

    /// Run until the handler quits or `max_steps` is reached.
    pub fn run(
        &mut self,
        backend: &mut dyn Backend,
        max_steps: usize,
    ) -> Result<RunReport, RuntimeError> {
        let mut report = RunReport { steps: 0, presents: self.present_count, quit: false };
        while report.steps < max_steps {
            match self.step(backend)? {
                StepStatus::Continue => report.steps += 1,
                StepStatus::Quit => {
                    report.steps += 1;
                    report.quit = true;
                    break;
                }
            }
        }
        report.presents = self.present_count;
        Ok(report)
    }

    /// Derived view state for the current frame.
    pub fn view(&self) -> ViewState {
        view_state(&self.router, &self.modals, &self.focus, &self.theme)
    }

    /// Dispatch one event through the framework and handler, then reconcile
    /// screen lifecycle hooks against the (possibly changed) stack.
    fn dispatch(&mut self, event: Event) -> Result<ControlFlow, RuntimeError> {
        let flow = {
            let Self { handler, router, modals, focus, keys, theme, .. } = self;
            let mut ctx = Ctx { router, modals, focus, keys, theme };
            match event {
                Event::Key(key) => {
                    let scopes = ctx.key_scopes();
                    let action = ctx.lookup_key(key.key, &scopes).map(str::to_owned);
                    match action {
                        Some(action) => handler.handle(&mut ctx, Event::Action(action)),
                        None => handler.handle(&mut ctx, Event::Key(key)),
                    }
                }
                Event::Navigation(navigation) => {
                    ctx.navigate(navigation.clone())?;
                    handler.handle(&mut ctx, Event::Navigation(navigation))
                }
                Event::Action(action) => handler.handle(&mut ctx, Event::Action(action)),
                Event::Tick(tick) => handler.handle(&mut ctx, Event::Tick(tick)),
                Event::Resize { width, height } => {
                    handler.handle(&mut ctx, Event::Resize { width, height })
                }
                Event::ModalResult { modal, outcome } => {
                    handler.handle(&mut ctx, Event::ModalResult { modal, outcome })
                }
            }
        };
        self.reconcile_screens()?;
        Ok(flow)
    }
}
