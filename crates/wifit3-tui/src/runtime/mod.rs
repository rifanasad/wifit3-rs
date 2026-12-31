//! Runtime event loop and framework state (ADR-0003 seam: terminal I/O and
//! rendering live in separate lanes; this loop is testable headless).
//!
//! The runtime owns the screen router, modal stack, focus tree, keymap, theme
//! registry and bounded event channel. The app handler owns domain state and
//! receives a [`Ctx`] for framework mutations. Events are drained and applied
//! without blocking; the backend presents one derived view per step.

mod contract;
#[cfg(test)]
mod tests;

pub use contract::{Backend, ControlFlow, EventHandler, RunReport, RuntimeError, StepStatus};

use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use crate::ctx::{Ctx, ViewState, view_state};
use crate::events::{Event, Tick};
use crate::focus::{FocusTree, KeyMap};
use crate::modal::ModalStack;
use crate::router::ScreenRouter;
use crate::theme::ThemeRegistry;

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

    /// Number of open modals.
    pub fn modal_depth(&self) -> usize {
        self.modals.depth()
    }

    /// Current focus id, if any.
    pub fn current_focus(&self) -> Option<&str> {
        self.focus.current()
    }

    /// Active theme registry.
    pub fn theme(&self) -> &ThemeRegistry {
        &self.theme
    }

    /// Execute one iteration: drain events, poll modal results, run one tick
    /// when due, then present the derived view.
    pub fn step(&mut self, backend: &mut dyn Backend) -> Result<StepStatus, RuntimeError> {
        loop {
            match self.events.try_recv() {
                Ok(event) => {
                    if self.dispatch(event)? == ControlFlow::Quit {
                        self.present(backend)?;
                        return Ok(StepStatus::Quit);
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break,
            }
        }

        if self.poll_modals()? == ControlFlow::Quit {
            self.present(backend)?;
            return Ok(StepStatus::Quit);
        }

        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last_tick);
        if elapsed >= self.tick_interval {
            self.last_tick = now;
            self.tick_id += 1;
            let tick = Tick { id: self.tick_id, elapsed };
            if self.dispatch(Event::Tick(tick))? == ControlFlow::Quit {
                self.present(backend)?;
                return Ok(StepStatus::Quit);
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

    /// Dispatch one event through the framework and handler.
    fn dispatch(&mut self, event: Event) -> Result<ControlFlow, RuntimeError> {
        let Self { handler, router, modals, focus, keys, theme, .. } = self;
        let mut ctx = Ctx { router, modals, focus, keys, theme };
        match event {
            Event::Key(key) => {
                let scopes = ctx.key_scopes();
                let action = ctx.lookup_key(key.key, &scopes).map(str::to_owned);
                match action {
                    Some(action) => Ok(handler.handle(&mut ctx, Event::Action(action))),
                    None => Ok(handler.handle(&mut ctx, Event::Key(key))),
                }
            }
            Event::Navigation(navigation) => {
                ctx.navigate(navigation.clone())?;
                Ok(handler.handle(&mut ctx, Event::Navigation(navigation)))
            }
            Event::Action(action) => Ok(handler.handle(&mut ctx, Event::Action(action))),
            Event::Tick(tick) => Ok(handler.handle(&mut ctx, Event::Tick(tick))),
            Event::Resize { width, height } => {
                Ok(handler.handle(&mut ctx, Event::Resize { width, height }))
            }
            Event::ModalResult { modal, outcome } => {
                Ok(handler.handle(&mut ctx, Event::ModalResult { modal, outcome }))
            }
        }
    }

    /// Deliver all queued modal results; each becomes a `ModalResult` event and
    /// removes its modal.
    fn poll_modals(&mut self) -> Result<ControlFlow, RuntimeError> {
        let mut flow = ControlFlow::Continue;
        while let Some((modal, outcome)) = self.modals.poll_results() {
            if self.dispatch(Event::ModalResult { modal, outcome })? == ControlFlow::Quit {
                flow = ControlFlow::Quit;
                break;
            }
        }
        Ok(flow)
    }

    fn present(&mut self, backend: &mut dyn Backend) -> Result<(), RuntimeError> {
        let view = self.view();
        backend.present(&view)?;
        self.present_count += 1;
        Ok(())
    }
}
