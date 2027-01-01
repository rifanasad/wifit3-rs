//! Runtime contracts: handler/backend traits, control flow and errors.

use crate::ctx::{Ctx, ViewState};
use crate::events::Event;
use crate::focus::{BindError, FocusError};
use crate::modal::ModalError;
use crate::router::RouterError;
use crate::screen::ScreenError;

/// Handler outcome: keep the loop running or quit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFlow {
    /// Continue stepping.
    Continue,
    /// Ask the runtime to stop after the current step.
    Quit,
}

/// Backend contract for one frame. The terminal backend (later lane) draws;
/// the headless backend records views.
pub trait Backend {
    /// Present one derived view state.
    fn present(&mut self, view: &ViewState) -> Result<(), RuntimeError>;
}

/// Result of one [`AppRuntime::step`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepStatus {
    /// The loop should continue.
    Continue,
    /// The handler asked to quit; the frame was presented.
    Quit,
}

/// Summary of a [`AppRuntime::run`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    /// Number of steps executed.
    pub steps: usize,
    /// Number of successful presentations.
    pub presents: u64,
    /// Whether the handler requested quit.
    pub quit: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error(transparent)]
    Router(#[from] RouterError),
    #[error(transparent)]
    Modal(#[from] ModalError),
    #[error(transparent)]
    Focus(#[from] FocusError),
    #[error(transparent)]
    Bind(#[from] BindError),
    #[error(transparent)]
    Screen(#[from] ScreenError),
    #[error("the backend failed to present the current view")]
    BackendPresent,
}

/// Application event handler. Domain state lives in the implementor; the
/// runtime supplies framework mutations through [`Ctx`].
pub trait EventHandler {
    /// Handle one event. Return `ControlFlow::Quit` to stop the loop.
    fn handle(&mut self, ctx: &mut Ctx<'_>, event: Event) -> ControlFlow;

    /// Called when `screen` enters the active stack (bottom-up on push).
    fn on_screen_mount(
        &mut self,
        _ctx: &mut Ctx<'_>,
        _screen: &'static str,
    ) -> Result<(), ScreenError> {
        Ok(())
    }

    /// Called when `screen` leaves the stack (top-down on pop/replace) or the
    /// runtime shuts down.
    fn on_screen_unmount(
        &mut self,
        _ctx: &mut Ctx<'_>,
        _screen: &'static str,
    ) -> Result<(), ScreenError> {
        Ok(())
    }

    /// Called once when the runtime is shutting down while work may still be
    /// in flight (bring-up, import, capture, tool launch). Handlers cancel or
    /// detach background operations here before screens unmount.
    fn on_shutdown(&mut self, _ctx: &mut Ctx<'_>) -> Result<(), ScreenError> {
        Ok(())
    }
}
