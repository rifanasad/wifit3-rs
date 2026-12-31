//! Headless test backend: drives [`crate::runtime::AppRuntime`] without a
//! terminal and records every presented view for parity assertions.
//!
//! The backend is the seam for the future ratatui terminal backend: implement
//! [`crate::runtime::Backend`] and feed the same event channel.

use crate::ctx::ViewState;
use crate::runtime::{AppRuntime, Backend, EventHandler, RuntimeError};

/// Records presented views and can inject presentation failures.
#[derive(Debug, Default)]
pub struct HeadlessBackend {
    frames: Vec<ViewState>,
    fail_next_present: bool,
}

impl HeadlessBackend {
    /// Create an empty recorder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Presented views in order.
    pub fn frames(&self) -> &[ViewState] {
        &self.frames
    }

    /// Make the next presentation fail with [`RuntimeError::BackendPresent`].
    pub fn fail_next_present(&mut self, fail: bool) {
        self.fail_next_present = fail;
    }
}

impl Backend for HeadlessBackend {
    fn present(&mut self, view: &ViewState) -> Result<(), RuntimeError> {
        if self.fail_next_present {
            self.fail_next_present = false;
            return Err(RuntimeError::BackendPresent);
        }
        self.frames.push(view.clone());
        Ok(())
    }
}

/// Convenience driver: run `runtime` against a fresh headless backend.
pub fn run_headless<H: EventHandler>(
    mut runtime: AppRuntime<H>,
    max_steps: usize,
) -> Result<(crate::runtime::RunReport, HeadlessBackend), RuntimeError> {
    let mut backend = HeadlessBackend::new();
    let report = runtime.run(&mut backend, max_steps)?;
    Ok((report, backend))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{Event, Key, KeyEvent, event_channel};
    use crate::focus::{FocusTree, KeyMap};
    use crate::router::ScreenRouter;
    use crate::theme::ThemeRegistry;
    use std::time::Duration;

    #[derive(Default)]
    struct QuitOnAction;

    impl EventHandler for QuitOnAction {
        fn handle(
            &mut self,
            _ctx: &mut crate::ctx::Ctx<'_>,
            event: Event,
        ) -> crate::runtime::ControlFlow {
            if matches!(&event, Event::Action(action) if action == "quit") {
                crate::runtime::ControlFlow::Quit
            } else {
                crate::runtime::ControlFlow::Continue
            }
        }
    }

    #[test]
    fn headless_backend_records_frames_and_run_report() {
        let (tx, rx) = event_channel(8);
        let mut keys = KeyMap::new();
        keys.bind(Key::Char('q'), None, "quit").expect("bind");
        let mut runtime = AppRuntime::new(
            QuitOnAction,
            ScreenRouter::new("splash").expect("router"),
            FocusTree::new("root"),
            keys,
            ThemeRegistry::new(),
            rx,
            Duration::from_secs(3600),
        );
        let mut backend = HeadlessBackend::new();

        tx.send(Event::Key(KeyEvent::new(Key::Char('q')))).expect("enqueue");
        let report = runtime.run(&mut backend, 4).expect("run");

        assert!(report.quit);
        assert_eq!(report.steps, 1);
        assert_eq!(report.presents, 1);
        assert_eq!(backend.frames().len(), 1);
        assert_eq!(backend.frames()[0].screen, "splash");
        assert_eq!(backend.frames()[0].theme, "wifit3-green-dark");
        assert_eq!(backend.frames()[0].modal_depth, 0);
        assert_eq!(tx.try_send(Event::Action("extra".to_owned())), Ok(()));
    }

    #[test]
    fn headless_backend_can_inject_present_failure() {
        let (_tx, rx) = event_channel(4);
        let mut runtime =
            AppRuntime::with_defaults(QuitOnAction, "splash", rx, Duration::from_secs(3600))
                .expect("runtime");
        let mut backend = HeadlessBackend::new();
        backend.fail_next_present(true);

        let error = runtime.run(&mut backend, 2).expect_err("present failure");
        assert!(matches!(error, RuntimeError::BackendPresent));
        assert!(backend.frames().is_empty());
    }

    #[test]
    fn run_headless_returns_report_and_backend() {
        let (_tx, rx) = event_channel(4);
        let runtime =
            AppRuntime::with_defaults(QuitOnAction, "splash", rx, Duration::from_secs(3600))
                .expect("runtime");
        let (report, backend) = run_headless(runtime, 2).expect("run");
        assert_eq!(report.steps, 2);
        assert_eq!(backend.frames().len(), 2);
        assert!(backend.frames().iter().all(|frame| frame.screen == "splash"));
    }
}
