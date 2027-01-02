//! Session tests: the full wiring (guard + pump + backend + runtime) with
//! scripted doubles — headless and deterministic (the quit event is
//! pre-queued; the pump's scripted extra event only proves the pump ran).

use super::*;
use crate::events::{Key, KeyEvent};
use crate::render::buffer_lines;
use crate::screens::DeviceState;
use ratatui::buffer::Buffer;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::time::Instant;

/// Recording ops: activation order + captured frames.
#[derive(Default)]
struct SessionOps {
    log: RefCell<Vec<String>>,
    frames: RefCell<Vec<Vec<String>>>,
}

impl SessionOps {
    fn entries(&self) -> Vec<String> {
        self.log.borrow().clone()
    }
    fn frames(&self) -> Vec<Vec<String>> {
        self.frames.borrow().clone()
    }
}

impl TerminalOps for SessionOps {
    fn enable_raw_mode(&mut self) -> io::Result<()> {
        self.log.borrow_mut().push("enable".to_string());
        Ok(())
    }
    fn enter_alternate_screen(&mut self) -> io::Result<()> {
        self.log.borrow_mut().push("enter".to_string());
        Ok(())
    }
    fn leave_alternate_screen(&mut self) -> io::Result<()> {
        self.log.borrow_mut().push("leave".to_string());
        Ok(())
    }
    fn disable_raw_mode(&mut self) -> io::Result<()> {
        self.log.borrow_mut().push("disable".to_string());
        Ok(())
    }
    fn size(&mut self) -> io::Result<(u16, u16)> {
        Ok((48, 8))
    }
    fn draw(&mut self, buf: &Buffer) -> io::Result<()> {
        self.frames.borrow_mut().push(buffer_lines(buf, buf.area));
        Ok(())
    }
}

/// Ops whose raw-mode activation always fails.
#[derive(Default)]
struct FailEnableOps;

impl TerminalOps for FailEnableOps {
    fn enable_raw_mode(&mut self) -> io::Result<()> {
        Err(io::Error::other("no terminal"))
    }
    fn enter_alternate_screen(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn leave_alternate_screen(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn disable_raw_mode(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn size(&mut self) -> io::Result<(u16, u16)> {
        Ok((48, 8))
    }
    fn draw(&mut self, _buf: &Buffer) -> io::Result<()> {
        Ok(())
    }
}

/// Scripted poller: queued events, then a poll error (the pump stops and the
/// test can join it deterministically).
struct ScriptedPoller {
    events: VecDeque<Event>,
}

impl EventPoller for ScriptedPoller {
    fn poll(&mut self, _timeout: Duration) -> io::Result<Option<Event>> {
        match self.events.pop_front() {
            Some(event) => Ok(Some(event)),
            None => Err(io::Error::other("script done")),
        }
    }
}

#[test]
fn session_wires_guard_pump_backend_and_runtime() {
    let app = SharedApp::new();
    app.lock().splash_mut().add_device("card0", DeviceState::Ready);

    let (sender, receiver) = event_channel(8);
    // Deterministic quit: pre-queue the bound action; the pump's scripted
    // extra event only proves the pump thread ran (and exits on its script).
    sender.send(Event::Action("app:quit".to_string())).expect("pre-queue");
    let mut runtime =
        AppRuntime::with_defaults(app.clone(), "splash", receiver, Duration::from_secs(3600))
            .expect("runtime");

    let mut guard = TerminalGuard::new(SessionOps::default());
    let report = run_terminal_session(
        &mut runtime,
        &mut guard,
        app,
        ScriptedPoller { events: VecDeque::from([Event::Key(KeyEvent::new(Key::Char('v')))]) },
        sender,
        8,
    )
    .expect("session");

    assert!(report.run.quit);
    report.pump.join().expect("pump exits after its script");

    // activation order + terminal restored by the session
    assert_eq!(guard.ops().entries(), ["enable", "enter", "leave", "disable"].map(String::from));
    // the shared app's device row rendered under the chrome
    let frames = guard.ops().frames();
    assert!(
        frames.iter().flatten().any(|line| line.contains("card0") && line.contains("ready")),
        "frames: {frames:?}"
    );
}

#[test]
fn session_activation_failure_propagates_before_the_pump() {
    let app = SharedApp::new();
    let (sender, receiver) = event_channel(8);
    let mut runtime =
        AppRuntime::with_defaults(app.clone(), "splash", receiver, Duration::from_secs(3600))
            .expect("runtime");

    let mut guard = TerminalGuard::new(FailEnableOps);
    let err = run_terminal_session(
        &mut runtime,
        &mut guard,
        app,
        ScriptedPoller { events: VecDeque::new() },
        sender,
        4,
    )
    .expect_err("activation must fail");
    assert!(matches!(err, SessionError::Terminal(_)));
    assert!(!guard.is_active(), "no partial activation");
}

#[test]
fn session_runtime_failure_restores_the_terminal() {
    let app = SharedApp::new();
    let (sender, receiver) = event_channel(8);
    // max_steps=0 → run() returns an empty report without presenting… use a
    // backend-level failure instead: ops that fail every draw.
    let mut runtime =
        AppRuntime::with_defaults(app.clone(), "splash", receiver, Duration::from_secs(3600))
            .expect("runtime");

    let mut guard = TerminalGuard::new(DrawFailOps::default());
    let err = run_terminal_session(
        &mut runtime,
        &mut guard,
        app,
        ScriptedPoller { events: VecDeque::new() },
        sender,
        4,
    )
    .expect_err("present must fail");
    assert!(matches!(err, SessionError::Runtime(RuntimeError::BackendPresent)));
    assert_eq!(
        guard.ops().entries(),
        ["enable", "enter", "leave", "disable"].map(String::from),
        "the terminal is restored even when the runtime fails"
    );
}

/// Ops that fail every draw (present → BackendPresent).
#[derive(Default)]
struct DrawFailOps {
    log: RefCell<Vec<String>>,
}

impl TerminalOps for DrawFailOps {
    fn enable_raw_mode(&mut self) -> io::Result<()> {
        self.log.borrow_mut().push("enable".to_string());
        Ok(())
    }
    fn enter_alternate_screen(&mut self) -> io::Result<()> {
        self.log.borrow_mut().push("enter".to_string());
        Ok(())
    }
    fn leave_alternate_screen(&mut self) -> io::Result<()> {
        self.log.borrow_mut().push("leave".to_string());
        Ok(())
    }
    fn disable_raw_mode(&mut self) -> io::Result<()> {
        self.log.borrow_mut().push("disable".to_string());
        Ok(())
    }
    fn size(&mut self) -> io::Result<(u16, u16)> {
        Ok((48, 8))
    }
    fn draw(&mut self, _buf: &Buffer) -> io::Result<()> {
        Err(io::Error::other("draw failed"))
    }
}

impl DrawFailOps {
    fn entries(&self) -> Vec<String> {
        self.log.borrow().clone()
    }
}

/// Poller that waits `delay` before delivering its single event, then ends.
struct DelayedPoller {
    delay: Duration,
    event: Event,
}

impl EventPoller for DelayedPoller {
    fn poll(&mut self, _timeout: Duration) -> io::Result<Option<Event>> {
        std::thread::sleep(self.delay);
        Ok(Some(self.event.clone()))
    }
}

#[test]
fn idle_session_wakes_when_the_pump_delivers_an_event() {
    let app = SharedApp::new();
    let (sender, receiver) = event_channel(8);
    let mut runtime =
        AppRuntime::with_defaults(app.clone(), "splash", receiver, Duration::from_millis(25))
            .expect("runtime");
    let mut guard = TerminalGuard::new(SessionOps::default());
    let started = Instant::now();
    let report = run_terminal_session(
        &mut runtime,
        &mut guard,
        app,
        DelayedPoller { delay: Duration::from_millis(70), event: Event::Action("app:quit".into()) },
        sender,
        100,
    )
    .expect("session");
    let elapsed = started.elapsed();
    assert!(report.run.quit, "the delayed quit event must end the session");
    assert!(
        elapsed >= Duration::from_millis(60) && elapsed < Duration::from_secs(5),
        "the idle session must wake on the pump event: {elapsed:?}"
    );
    let frames = guard.ops().frames().len();
    assert!(
        (1..=10).contains(&frames),
        "an idle session must not spin presents (got {frames} frames in {elapsed:?})"
    );
}
