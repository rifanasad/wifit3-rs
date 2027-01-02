//! Terminal-backend tests: chrome rendering through a capturing ops double,
//! error propagation, and the end-to-end runtime wiring (direct channel and
//! through the event pump).

use super::*;
use crate::ctx::Ctx;
use crate::events::{Event, Key, KeyEvent, event_channel};
use crate::render::buffer_lines;
use crate::render::event_pump::{EventPoller, spawn_event_pump};
use crate::runtime::{AppRuntime, ControlFlow, EventHandler};
use std::cell::RefCell;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Ops double: captures each drawn frame's lines (via the crate's
/// `buffer_lines` seam) with injectable size/draw failures.
#[derive(Default)]
struct CapturingOps {
    frames: RefCell<Vec<Vec<String>>>,
    size: Option<(u16, u16)>,
    size_err: bool,
    draw_err: bool,
}

impl CapturingOps {
    fn frames(&self) -> Vec<Vec<String>> {
        self.frames.borrow().clone()
    }
}

impl TerminalOps for CapturingOps {
    fn enable_raw_mode(&mut self) -> io::Result<()> {
        Ok(())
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
        if self.size_err {
            return Err(io::Error::other("size failed"));
        }
        Ok(self.size.unwrap_or((40, 6)))
    }
    fn draw(&mut self, buf: &Buffer) -> io::Result<()> {
        if self.draw_err {
            return Err(io::Error::other("draw failed"));
        }
        self.frames.borrow_mut().push(buffer_lines(buf, buf.area));
        Ok(())
    }
}

fn view() -> ViewState {
    ViewState {
        screen: "splash",
        screen_stack: vec!["splash"],
        modal: None,
        modal_depth: 0,
        focus: Some("device-list".to_string()),
        theme: "plain".to_string(),
    }
}

#[test]
fn renders_chrome_header_and_stack_detail() {
    let mut backend = TerminalBackend::new(CapturingOps::default());
    backend.present(&view()).expect("present");
    let frames = backend.ops().frames();
    assert_eq!(frames.len(), 1);
    assert!(frames[0][0].contains("splash · focus device-list · modals 0"));
    assert_eq!(frames[0][1], "splash");
}

#[test]
fn modal_replaces_the_detail_line() {
    let mut current = view();
    current.modal = Some("confirm-install");
    current.modal_depth = 1;
    let mut backend = TerminalBackend::new(CapturingOps::default());
    backend.present(&current).expect("present");
    let frames = backend.ops().frames();
    assert_eq!(frames[0][1], "modal: confirm-install");
    assert!(frames[0][0].contains("modals 1"));
}

#[test]
fn size_and_draw_failures_map_to_backend_present() {
    let mut backend = TerminalBackend::new(CapturingOps { size_err: true, ..Default::default() });
    assert!(matches!(backend.present(&view()), Err(RuntimeError::BackendPresent)));

    let mut backend = TerminalBackend::new(CapturingOps { draw_err: true, ..Default::default() });
    assert!(matches!(backend.present(&view()), Err(RuntimeError::BackendPresent)));
    assert!(backend.ops().frames().is_empty());

    let mut backend =
        TerminalBackend::new(CapturingOps { size: Some((0, 0)), ..Default::default() });
    assert!(matches!(backend.present(&view()), Err(RuntimeError::BackendPresent)));
}

struct QuitOnCtrlQ;

impl EventHandler for QuitOnCtrlQ {
    fn handle(&mut self, _ctx: &mut Ctx<'_>, event: Event) -> ControlFlow {
        match event {
            Event::Key(KeyEvent { key: Key::Ctrl('q') }) => ControlFlow::Quit,
            _ => ControlFlow::Continue,
        }
    }
}

#[test]
fn runtime_presents_through_the_terminal_backend_and_quits() {
    let (tx, rx) = event_channel(8);
    tx.send(Event::Key(KeyEvent::new(Key::Ctrl('q')))).expect("enqueue");
    let mut runtime =
        AppRuntime::with_defaults(QuitOnCtrlQ, "splash", rx, Duration::from_secs(3600))
            .expect("runtime");
    let mut backend = TerminalBackend::new(CapturingOps::default());
    let report = runtime.run(&mut backend, 4).expect("run");
    assert!(report.quit);
    let frames = backend.ops().frames();
    assert!(!frames.is_empty());
    assert!(frames[0][0].contains("splash · focus"));
}

/// Poller that delivers one scripted Ctrl('q') and then fails (the pump
/// stops on poll errors, keeping the test join deterministic).
struct OncePoller {
    sent: Arc<AtomicBool>,
}

impl EventPoller for OncePoller {
    fn poll(&mut self, _timeout: Duration) -> io::Result<Option<Event>> {
        if !self.sent.swap(true, Ordering::SeqCst) {
            return Ok(Some(Event::Key(KeyEvent::new(Key::Ctrl('q')))));
        }
        Err(io::Error::other("script done"))
    }
}

#[test]
fn pump_delivers_into_the_runtime_channel_end_to_end() {
    let (tx, rx) = event_channel(8);
    let sent = Arc::new(AtomicBool::new(false));
    let pump = spawn_event_pump(OncePoller { sent: sent.clone() }, tx, Duration::from_millis(1));
    // Deterministic handshake: wait until the pump delivered its scripted event.
    let deadline = Instant::now() + Duration::from_secs(2);
    while !sent.load(Ordering::SeqCst) && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(sent.load(Ordering::SeqCst), "pump delivered the scripted event");

    let mut runtime =
        AppRuntime::with_defaults(QuitOnCtrlQ, "splash", rx, Duration::from_secs(3600))
            .expect("runtime");
    let mut backend = TerminalBackend::new(CapturingOps::default());
    let report = runtime.run(&mut backend, 8).expect("run");
    assert!(report.quit);
    assert!(!backend.ops().frames().is_empty());
    drop(runtime);
    pump.join().expect("pump exits after its script");
}
