//! Terminal-backend tests: golden chrome snapshots, the modal overlay box,
//! the content seam, ANSI output through a collecting writer, error
//! propagation, and the end-to-end runtime wiring (direct channel, event
//! pump, and the resize flow).

use super::*;
use crate::ctx::Ctx;
use crate::events::{Event, Key, KeyEvent, event_channel};
use crate::render::buffer_lines;
use crate::render::content::{ContentSource, ScreenContent};
use crate::render::event_pump::{EventPoller, spawn_event_pump};
use crate::render::terminal::buffer_cells;
use crate::runtime::{AppRuntime, ControlFlow, EventHandler};
use ratatui::backend::CrosstermBackend;
use std::cell::RefCell;
use std::io::{self, Write};
use std::rc::Rc;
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

/// Ops double producing real ANSI output through a shared collecting writer
/// (the `Rc` lets the test read the bytes after the frame).
#[derive(Clone, Default)]
struct SharedCollector(Rc<RefCell<Vec<u8>>>);

impl Write for SharedCollector {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct AnsiOps {
    backend: CrosstermBackend<SharedCollector>,
    out: Rc<RefCell<Vec<u8>>>,
}

impl AnsiOps {
    fn new() -> Self {
        let out = Rc::new(RefCell::new(Vec::new()));
        Self { backend: CrosstermBackend::new(SharedCollector(Rc::clone(&out))), out }
    }
}

impl TerminalOps for AnsiOps {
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
        // 10 rows keep the body line (row 2) above the centered modal box
        // (rows 3-5) so the ANSI fixture can assert chrome, content and
        // overlay in one stream.
        Ok((40, 10))
    }
    fn draw(&mut self, buf: &Buffer) -> io::Result<()> {
        use ratatui::backend::Backend;
        Backend::draw(&mut self.backend, buffer_cells(buf))?;
        // CrosstermBackend implements both Backend and Write — disambiguate.
        Backend::flush(&mut self.backend)?;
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
fn chrome_only_frame_matches_golden() {
    // 80 columns so the full header fits; the golden pins the whole frame.
    let mut backend =
        TerminalBackend::new(CapturingOps { size: Some((80, 6)), ..Default::default() });
    backend.present(&view()).expect("present");
    let frames = backend.ops().frames();
    assert_eq!(
        frames[0],
        vec![
            "splash · focus device-list · modals 0 · theme plain".to_string(),
            "splash".to_string(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ]
    );
}

#[test]
fn modal_opens_a_bordered_overlay_replacing_the_detail_line() {
    let mut current = view();
    current.modal = Some("confirm-install");
    current.modal_depth = 1;
    let mut backend = TerminalBackend::new(CapturingOps::default());
    backend.present(&current).expect("present");
    let frames = backend.ops().frames();
    assert!(frames[0][0].contains("modals 1"));
    // 40×6 area → box_w = min(36, 32) = 32 at x=4, box_y = 1 → rows 1..3;
    // the overlay replaces the detail line.
    let frame = &frames[0];
    assert!(frame[1].contains('┌') && frame[1].contains('┐'));
    assert!(frame[2].contains('│') && frame[2].contains("modal: confirm-install"));
    assert!(frame[3].contains('└') && frame[3].contains('┘'));
    assert!(!frame[1].contains("splash"), "the detail line yields to the overlay");
}

#[test]
fn content_source_draws_body_lines_under_chrome() {
    let content = StaticContent {
        lines: vec!["device: card0 ready".to_string(), "device: card1 needs setup".to_string()],
    };
    let mut backend = TerminalBackend::with_content(CapturingOps::default(), content);
    backend.present(&view()).expect("present");
    let frames = backend.ops().frames();
    assert_eq!(frames[0][2], "device: card0 ready");
    assert_eq!(frames[0][3], "device: card1 needs setup");
}

#[derive(Default)]
struct StaticContent {
    lines: Vec<String>,
}

impl ContentSource for StaticContent {
    fn content_for(&self, _view: &ViewState) -> ScreenContent {
        ScreenContent { lines: self.lines.clone() }
    }
}

#[test]
fn frames_produce_ansi_output() {
    let mut backend = TerminalBackend::new(AnsiOps::new());
    backend.present(&view()).expect("present");
    let out = backend.ops().out.borrow().clone();
    assert!(!out.is_empty(), "the backend wrote nothing");
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("\x1b["), "no CSI escape sequences in the ANSI output");
    assert!(text.contains("splash"), "frame text missing from the ANSI output");
}

#[test]
fn ansi_output_carries_modal_and_content() {
    let mut current = view();
    current.modal = Some("confirm-install");
    current.modal_depth = 1;
    let content = StaticContent { lines: vec!["body-line".to_string()] };
    let mut backend = TerminalBackend::with_content(AnsiOps::new(), content);
    backend.present(&current).expect("present");
    let out = backend.ops().out.borrow().clone();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("\x1b["), "no CSI escape sequences in the ANSI output");
    assert!(text.contains("modal: confirm-install"), "modal text missing");
    assert!(text.contains('┌'), "box border missing");
    assert!(text.contains("body-line"), "content line missing");
}

#[test]
fn reflow_follows_terminal_size() {
    // The backend re-queries the size every frame: a resize between presents
    // reflows the whole frame (chrome + body + overlay) to the new area.
    let mut backend = TerminalBackend::new(CapturingOps::default()); // 40×6
    backend.present(&view()).expect("present at 40×6");
    backend.ops().size = Some((80, 10));
    backend.present(&view()).expect("present at 80×10");
    let frames = backend.ops().frames();
    assert_eq!(frames[0].len(), 6);
    assert_eq!(frames[1].len(), 10, "the frame follows the terminal size");
    assert_eq!(frames[1][1], "splash", "chrome detail unchanged across reflow");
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

/// Poller that delivers one scripted event and then fails (the pump stops on
/// poll errors, keeping the test join deterministic).
struct OncePoller {
    event: Event,
    sent: Arc<AtomicBool>,
}

impl EventPoller for OncePoller {
    fn poll(&mut self, _timeout: Duration) -> io::Result<Option<Event>> {
        if !self.sent.swap(true, Ordering::SeqCst) {
            return Ok(Some(self.event.clone()));
        }
        Err(io::Error::other("script done"))
    }
}

/// Wait until the pump delivered its scripted event (deterministic handshake).
fn wait_sent(sent: &Arc<AtomicBool>) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !sent.load(Ordering::SeqCst) && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(sent.load(Ordering::SeqCst), "pump delivered the scripted event");
}

#[test]
fn pump_delivers_into_the_runtime_channel_end_to_end() {
    let (tx, rx) = event_channel(8);
    let sent = Arc::new(AtomicBool::new(false));
    let event = Event::Key(KeyEvent::new(Key::Ctrl('q')));
    let pump = spawn_event_pump(
        OncePoller { event: event.clone(), sent: sent.clone() },
        tx,
        Duration::from_millis(1),
    );
    wait_sent(&sent);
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

#[derive(Default)]
struct ResizeRecorder {
    seen: Option<(u16, u16)>,
}

impl EventHandler for ResizeRecorder {
    fn handle(&mut self, _ctx: &mut Ctx<'_>, event: Event) -> ControlFlow {
        if let Event::Resize { width, height } = event {
            self.seen = Some((width, height));
        }
        ControlFlow::Continue
    }
}

#[test]
fn resize_event_flows_through_pump_to_handler() {
    let (tx, rx) = event_channel(8);
    let sent = Arc::new(AtomicBool::new(false));
    let pump = spawn_event_pump(
        OncePoller { event: Event::Resize { width: 100, height: 30 }, sent: sent.clone() },
        tx,
        Duration::from_millis(1),
    );
    wait_sent(&sent);
    let mut runtime = AppRuntime::with_defaults(
        ResizeRecorder::default(),
        "splash",
        rx,
        Duration::from_secs(3600),
    )
    .expect("runtime");
    let mut backend = TerminalBackend::new(CapturingOps::default());
    let report = runtime.run(&mut backend, 8).expect("run");
    assert!(!report.quit);
    assert_eq!(runtime.handler().seen, Some((100, 30)));
    drop(runtime);
    pump.join().expect("pump exits after its script");
}
