//! Content-mapper and SharedApp tests: per-screen body lines from the real
//! screen models, plus the full-stack render (runtime handler + backend
//! content source = one SharedApp).

use super::*;
use crate::events::{Event, event_channel};
use crate::render::buffer_lines;
use crate::render::terminal::TerminalOps;
use crate::render::terminal_backend::TerminalBackend;
use crate::runtime::AppRuntime;
use crate::screens::{ClientSnapshot, DeviceRow, DeviceState};
use ratatui::buffer::Buffer;
use std::cell::RefCell;
use std::io;
use std::time::Duration;
use wifit3_types::{AccessPoint, Bssid, CaptureType, PersistedCapture, Timestamp};

/// Ops double capturing each drawn frame's lines.
#[derive(Default)]
struct CapturingOps {
    frames: RefCell<Vec<Vec<String>>>,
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
        Ok((48, 8))
    }
    fn draw(&mut self, buf: &Buffer) -> io::Result<()> {
        self.frames.borrow_mut().push(buffer_lines(buf, buf.area));
        Ok(())
    }
}

fn view(screen: &'static str) -> ViewState {
    ViewState {
        screen,
        screen_stack: vec![screen],
        modal: None,
        modal_depth: 0,
        focus: None,
        theme: "plain".to_string(),
    }
}

fn test_ap() -> AccessPoint {
    let mut ap =
        AccessPoint::new(Bssid::parse("00:11:22:33:44:55").expect("bssid")).with_ssid(Some("cafe"));
    ap.channel = 6.into();
    ap.signal_by_card.insert("card0".to_string(), -47);
    ap
}

#[test]
fn splash_content_lists_devices_with_status() {
    let app = TuiApp::with_devices(vec![
        DeviceRow::new("card0", DeviceState::Ready),
        DeviceRow::new("card1", DeviceState::Error("no permission".to_string())),
    ]);
    let content = app.content_for(&view("splash"));
    assert_eq!(
        content.lines,
        vec![
            format!("{:<NAME_WIDTH$} ready", "card0", NAME_WIDTH = NAME_WIDTH),
            format!("{:<NAME_WIDTH$} error: no permission", "card1", NAME_WIDTH = NAME_WIDTH),
        ]
    );
}

#[test]
fn scanner_content_lists_visible_aps() {
    let mut app = TuiApp::new();
    app.scanner_mut().add_ap(test_ap());
    let content = app.content_for(&view("scanner"));
    assert_eq!(content.lines.len(), 1);
    let line = &content.lines[0];
    assert!(line.contains("…33:44:55"), "short sta: {line}");
    assert!(line.contains("cafe"), "ssid: {line}");
    assert!(line.contains("ch 6"), "right-aligned channel: {line}");
    assert!(line.contains("-47dBm"), "signal: {line}");
    assert!(line.contains("OPEN"), "scanner-form encrypt cell: {line}");
}

#[test]
fn focus_content_shows_router_target_and_status() {
    let mut app = TuiApp::new();
    app.focus_mut().set_target(Some(test_ap()));
    let content = app.content_for(&view("focus"));
    // set_target syncs the workspace router state and the status line
    assert_eq!(content.lines[0], "router: cafe (00:11:22:33:44:55) ch6 -47dBm");
    assert_eq!(content.lines[1], "target: …33:44:55 cafe");
    assert_eq!(content.lines[2], "status: target 00:11:22:33:44:55");
}

#[test]
fn focus_content_is_empty_without_target() {
    let app = TuiApp::new();
    assert!(app.content_for(&view("focus")).lines.is_empty());
}

#[test]
fn screens_without_models_render_chrome_only() {
    let app = TuiApp::new();
    assert!(app.content_for(&view("nope")).lines.is_empty());
    // an empty clients list renders no body lines
    assert!(app.content_for(&view("clients")).lines.is_empty());
}

#[test]
fn clients_content_lists_rows() {
    let mut app = TuiApp::new();
    app.clients_mut().sync(&[
        ClientSnapshot {
            mac: "aa:bb:cc:dd:ee:ff".to_string(),
            signal: -47,
            packets: 1234,
            fingerprint: None,
        },
        ClientSnapshot {
            mac: "11:22:33:44:55:66".to_string(),
            signal: -70,
            packets: 999_999,
            fingerprint: None,
        },
    ]);
    let content = app.content_for(&view("clients"));
    assert_eq!(
        content.lines,
        vec![
            "aa:bb:cc:dd:ee:ff  -47  1234".to_string(),
            "11:22:33:44:55:66  -70  999999".to_string(),
        ]
    );
}

#[test]
fn vault_content_lists_tab_header_and_groups() {
    let mut app = TuiApp::new();
    let content = app.content_for(&view("vault"));
    assert_eq!(content.lines, vec!["vault: ALL · 0 captures".to_string()]);

    app.vault_mut().add_capture(PersistedCapture {
        capture_type: CaptureType::WpaPsk,
        timestamp: Timestamp::new(1_700_000_000),
        path: "captures/cafe-01.psk".to_string(),
        bssid: Bssid::parse("00:11:22:33:44:55").expect("bssid"),
        value: Some("pass".to_string()),
        ssid: Some("cafe".to_string()),
        pin: None,
        ssid_bytes: None,
    });
    let content = app.content_for(&view("vault"));
    assert_eq!(content.lines[0], "vault: ALL · 1 captures");
    assert_eq!(content.lines[1], "cafe (1)");
}

#[test]
fn shared_app_renders_real_content_end_to_end() {
    let shared = SharedApp::new();
    shared.lock().splash_mut().add_device("card0", DeviceState::Ready);

    let (tx, rx) = event_channel(8);
    tx.send(Event::Action("app:quit".to_string())).expect("enqueue");
    let mut runtime =
        AppRuntime::with_defaults(shared.clone(), "splash", rx, Duration::from_secs(3600))
            .expect("runtime");
    let mut backend = TerminalBackend::with_content(CapturingOps::default(), shared.clone());
    let report = runtime.run(&mut backend, 8).expect("run");
    assert!(report.quit);
    let frames = backend.ops().frames();
    assert!(!frames.is_empty());
    // the splash body carries the shared app's device row under the chrome
    assert!(
        frames.iter().flatten().any(|line| line.contains("card0") && line.contains("ready")),
        "frames: {frames:?}"
    );
}

#[test]
fn log_widgets_content_renders_selection_markers() {
    let mut app = TuiApp::new();
    for line in ["alpha", "beta", "gamma"] {
        app.selectable_mut().write(line);
    }
    // no selection: every row carries the plain marker
    let content = app.content_for(&view("log-widgets"));
    assert_eq!(content.lines, ["  alpha", "  beta", "  gamma"]);

    // select rows 1..=2: the marker switches to the selected glyph
    app.handle_log_action("focus:log:select-start");
    app.handle_log_action("focus:log:up");
    let content = app.content_for(&view("log-widgets"));
    assert_eq!(content.lines, ["  alpha", "▸ beta", "▸ gamma"]);
}

#[test]
fn focus_body_renders_the_seeded_log_and_latest_toast() {
    use crate::widgets::ToastLevel;

    let mut app = TuiApp::new();
    // Empty log and no toast: the body carries no log section (fixtures stay
    // stable for screens without seeded content).
    let before = app.content_for(&view("focus")).lines;
    assert!(!before.iter().any(|line| line.starts_with("log (")));

    app.selectable_mut().write("alpha");
    app.selectable_mut().write("beta");
    app.notify(ToastLevel::Success, "copied 2 log line(s) to clipboard");
    let lines = app.content_for(&view("focus")).lines;
    assert!(lines.contains(&"log (v/k/j select · y copy):".to_string()));
    assert!(lines.contains(&"  alpha".to_string()));
    assert!(lines.contains(&"  beta".to_string()));
    assert!(lines.contains(&"toast: copied 2 log line(s) to clipboard".to_string()));
}

#[test]
fn tick_advances_the_wiffy_playback() {
    use crate::events::Tick;
    use crate::headless::HeadlessBackend;

    let app = TuiApp::new();
    let (tx, rx) = event_channel(8);
    let mut runtime =
        AppRuntime::with_defaults(app, "splash", rx, Duration::from_secs(3600)).expect("runtime");
    tx.send(Event::Tick(Tick { id: 1, elapsed: Duration::from_millis(250) })).expect("enqueue");
    let mut backend = HeadlessBackend::new();
    runtime.step(&mut backend).expect("step");
    let lines = runtime.handler().content_for(&view("theme-widgets")).lines;
    assert!(
        lines[0].contains("chat one"),
        "one tick should advance the frame: {:?}",
        lines.first()
    );
}

#[test]
fn theme_widgets_content_renders_the_wiffy_frame() {
    let app = TuiApp::new();
    let lines = app.content_for(&view("theme-widgets")).lines;
    assert_eq!(lines[0], "wiffy (idle):");
    assert_eq!(lines.len(), 21, "header + the 20-line frame");
    assert!(
        lines[1..].iter().all(|line| !line.contains('\x1b')),
        "no escape sequences may leak into the body"
    );
    assert!(
        lines[1..].iter().any(|line| line.chars().any(|c| ('\u{2500}'..='\u{259f}').contains(&c))),
        "the block-element shape must survive the colorless render"
    );
}
