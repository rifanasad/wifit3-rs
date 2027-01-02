//! Runtime loop, dispatch and modal flow tests.

use super::*;

use crate::events::{Key, KeyEvent, Navigation};
use crate::focus::{FocusTree, KeyMap};
use crate::headless::HeadlessBackend;
use crate::modal::ModalOutcome;
use crate::router::ScreenRouter;
use crate::theme::ThemeRegistry;
use std::sync::mpsc::TrySendError;

#[derive(Default)]
struct RecordingHandler {
    events: Vec<Event>,
}

impl EventHandler for RecordingHandler {
    fn handle(&mut self, ctx: &mut Ctx<'_>, event: Event) -> ControlFlow {
        self.events.push(event.clone());
        match event {
            Event::Action(action) if action == "quit" => ControlFlow::Quit,
            Event::Action(action) if action == "goto-scanner" => {
                let _ = ctx.navigate(Navigation::Push("scanner"));
                ControlFlow::Continue
            }
            Event::Action(action) if action == "goto-bad" => {
                let _ = ctx.navigate(Navigation::Push("nope"));
                ControlFlow::Continue
            }
            Event::Action(action) if action == "push-modal" => {
                let _ = ctx.push_modal("confirm");
                ControlFlow::Continue
            }
            Event::Action(action) if action == "submit-modal" => {
                let _ = ctx.dismiss_modal("confirm", ModalOutcome::Submitted("ok".to_owned()));
                ControlFlow::Continue
            }
            Event::Action(action) if action == "cancel-modal" => {
                let _ = ctx.dismiss_modal("confirm", ModalOutcome::Cancelled);
                ControlFlow::Continue
            }
            Event::Action(action) if action == "theme-plain" => {
                ctx.register_theme(crate::theme::builtin_plain_theme());
                let _ = ctx.set_theme("plain");
                ControlFlow::Continue
            }
            Event::Action(action) if action == "focus-next" => {
                ctx.focus_next(crate::focus::FocusDir::Next);
                ControlFlow::Continue
            }
            _ => ControlFlow::Continue,
        }
    }
}

fn build(
    handler: RecordingHandler,
    keys: KeyMap,
    rx: Receiver<Event>,
) -> AppRuntime<RecordingHandler> {
    AppRuntime::new(
        handler,
        ScreenRouter::new("splash").expect("splash router"),
        FocusTree::new("root"),
        keys,
        ThemeRegistry::new(),
        rx,
        Duration::from_secs(3600),
    )
}

#[test]
fn unbound_key_reaches_handler_and_action_can_quit() {
    let (tx, rx) = crate::events::event_channel(16);
    let mut keys = KeyMap::new();
    keys.bind(Key::Char('q'), None, "quit").expect("quit binding");
    let mut runtime = build(RecordingHandler::default(), keys, rx);
    let mut backend = HeadlessBackend::new();

    tx.send(Event::Key(KeyEvent::new(Key::Char('x')))).expect("enqueue x");
    tx.send(Event::Key(KeyEvent::new(Key::Char('q')))).expect("enqueue q");

    let report = runtime.run(&mut backend, 4).expect("run");
    assert!(report.quit);
    assert_eq!(report.steps, 1);
    assert_eq!(report.presents, 1);
    let events = runtime.handler().events.clone();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], Event::Key(KeyEvent::new(Key::Char('x'))));
    assert_eq!(events[1], Event::Action("quit".to_owned()));
    assert_eq!(backend.frames().len(), 1);
    assert_eq!(backend.frames()[0].screen, "splash");
}

#[test]
fn navigation_and_modal_result_flow_through_runtime() {
    let (tx, rx) = crate::events::event_channel(32);
    let mut keys = KeyMap::new();
    keys.bind(Key::Char('n'), None, "goto-scanner").expect("nav binding");
    keys.bind(Key::Char('m'), None, "push-modal").expect("modal binding");
    keys.bind(Key::Char('y'), None, "submit-modal").expect("submit binding");
    let mut runtime = build(RecordingHandler::default(), keys, rx);
    let mut backend = HeadlessBackend::new();

    for key in ['n', 'm', 'y'] {
        tx.send(Event::Key(KeyEvent::new(Key::Char(key)))).expect("enqueue");
    }

    let report = runtime.run(&mut backend, 4).expect("run");
    assert!(!report.quit);
    assert_eq!(runtime.current_screen(), "scanner");
    assert_eq!(runtime.modal_depth(), 0);

    let events = runtime.handler().events.clone();
    let modal_result = events
        .iter()
        .find(|event| matches!(event, Event::ModalResult { modal, .. } if *modal == "confirm"))
        .expect("modal result event");
    assert_eq!(
        modal_result,
        &Event::ModalResult { modal: "confirm", outcome: ModalOutcome::Submitted("ok".to_owned()) }
    );
    assert_eq!(backend.frames().len(), report.presents as usize);
    assert_eq!(backend.frames().last().expect("last frame").screen, "scanner");
    assert_eq!(
        backend.frames().last().expect("last frame").screen_stack,
        vec!["splash", "scanner"]
    );
}

#[test]
fn modal_cancel_closes_and_reports() {
    let (tx, rx) = crate::events::event_channel(16);
    let mut keys = KeyMap::new();
    keys.bind(Key::Char('m'), None, "push-modal").expect("modal binding");
    keys.bind(Key::Char('c'), None, "cancel-modal").expect("cancel binding");
    let mut runtime = build(RecordingHandler::default(), keys, rx);
    let mut backend = HeadlessBackend::new();

    tx.send(Event::Key(KeyEvent::new(Key::Char('m')))).expect("enqueue push");
    tx.send(Event::Key(KeyEvent::new(Key::Char('c')))).expect("enqueue cancel");

    let report = runtime.run(&mut backend, 3).expect("run");
    assert!(!report.quit);
    assert_eq!(runtime.modal_depth(), 0);
    let events = runtime.handler().events.clone();
    assert!(
        events.iter().any(|event| matches!(
            event,
            Event::ModalResult { outcome: ModalOutcome::Cancelled, .. }
        ))
    );
}

#[test]
fn theme_can_be_registered_and_switched_through_ctx() {
    let (tx, rx) = crate::events::event_channel(8);
    let mut keys = KeyMap::new();
    keys.bind(Key::Char('t'), None, "theme-plain").expect("theme binding");
    let mut runtime = build(RecordingHandler::default(), keys, rx);
    let mut backend = HeadlessBackend::new();
    tx.send(Event::Key(KeyEvent::new(Key::Char('t')))).expect("enqueue");

    runtime.step(&mut backend).expect("step");
    assert_eq!(runtime.theme().active().name(), "plain");
    assert_eq!(backend.frames().last().expect("frame").theme, "plain");
}

#[test]
fn tick_scheduler_emits_incrementing_ticks() {
    let (_tx, rx) = crate::events::event_channel(8);
    let mut runtime =
        AppRuntime::with_defaults(RecordingHandler::default(), "splash", rx, Duration::ZERO)
            .expect("runtime");
    let mut backend = HeadlessBackend::new();

    let report = runtime.run(&mut backend, 3).expect("run");
    assert_eq!(report.steps, 3);
    let tick_ids: Vec<u64> = runtime
        .handler()
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Tick(tick) => Some(tick.id),
            _ => None,
        })
        .collect();
    assert_eq!(tick_ids, vec![1, 2, 3]);
}

#[test]
fn runtime_drains_full_channel_without_blocking() {
    let (tx, rx) = crate::events::event_channel(2);
    let mut runtime = build(RecordingHandler::default(), KeyMap::new(), rx);
    tx.send(Event::Action("noop-a".to_owned())).expect("first");
    tx.send(Event::Action("noop-b".to_owned())).expect("second");
    assert!(matches!(tx.try_send(Event::Action("noop-c".to_owned())), Err(TrySendError::Full(_))));

    let mut backend = HeadlessBackend::new();
    let report = runtime.run(&mut backend, 2).expect("run");
    assert_eq!(report.steps, 2);
    assert!(
        tx.try_send(Event::Action("noop-d".to_owned())).is_ok(),
        "runtime must drain the bounded channel"
    );
}

#[test]
fn unknown_navigation_surfaces_router_error() {
    let (tx, rx) = crate::events::event_channel(8);
    let mut runtime = build(RecordingHandler::default(), KeyMap::new(), rx);
    let mut backend = HeadlessBackend::new();
    tx.send(Event::Navigation(Navigation::Push("nope"))).expect("enqueue");

    let error = runtime.step(&mut backend).expect_err("unknown screen");
    assert!(matches!(
        error,
        RuntimeError::Router(crate::router::RouterError::UnknownScreen("nope"))
    ));
}

#[test]
fn modal_traps_focus_and_restores_invoker_on_result() {
    let (tx, rx) = crate::events::event_channel(16);
    let mut keys = KeyMap::new();
    keys.bind(Key::Char('m'), None, "push-modal").expect("push binding");
    keys.bind(Key::Char('j'), None, "focus-next").expect("focus binding");
    keys.bind(Key::Char('y'), None, "submit-modal").expect("submit binding");
    let mut focus = FocusTree::new("root");
    focus.add("list", "root", true).expect("list");
    focus.add("detail", "root", true).expect("detail");
    focus.add_owned("ok", "root", true, Some("confirm")).expect("ok");
    focus.add_owned("cancel", "root", true, Some("confirm")).expect("cancel");
    focus.set_current("list").expect("invoker");
    let mut runtime = AppRuntime::new(
        RecordingHandler::default(),
        ScreenRouter::new("splash").expect("splash router"),
        focus,
        keys,
        ThemeRegistry::new(),
        rx,
        Duration::from_secs(3600),
    );
    let mut backend = HeadlessBackend::new();

    tx.send(Event::Key(KeyEvent::new(Key::Char('m')))).expect("push");
    runtime.step(&mut backend).expect("push step");
    assert_eq!(runtime.focus_trap(), Some("confirm"));
    assert_eq!(runtime.current_focus(), Some("ok"));

    tx.send(Event::Key(KeyEvent::new(Key::Char('j')))).expect("next");
    runtime.step(&mut backend).expect("next step");
    assert_eq!(runtime.current_focus(), Some("cancel"), "traversal stays in modal");

    tx.send(Event::Key(KeyEvent::new(Key::Char('y')))).expect("submit");
    runtime.step(&mut backend).expect("submit step");
    assert_eq!(runtime.modal_depth(), 0);
    assert_eq!(runtime.focus_trap(), None);
    assert_eq!(runtime.current_focus(), Some("list"), "invoker focus restored");
    assert!(
        runtime
            .handler()
            .events
            .iter()
            .any(|event| matches!(event, Event::ModalResult { modal: "confirm", .. }))
    );
}

#[test]
fn event_flood_is_budgeted_and_ticks_keep_running() {
    let (tx, rx) = crate::events::event_channel(64);
    let mut runtime = AppRuntime::new(
        RecordingHandler::default(),
        ScreenRouter::new("splash").expect("splash router"),
        FocusTree::new("root"),
        KeyMap::new(),
        ThemeRegistry::new(),
        rx,
        Duration::ZERO,
    );
    let mut backend = HeadlessBackend::new();
    for index in 0..64 {
        tx.send(Event::Action(format!("noise-{index}"))).expect("flood");
    }

    runtime.step(&mut backend).expect("flood step 1");
    let events = runtime.handler().events.clone();
    assert_eq!(events.len(), MAX_EVENTS_PER_STEP + 1);
    assert!(matches!(events.last(), Some(Event::Tick(tick)) if tick.id == 1));
    assert!(events[..MAX_EVENTS_PER_STEP].iter().all(|event| matches!(event, Event::Action(_))));

    runtime.step(&mut backend).expect("flood step 2");
    let events = runtime.handler().events.clone();
    assert_eq!(events.len(), 2 * MAX_EVENTS_PER_STEP + 2);
    assert!(matches!(events.last(), Some(Event::Tick(tick)) if tick.id == 2));
    assert_eq!(backend.frames().len(), 2, "presentation still runs every step");

    runtime.step(&mut backend).expect("drained step");
    let events = runtime.handler().events.clone();
    assert_eq!(events.len(), 2 * MAX_EVENTS_PER_STEP + 3);
    assert!(matches!(events.last(), Some(Event::Tick(tick)) if tick.id == 3));
}

#[test]
fn modal_result_and_quit_are_not_starved_by_event_flood() {
    let (tx, rx) = crate::events::event_channel(64);
    let mut keys = KeyMap::new();
    keys.bind(Key::Char('m'), None, "push-modal").expect("push binding");
    keys.bind(Key::Char('y'), None, "submit-modal").expect("submit binding");
    let mut runtime = AppRuntime::new(
        RecordingHandler::default(),
        ScreenRouter::new("splash").expect("splash router"),
        FocusTree::new("root"),
        keys,
        ThemeRegistry::new(),
        rx,
        Duration::ZERO,
    );
    let mut backend = HeadlessBackend::new();
    tx.send(Event::Key(KeyEvent::new(Key::Char('m')))).expect("push");
    runtime.step(&mut backend).expect("push step");
    assert_eq!(runtime.modal_depth(), 1);

    for index in 0..40 {
        tx.send(Event::Action(format!("noise-{index}"))).expect("flood");
    }
    tx.send(Event::Key(KeyEvent::new(Key::Char('y')))).expect("submit");
    runtime.step(&mut backend).expect("flood step 1");
    assert_eq!(runtime.modal_depth(), 1, "submit is behind the budget");
    runtime.step(&mut backend).expect("flood step 2");
    assert_eq!(runtime.modal_depth(), 0, "modal result polled once submit drains");
    assert!(
        runtime
            .handler()
            .events
            .iter()
            .any(|event| matches!(event, Event::ModalResult { modal: "confirm", .. }))
    );
    let ticks =
        runtime.handler().events.iter().filter(|event| matches!(event, Event::Tick(_))).count();
    assert_eq!(ticks, 3, "tick runs on every step despite the flood");

    let (tx, rx) = crate::events::event_channel(64);
    let mut runtime = AppRuntime::new(
        RecordingHandler::default(),
        ScreenRouter::new("splash").expect("splash router"),
        FocusTree::new("root"),
        KeyMap::new(),
        ThemeRegistry::new(),
        rx,
        Duration::ZERO,
    );
    let mut backend = HeadlessBackend::new();
    for index in 0..40 {
        tx.send(Event::Action(format!("noise-{index}"))).expect("flood");
    }
    tx.send(Event::Action("quit".to_owned())).expect("quit");
    let report = runtime.run(&mut backend, 4).expect("run");
    assert!(report.quit, "quit behind a flood still terminates");
    assert_eq!(report.steps, 2);
    // 40 noise events + one tick on the first step + quit on the second step.
    assert_eq!(runtime.handler().events.len(), 42);
}

#[test]
fn backend_present_error_aborts_run() {
    let (tx, rx) = crate::events::event_channel(4);
    let mut runtime = build(RecordingHandler::default(), KeyMap::new(), rx);
    let mut backend = HeadlessBackend::new();
    backend.fail_next_present(true);
    tx.send(Event::Action("noop".to_owned())).expect("enqueue");

    let error = runtime.run(&mut backend, 3).expect_err("present failure");
    assert!(matches!(error, RuntimeError::BackendPresent));
    assert_eq!(backend.frames().len(), 0);
}

#[test]
fn idle_wait_blocks_until_the_tick_deadline() {
    let (_tx, rx) = crate::events::event_channel(8);
    let mut runtime = AppRuntime::new(
        RecordingHandler::default(),
        ScreenRouter::new("splash").expect("splash router"),
        FocusTree::new("root"),
        KeyMap::new(),
        ThemeRegistry::new(),
        rx,
        Duration::from_millis(40),
    );
    runtime.set_idle_wait(true);
    let mut backend = HeadlessBackend::new();
    let started = Instant::now();
    let report = runtime.run(&mut backend, 3).expect("run");
    let elapsed = started.elapsed();
    assert_eq!(report.steps, 3);
    assert_eq!(report.presents, 3);
    let ticks: Vec<u64> = runtime
        .handler()
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Tick(tick) => Some(tick.id),
            _ => None,
        })
        .collect();
    assert_eq!(ticks, vec![1, 2, 3], "one tick per waited step");
    assert!(
        elapsed >= Duration::from_millis(100),
        "idle steps must wait for the tick deadline, not spin: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_secs(3), "waited too long: {elapsed:?}");
}

#[test]
fn idle_wait_wakes_on_the_first_event() {
    let (tx, rx) = crate::events::event_channel(8);
    let mut runtime = AppRuntime::with_defaults(
        RecordingHandler::default(),
        "splash",
        rx,
        Duration::from_secs(3600),
    )
    .expect("runtime");
    runtime.set_idle_wait(true);
    let sender = tx.clone();
    let pump = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        let _ = sender.send(Event::Action("quit".to_owned()));
    });
    let mut backend = HeadlessBackend::new();
    let started = Instant::now();
    let report = runtime.run(&mut backend, 8).expect("run");
    let elapsed = started.elapsed();
    pump.join().expect("sender thread");
    assert!(report.quit, "the quit action must be delivered");
    assert_eq!(runtime.handler().events, vec![Event::Action("quit".to_owned())]);
    assert!(
        elapsed >= Duration::from_millis(20) && elapsed < Duration::from_secs(5),
        "the step must wake on the event, not wait for the 3600 s tick: {elapsed:?}"
    );
}

#[test]
fn idle_wait_disconnect_sleeps_instead_of_spinning() {
    let (tx, rx) = crate::events::event_channel(8);
    drop(tx);
    let mut runtime = AppRuntime::new(
        RecordingHandler::default(),
        ScreenRouter::new("splash").expect("splash router"),
        FocusTree::new("root"),
        KeyMap::new(),
        ThemeRegistry::new(),
        rx,
        Duration::from_millis(30),
    );
    runtime.set_idle_wait(true);
    let mut backend = HeadlessBackend::new();
    let started = Instant::now();
    let report = runtime.run(&mut backend, 2).expect("run");
    let elapsed = started.elapsed();
    assert_eq!(report.steps, 2);
    let ticks: Vec<u64> = runtime
        .handler()
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Tick(tick) => Some(tick.id),
            _ => None,
        })
        .collect();
    assert_eq!(ticks, vec![1], "ticks keep running after the pump is gone");
    assert!(
        elapsed >= Duration::from_millis(20),
        "a closed channel must sleep to the tick deadline, not spin: {elapsed:?}"
    );
}
