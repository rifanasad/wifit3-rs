//! Ordered screen lifecycle hook tests.

use super::*;

use crate::events::{Event, Navigation, event_channel};
use crate::focus::{FocusTree, KeyMap};
use crate::headless::HeadlessBackend;
use crate::router::ScreenRouter;
use crate::screen::ScreenError;
use crate::theme::ThemeRegistry;
use std::time::Duration;

#[derive(Default)]
struct LifecycleHandler {
    log: Vec<String>,
    fail_mount: Option<&'static str>,
}

impl EventHandler for LifecycleHandler {
    fn handle(&mut self, ctx: &mut Ctx<'_>, event: Event) -> ControlFlow {
        match event {
            Event::Action(action) if action == "push-focus" => {
                let _ = ctx.navigate(Navigation::Push("focus"));
            }
            Event::Action(action) if action == "push-vault" => {
                let _ = ctx.navigate(Navigation::Push("vault"));
            }
            Event::Action(action) if action == "pop" => {
                let _ = ctx.navigate(Navigation::Pop);
            }
            Event::Action(action) if action == "replace" => {
                let _ = ctx.navigate(Navigation::Replace("clients"));
            }
            Event::Action(action) if action == "quit" => return ControlFlow::Quit,
            _ => {}
        }
        ControlFlow::Continue
    }

    fn on_screen_mount(
        &mut self,
        _ctx: &mut Ctx<'_>,
        screen: &'static str,
    ) -> Result<(), ScreenError> {
        if self.fail_mount == Some(screen) {
            return Err(ScreenError::failed(screen, "mount refused"));
        }
        self.log.push(format!("mount:{screen}"));
        Ok(())
    }

    fn on_screen_unmount(
        &mut self,
        _ctx: &mut Ctx<'_>,
        screen: &'static str,
    ) -> Result<(), ScreenError> {
        self.log.push(format!("unmount:{screen}"));
        Ok(())
    }
}

fn build(
    handler: LifecycleHandler,
    start: &'static str,
    rx: Receiver<Event>,
) -> AppRuntime<LifecycleHandler> {
    AppRuntime::new(
        handler,
        ScreenRouter::new(start).expect("router"),
        FocusTree::new("root"),
        KeyMap::new(),
        ThemeRegistry::new(),
        rx,
        Duration::from_secs(3600),
    )
}

#[test]
fn initial_mount_then_push_and_pop_in_order() {
    let (tx, rx) = event_channel(16);
    let mut runtime = build(LifecycleHandler::default(), "scanner", rx);
    let mut backend = HeadlessBackend::new();
    runtime.step(&mut backend).expect("initial step");
    assert_eq!(runtime.mounted_screens(), &["scanner"]);
    assert_eq!(runtime.handler().log, vec!["mount:scanner"]);

    tx.send(Event::Action("push-focus".to_owned())).expect("push focus");
    tx.send(Event::Action("push-vault".to_owned())).expect("push vault");
    runtime.step(&mut backend).expect("push step");
    assert_eq!(runtime.mounted_screens(), &["scanner", "focus", "vault"]);
    assert_eq!(runtime.handler().log, vec!["mount:scanner", "mount:focus", "mount:vault"]);

    tx.send(Event::Action("pop".to_owned())).expect("pop vault");
    tx.send(Event::Action("pop".to_owned())).expect("pop focus");
    runtime.step(&mut backend).expect("pop step");
    assert_eq!(runtime.mounted_screens(), &["scanner"]);
    assert_eq!(
        runtime.handler().log,
        vec!["mount:scanner", "mount:focus", "mount:vault", "unmount:vault", "unmount:focus"]
    );
}

#[test]
fn replace_unmounts_old_top_before_mounting_new_top() {
    let (tx, rx) = event_channel(8);
    let mut runtime = build(LifecycleHandler::default(), "splash", rx);
    let mut backend = HeadlessBackend::new();
    tx.send(Event::Action("push-focus".to_owned())).expect("push");
    runtime.step(&mut backend).expect("step");
    tx.send(Event::Action("replace".to_owned())).expect("replace");
    runtime.step(&mut backend).expect("step");
    assert_eq!(
        runtime.handler().log,
        vec!["mount:splash", "mount:focus", "unmount:focus", "mount:clients"]
    );
    assert_eq!(runtime.mounted_screens(), &["splash", "clients"]);
}

#[test]
fn mount_error_is_reported_and_skips_rest() {
    let (tx, rx) = event_channel(8);
    let handler = LifecycleHandler { fail_mount: Some("focus"), ..Default::default() };
    let mut runtime = build(handler, "splash", rx);
    let mut backend = HeadlessBackend::new();
    runtime.step(&mut backend).expect("initial mount");
    tx.send(Event::Action("push-focus".to_owned())).expect("push");
    let error = runtime.step(&mut backend).expect_err("mount error");
    assert!(matches!(error, RuntimeError::Screen(ScreenError::Failed { screen: "focus", .. })));
}

#[test]
fn quit_unmounts_all_mounted_screens_top_down() {
    let (tx, rx) = event_channel(8);
    let mut runtime = build(LifecycleHandler::default(), "splash", rx);
    let mut backend = HeadlessBackend::new();
    tx.send(Event::Action("push-focus".to_owned())).expect("push");
    runtime.step(&mut backend).expect("step 1");
    tx.send(Event::Action("quit".to_owned())).expect("quit");
    let status = runtime.step(&mut backend).expect("step 2");
    assert_eq!(status, StepStatus::Quit);
    assert!(runtime.mounted_screens().is_empty());
    assert_eq!(
        runtime.handler().log,
        vec!["mount:splash", "mount:focus", "unmount:focus", "unmount:splash"]
    );
}

#[derive(Default)]
struct InFlightHandler {
    log: Vec<String>,
    in_flight: bool,
    cancelled: bool,
    modals_at_shutdown: usize,
}

impl EventHandler for InFlightHandler {
    fn handle(&mut self, ctx: &mut Ctx<'_>, event: Event) -> ControlFlow {
        match event {
            Event::Action(action) if action == "start-import" => {
                self.in_flight = true;
                self.log.push("import:start".to_owned());
                let _ = ctx.push_modal("import-progress");
            }
            Event::Action(action) if action == "quit" => return ControlFlow::Quit,
            _ => {}
        }
        ControlFlow::Continue
    }

    fn on_screen_mount(
        &mut self,
        _ctx: &mut Ctx<'_>,
        screen: &'static str,
    ) -> Result<(), ScreenError> {
        self.log.push(format!("mount:{screen}"));
        Ok(())
    }

    fn on_screen_unmount(
        &mut self,
        _ctx: &mut Ctx<'_>,
        screen: &'static str,
    ) -> Result<(), ScreenError> {
        self.log.push(format!("unmount:{screen}"));
        Ok(())
    }

    fn on_shutdown(&mut self, ctx: &mut Ctx<'_>) -> Result<(), ScreenError> {
        self.modals_at_shutdown = ctx.modal_depth();
        if self.in_flight {
            self.cancelled = true;
            self.in_flight = false;
            self.log.push("import:cancelled".to_owned());
        }
        self.log.push("shutdown".to_owned());
        Ok(())
    }
}

#[test]
fn shutdown_cancels_in_flight_work_and_closes_modals_before_unmount() {
    let (tx, rx) = event_channel(8);
    let mut runtime = AppRuntime::new(
        InFlightHandler::default(),
        ScreenRouter::new("vault").expect("router"),
        FocusTree::new("root"),
        KeyMap::new(),
        ThemeRegistry::new(),
        rx,
        Duration::from_secs(3600),
    );
    let mut backend = HeadlessBackend::new();
    runtime.step(&mut backend).expect("mount");

    tx.send(Event::Action("start-import".to_owned())).expect("start");
    runtime.step(&mut backend).expect("import step");
    assert!(runtime.handler().in_flight);
    assert_eq!(runtime.modal_depth(), 1);

    tx.send(Event::Action("quit".to_owned())).expect("quit");
    let status = runtime.step(&mut backend).expect("quit step");
    assert_eq!(status, StepStatus::Quit);
    assert!(runtime.handler().cancelled, "in-flight work cancelled on shutdown");
    assert!(!runtime.handler().in_flight);
    assert_eq!(runtime.handler().modals_at_shutdown, 1, "handler sees open modal");
    assert_eq!(runtime.modal_depth(), 0, "runtime closes modal stack on shutdown");
    assert!(runtime.mounted_screens().is_empty());
    assert_eq!(
        runtime.handler().log,
        vec!["mount:vault", "import:start", "import:cancelled", "shutdown", "unmount:vault"]
    );
    assert_eq!(backend.frames().last().expect("quit frame").modal_depth, 0);
}
