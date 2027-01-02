//! `focus:log:*` action handling (plan §11.2 increment 8): selection and copy
//! on the log-widgets surface. The keys are bound on the focus screen (where
//! the log is viewed) but handled here, at the app level before screen
//! dispatch — the focus model stays untouched and the copy runs through the
//! injected [`Clipboard`](crate::clipboard::Clipboard) seam.

use crate::app::TuiApp;
use crate::widgets::ToastLevel;

impl TuiApp {
    /// The log-widgets surface (selection + rows).
    pub fn selectable(&self) -> &crate::screens::SelectableLog {
        &self.selectable
    }

    /// Mutable access for seeding and tests.
    pub fn selectable_mut(&mut self) -> &mut crate::screens::SelectableLog {
        &mut self.selectable
    }

    /// Inject the clipboard implementation (the root binary wires the Termux
    /// adapter; headless runs keep the memory default).
    pub fn set_clipboard(&mut self, clipboard: Box<dyn crate::clipboard::Clipboard + Send>) {
        self.clipboard = crate::clipboard::SharedClipboard::new(clipboard);
    }

    /// Handle one `focus:log:*` action; `true` when the action was consumed.
    pub(crate) fn handle_log_action(&mut self, action: &str) -> bool {
        match action {
            "focus:log:select-start" => {
                self.selectable.select_start();
                true
            }
            "focus:log:up" => {
                self.selectable.move_head(-1);
                true
            }
            "focus:log:down" => {
                self.selectable.move_head(1);
                true
            }
            "focus:log:clear" => {
                self.selectable.clear_selection();
                true
            }
            "focus:log:copy" => {
                self.copy_selection();
                true
            }
            _ => false,
        }
    }

    /// Mirror significant runtime signals into the log surface (increment 9)
    /// so the selectable rows carry real content: campaign requests become
    /// log rows. Typed scope: campaign actions only — the signals available
    /// without hardware; toasts render separately in the focus body.
    pub(crate) fn mirror_event(&mut self, event: &crate::events::Event) {
        if let crate::events::Event::Action(action) = event {
            if let Some(campaign) = action.strip_prefix("focus:campaign:") {
                self.selectable.write(format!("campaign {campaign} requested"));
            }
        }
    }

    /// Mirror a screen error into the log surface (errors are copyable rows).
    pub(crate) fn mirror_error(&mut self, error: &crate::screen::ScreenError) {
        self.selectable.write(format!("error: {error}"));
    }

    /// Copy the selected log rows through the clipboard seam, with toast
    /// feedback for success, failure and the empty-selection case.
    fn copy_selection(&mut self) {
        match self.selectable.selected_text() {
            Some(text) if !text.is_empty() => match self.clipboard.copy(&text) {
                Ok(()) => {
                    let lines = text.lines().count();
                    self.notify(
                        ToastLevel::Success,
                        format!("copied {lines} log line(s) to clipboard"),
                    );
                }
                Err(error) => {
                    self.notify(ToastLevel::Error, format!("clipboard failed: {error}"));
                }
            },
            _ => {
                self.notify(ToastLevel::Warning, "no log selection to copy");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{Event, event_channel};
    use crate::headless::HeadlessBackend;
    use crate::runtime::AppRuntime;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// Fake clipboard recording into an externally observable sink.
    struct RecordingClipboard(Arc<Mutex<Vec<String>>>);

    impl crate::clipboard::Clipboard for RecordingClipboard {
        fn copy(&mut self, text: &str) -> std::io::Result<()> {
            self.0.lock().expect("sink lock").push(text.to_string());
            Ok(())
        }
    }

    fn app_with_log() -> (TuiApp, Arc<Mutex<Vec<String>>>) {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let mut app = TuiApp::new();
        app.set_clipboard(Box::new(RecordingClipboard(Arc::clone(&sink))));
        for line in ["alpha", "beta", "gamma"] {
            app.selectable_mut().write(line);
        }
        (app, sink)
    }

    fn toast_messages(app: &TuiApp) -> Vec<String> {
        app.toasts().items().iter().map(|t| t.message.clone()).collect()
    }

    /// Queue `actions` on a fresh step and run them through the real runtime
    /// (the same path the event pump uses), mirroring screens::tests_support.
    fn step_actions(app: TuiApp, actions: &[&str]) {
        let (tx, rx) = event_channel(64);
        let mut runtime = AppRuntime::with_defaults(app, "splash", rx, Duration::from_secs(3600))
            .expect("runtime with defaults");
        for action in actions {
            tx.send(Event::Action((*action).to_string())).expect("enqueue");
        }
        let mut backend = HeadlessBackend::new();
        runtime.step(&mut backend).expect("step succeeds");
    }

    #[test]
    fn select_and_copy_push_the_selected_rows_to_the_clipboard() {
        let (mut app, sink) = app_with_log();
        app.handle_log_action("focus:log:select-start");
        app.handle_log_action("focus:log:up");
        app.handle_log_action("focus:log:up"); // rows 0..=2
        app.handle_log_action("focus:log:copy");
        assert_eq!(*sink.lock().expect("sink lock"), ["alpha\nbeta\ngamma"]);
    }

    #[test]
    fn copy_without_selection_warns_and_copies_nothing() {
        let (mut app, sink) = app_with_log();
        app.handle_log_action("focus:log:copy");
        assert!(sink.lock().expect("sink lock").is_empty());
        let messages = toast_messages(&app);
        assert!(messages.iter().any(|m| m.contains("no log selection")), "toasts: {messages:?}");
    }

    #[test]
    fn copy_success_notifies_with_the_line_count() {
        let (mut app, _sink) = app_with_log();
        app.handle_log_action("focus:log:select-start");
        app.handle_log_action("focus:log:up"); // rows 1..=2
        app.handle_log_action("focus:log:copy");
        let messages = toast_messages(&app);
        assert!(
            messages.iter().any(|m| m.contains("copied 2 log line(s)")),
            "toasts: {messages:?}"
        );
    }

    #[test]
    fn unknown_actions_are_not_consumed_and_clear_drops_the_selection() {
        let (mut app, _sink) = app_with_log();
        assert!(!app.handle_log_action("focus:log:nope"));
        assert!(!app.handle_log_action("app:quit"));
        app.handle_log_action("focus:log:select-start");
        assert!(app.selectable().selection().is_some());
        app.handle_log_action("focus:log:clear");
        assert_eq!(app.selectable().selection(), None);
    }

    #[test]
    fn log_actions_flow_through_the_runtime_into_the_clipboard() {
        let (app, sink) = app_with_log();
        // Prove interception happens before screen dispatch: the runtime
        // starts on "splash", yet the focus:log:* actions are consumed.
        step_actions(
            app,
            &["focus:log:select-start", "focus:log:up", "focus:log:up", "focus:log:copy"],
        );
        assert_eq!(*sink.lock().expect("sink lock"), ["alpha\nbeta\ngamma"]);
    }

    #[test]
    fn campaign_actions_seed_the_log_surface() {
        let (mut app, _sink) = app_with_log();
        app.mirror_event(&Event::Action("focus:campaign:wep".to_string()));
        app.mirror_event(&Event::Action("focus:log:copy".to_string())); // not a campaign
        let lines = app.selectable().lines();
        assert_eq!(lines, ["alpha", "beta", "gamma", "campaign wep requested"]);
    }

    #[test]
    fn screen_errors_seed_the_log_surface() {
        let (mut app, _sink) = app_with_log();
        let error = crate::screen::ScreenError::failed("focus", "boom".to_string());
        app.mirror_error(&error);
        let lines = app.selectable().lines();
        let last = lines.last().expect("a seeded error row");
        assert!(last.starts_with("error: "), "row: {last}");
        assert!(last.contains("boom"), "row: {last}");
    }

    #[test]
    fn campaign_actions_reach_the_log_through_the_runtime() {
        let (app, _sink) = app_with_log();
        let (tx, rx) = event_channel(64);
        let mut runtime = AppRuntime::with_defaults(app, "splash", rx, Duration::from_secs(3600))
            .expect("runtime");
        tx.send(Event::Action("focus:campaign:pmkid".to_string())).expect("enqueue");
        let mut backend = HeadlessBackend::new();
        runtime.step(&mut backend).expect("step");
        let lines = runtime.handler().selectable().lines();
        assert!(lines.contains(&"campaign pmkid requested".to_string()), "lines: {lines:?}");
    }

    #[test]
    fn default_app_copies_through_the_headless_memory_clipboard() {
        let mut app = TuiApp::new();
        app.selectable_mut().write("solo");
        app.handle_log_action("focus:log:select-start");
        app.handle_log_action("focus:log:copy");
        let messages = toast_messages(&app);
        assert!(
            messages.iter().any(|m| m.contains("copied 1 log line(s)")),
            "toasts: {messages:?}"
        );
    }
}
