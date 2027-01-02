//! Per-screen body content (plan §11.2 increments 5+7): [`TuiApp`] as the
//! render lane's [`ContentSource`] over its own screen models, plus
//! [`SharedApp`] — one `Arc<Mutex<TuiApp>>` shared by the runtime handler
//! and the terminal backend. `handle` (dispatch phase) and `content_for`
//! (present phase) are separate runtime steps and never nest, so the mutex
//! is never re-entered.
//!
//! Typed difference: the baseline app's signal wiring stays out (render/OS
//! lanes); the bodies are plain data lines. The log-widgets surface (increment
//! 8) renders selection markers as plain text — colorless per ADR-0003.

use std::sync::{Arc, Mutex, MutexGuard};

use crate::app::TuiApp;
use crate::ctx::{Ctx, ViewState};
use crate::events::Event;
use crate::render::content::{ContentSource, ScreenContent};
use crate::render::splash::NAME_WIDTH;
use crate::runtime::ControlFlow;
use crate::screen::ScreenError;
use crate::screens::{format_encryption, short_sta};

/// Upper bound on scanner body lines per frame (the terminal area clips
/// anyway; the bound keeps content_for cheap on huge tables).
const SCANNER_LINE_LIMIT: usize = 64;

impl ContentSource for TuiApp {
    fn content_for(&self, view: &ViewState) -> ScreenContent {
        let lines = match view.screen {
            "splash" => self.splash_lines(),
            "scanner" => self.scanner_lines(),
            "focus" => self.focus_lines(),
            "clients" => self.clients_lines(),
            "vault" => self.vault_lines(),
            "log-widgets" => self.selectable.render(),
            "theme-widgets" => self.theme_widget_lines(),
            _ => Vec::new(),
        };
        ScreenContent { lines }
    }
}

impl TuiApp {
    /// Splash body: one `name` + status line per device, matching the
    /// widget-side row width (`render::splash::NAME_WIDTH`).
    fn splash_lines(&self) -> Vec<String> {
        self.splash
            .devices()
            .iter()
            .map(|device| {
                format!("{:<NAME_WIDTH$} {}", device.name, device.status(), NAME_WIDTH = NAME_WIDTH)
            })
            .collect()
    }

    /// Scanner body: one line per visible AP — short BSSID, SSID (or
    /// `<hidden>`), channel, signal and the scanner-form ENCRYPT cell.
    fn scanner_lines(&self) -> Vec<String> {
        self.scanner
            .visible()
            .iter()
            .take(SCANNER_LINE_LIMIT)
            .map(|ap| {
                let ssid = ap
                    .ssid_displayable
                    .as_deref()
                    .filter(|ssid| !ssid.is_empty())
                    .unwrap_or("<hidden>");
                format!(
                    "{} {:<NAME_WIDTH$} ch{:>2} {}dBm {}",
                    short_sta(&ap.bssid.to_string()),
                    ssid,
                    ap.channel.get(),
                    ap.signal(),
                    format_encryption(ap, false),
                    NAME_WIDTH = NAME_WIDTH
                )
            })
            .collect()
    }

    /// Focus body: the router summary, the target and the status lines —
    /// each skipped while the model carries nothing yet.
    fn focus_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let state = &self.focus.workspace().router.state;
        if !state.bssid.is_empty() || !state.essid.is_empty() {
            lines.push(format!(
                "router: {} ({}) ch{} {}dBm",
                state.essid, state.bssid, state.channel, state.power_dbm
            ));
        }
        if let Some(target) = self.focus.target() {
            let ssid = target
                .ssid_displayable
                .as_deref()
                .filter(|ssid| !ssid.is_empty())
                .unwrap_or("<hidden>");
            lines.push(format!("target: {} {}", short_sta(&target.bssid.to_string()), ssid));
        }
        let status = self.focus.status();
        if !status.is_empty() {
            lines.push(format!("status: {status}"));
        }
        // Increment 9: the selectable log surface and the latest toast render
        // in the focus body, so v/k/j/y selection and copy feedback are
        // visible on the screen whose keys drive them.
        if !self.selectable.is_empty() {
            lines.push("log (v/k/j select · y copy):".to_string());
            lines.extend(self.selectable.render());
        }
        if let Some(toast) = self.toasts.items().last() {
            lines.push(format!("toast: {}", toast.message));
        }
        lines
    }

    /// Clients body: one line per client — MAC, power and packet counts as
    /// the model pre-formats them (`ClientRow::power_text`/`packets_text`).
    fn clients_lines(&self) -> Vec<String> {
        self.clients
            .rows()
            .iter()
            .map(|row| format!("{}  {}  {}", row.mac, row.power_text, row.packets_text))
            .collect()
    }

    /// Vault body: the tab header with capture count (and active filter),
    /// one line per visible SSID group, then the status line when set.
    fn vault_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let filter = self.vault.filter_text();
        let filter_suffix =
            if filter.is_empty() { String::new() } else { format!(" · filter: {filter}") };
        lines.push(format!(
            "vault: {} · {} captures{filter_suffix}",
            self.vault.tab().label(),
            self.vault.captures().len()
        ));
        for group in self.vault.visible_groups() {
            let ssid = if group.ssid.is_empty() {
                short_sta(&group.bssid.to_string())
            } else {
                group.ssid
            };
            lines.push(format!("{ssid} ({})", group.captures.len()));
        }
        let status = self.vault.status();
        if !status.is_empty() {
            lines.push(format!("status: {status}"));
        }
        lines
    }

    /// Theme-widgets body: the WiFFy assistant's current playback frame
    /// (increment 10) — a state header plus the colorless plain-text render.
    fn theme_widget_lines(&self) -> Vec<String> {
        let mut lines = vec![format!("wiffy ({}):", self.wiffy.state().label())];
        lines.extend(self.wiffy.render());
        lines
    }
}

/// One app shared by the runtime handler and the render lane's content
/// source: clone the handle, hand one copy to `AppRuntime` and one to
/// `TerminalBackend::with_content`.
#[derive(Clone, Default)]
pub struct SharedApp(Arc<Mutex<TuiApp>>);

impl SharedApp {
    pub fn new() -> Self {
        Self::default()
    }

    /// Lock the app; a poisoned lock means a bug elsewhere (panic by design).
    pub fn lock(&self) -> MutexGuard<'_, TuiApp> {
        self.0.lock().expect("TuiApp mutex poisoned")
    }
}

impl crate::runtime::EventHandler for SharedApp {
    fn handle(&mut self, ctx: &mut Ctx<'_>, event: Event) -> ControlFlow {
        self.lock().handle(ctx, event)
    }

    fn on_screen_mount(
        &mut self,
        ctx: &mut Ctx<'_>,
        screen: &'static str,
    ) -> Result<(), ScreenError> {
        self.lock().on_screen_mount(ctx, screen)
    }

    fn on_screen_unmount(
        &mut self,
        ctx: &mut Ctx<'_>,
        screen: &'static str,
    ) -> Result<(), ScreenError> {
        self.lock().on_screen_unmount(ctx, screen)
    }
}

impl ContentSource for SharedApp {
    fn content_for(&self, view: &ViewState) -> ScreenContent {
        self.lock().content_for(view)
    }
}

#[cfg(test)]
mod tests;
