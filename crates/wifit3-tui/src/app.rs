//! Headless application shell wiring the Phase 11 screen controllers into the
//! runtime lifecycle hooks and event loop.

mod content;
mod log_actions;

pub use content::SharedApp;

use crate::clipboard::{MemoryClipboard, SharedClipboard};
use crate::ctx::Ctx;
use crate::events::{Event, Key};
use crate::runtime::{ControlFlow, EventHandler};
use crate::screen::{Screen, ScreenError, ScreenSnapshot};
use crate::screens::{
    ClientsList, DeviceRow, DeviceState, FocusScreen, ScannerScreen, SelectableLog, SplashScreen,
    VaultScreen,
};
use crate::widgets::{ToastLevel, ToastQueue, WiffyPlayer};

#[derive(Debug)]
pub struct TuiApp {
    splash: SplashScreen,
    scanner: ScannerScreen,
    focus: FocusScreen,
    vault: VaultScreen,
    clients: ClientsList,
    selectable: SelectableLog,
    clipboard: SharedClipboard,
    wiffy: WiffyPlayer,
    globals_bound: bool,
    device_channel: Option<u8>,
    last_error: Option<ScreenError>,
    toasts: ToastQueue,
}

impl Default for TuiApp {
    fn default() -> Self {
        Self::new()
    }
}

impl TuiApp {
    pub fn new() -> Self {
        Self {
            splash: SplashScreen::new(),
            scanner: ScannerScreen::new(),
            focus: FocusScreen::new(),
            vault: VaultScreen::new(),
            clients: ClientsList::new(&[]),
            selectable: SelectableLog::default(),
            clipboard: SharedClipboard::new(Box::new(MemoryClipboard::default())),
            wiffy: WiffyPlayer::new(),
            globals_bound: false,
            device_channel: None,
            last_error: None,
            toasts: ToastQueue::new(8),
        }
    }

    pub fn with_devices(devices: Vec<DeviceRow>) -> Self {
        let mut app = Self::new();
        app.splash.set_devices(devices);
        app
    }

    pub fn ready_device(name: impl Into<String>) -> Self {
        Self::with_devices(vec![DeviceRow::new(name, DeviceState::Ready)])
    }

    pub fn splash(&self) -> &SplashScreen {
        &self.splash
    }

    pub fn splash_mut(&mut self) -> &mut SplashScreen {
        &mut self.splash
    }

    pub fn scanner(&self) -> &ScannerScreen {
        &self.scanner
    }

    pub fn scanner_mut(&mut self) -> &mut ScannerScreen {
        &mut self.scanner
    }

    pub fn focus(&self) -> &FocusScreen {
        &self.focus
    }

    pub fn focus_mut(&mut self) -> &mut FocusScreen {
        &mut self.focus
    }

    pub fn vault(&self) -> &VaultScreen {
        &self.vault
    }

    pub fn vault_mut(&mut self) -> &mut VaultScreen {
        &mut self.vault
    }

    pub fn clients(&self) -> &ClientsList {
        &self.clients
    }

    pub fn clients_mut(&mut self) -> &mut ClientsList {
        &mut self.clients
    }

    pub fn toasts(&self) -> &ToastQueue {
        &self.toasts
    }

    pub fn notify(&mut self, level: ToastLevel, message: impl Into<String>) -> u64 {
        self.toasts.push(level, message, None)
    }

    pub fn last_error(&self) -> Option<&ScreenError> {
        self.last_error.as_ref()
    }

    pub fn take_error(&mut self) -> Option<ScreenError> {
        self.last_error.take()
    }

    /// Simulated radio channel for the Focus eligibility checks.
    pub fn set_device_channel(&mut self, channel: Option<u8>) {
        self.device_channel = channel;
        self.focus.set_device_channel(channel);
    }

    pub fn snapshot(&self, id: &str) -> Option<ScreenSnapshot> {
        match id {
            "splash" => Some(self.splash.snapshot()),
            "scanner" => Some(self.scanner.snapshot()),
            "focus" => Some(self.focus.snapshot()),
            "vault" => Some(self.vault.snapshot()),
            _ => None,
        }
    }

    fn sync_screens(&mut self) {
        let selected = self.scanner.selected_ap().cloned();
        let same = match (self.focus.target(), selected.as_ref()) {
            (Some(left), Some(right)) => left.bssid == right.bssid,
            (None, None) => true,
            _ => false,
        };
        if !same {
            let silenced = selected.as_ref().is_some_and(|ap| self.scanner.is_silenced(ap.bssid));
            self.focus.set_target(selected);
            self.focus.set_silenced(silenced);
        }
        self.focus.set_device_channel(self.device_channel);
        let target = self.focus.target().map(|ap| ap.bssid);
        let silenced = self.focus.is_silenced();
        if let Some(bssid) = target {
            self.scanner.set_silenced(bssid, silenced);
        }
    }

    fn mount_screen(&mut self, ctx: &mut Ctx<'_>, screen: &'static str) -> Result<(), ScreenError> {
        if !self.globals_bound {
            ctx.bind_key(Key::Char('q'), None, "app:quit")
                .map_err(|error| ScreenError::failed("app", format!("global q: {error}")))?;
            self.globals_bound = true;
        }
        match screen {
            "splash" => self.splash.mount(ctx),
            "scanner" => self.scanner.mount(ctx),
            "focus" => self.focus.mount(ctx),
            "vault" => self.vault.mount(ctx),
            other => Err(ScreenError::Unknown(other)),
        }
    }

    fn unmount_screen(
        &mut self,
        ctx: &mut Ctx<'_>,
        screen: &'static str,
    ) -> Result<(), ScreenError> {
        match screen {
            "splash" => self.splash.unmount(ctx),
            "scanner" => self.scanner.unmount(ctx),
            "focus" => self.focus.unmount(ctx),
            "vault" => self.vault.unmount(ctx),
            _ => Ok(()),
        }
    }
}

impl EventHandler for TuiApp {
    fn handle(&mut self, ctx: &mut Ctx<'_>, event: Event) -> ControlFlow {
        if let Event::Tick(tick) = &event {
            self.toasts.expire(tick.id);
            self.wiffy.advance();
        }
        if matches!(&event, Event::Action(action) if action == "app:quit") {
            return ControlFlow::Quit;
        }
        if let Event::Action(action) = &event {
            if self.handle_log_action(action) {
                return ControlFlow::Continue;
            }
        }
        self.mirror_event(&event);
        let current = ctx.screen_stack().last().copied().unwrap_or_default().to_string();
        let outcome = match current.as_str() {
            "splash" => self.splash.handle(ctx, event),
            "scanner" => self.scanner.handle(ctx, event),
            "focus" => self.focus.handle(ctx, event),
            "vault" => self.vault.handle(ctx, event),
            _ => return ControlFlow::Continue,
        };
        match outcome {
            Ok(flow) => {
                if flow == ControlFlow::Continue {
                    self.sync_screens();
                }
                flow
            }
            Err(error) => {
                self.mirror_error(&error);
                self.last_error = Some(error);
                ControlFlow::Continue
            }
        }
    }

    fn on_screen_mount(
        &mut self,
        ctx: &mut Ctx<'_>,
        screen: &'static str,
    ) -> Result<(), ScreenError> {
        self.mount_screen(ctx, screen)
    }

    fn on_screen_unmount(
        &mut self,
        ctx: &mut Ctx<'_>,
        screen: &'static str,
    ) -> Result<(), ScreenError> {
        self.unmount_screen(ctx, screen)
    }
}
