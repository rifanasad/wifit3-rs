//! Headless Splash screen controller (device list, selection, setup actions).

use std::collections::BTreeSet;

use crate::ctx::Ctx;
use crate::events::{Event, Key, Navigation};
use crate::runtime::ControlFlow;
use crate::screen::{Screen, ScreenError, ScreenSnapshot};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceState {
    Ready,
    NeedsSetup,
    Busy,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRow {
    pub name: String,
    pub state: DeviceState,
}

impl DeviceRow {
    pub fn new(name: impl Into<String>, state: DeviceState) -> Self {
        Self { name: name.into(), state }
    }

    pub fn status(&self) -> String {
        match &self.state {
            DeviceState::Ready => "ready".to_string(),
            DeviceState::NeedsSetup => "needs setup".to_string(),
            DeviceState::Busy => "busy".to_string(),
            DeviceState::Error(message) => format!("error: {message}"),
        }
    }
}

const BINDINGS: &[(Key, &str)] = &[
    (Key::Up, "splash:prev"),
    (Key::Down, "splash:next"),
    (Key::Char(' '), "splash:toggle"),
    (Key::Enter, "splash:start"),
    (Key::Char('u'), "splash:uninstall"),
    (Key::Char('r'), "splash:replug"),
];

#[derive(Debug, Clone, Default)]
pub struct SplashScreen {
    devices: Vec<DeviceRow>,
    selected: usize,
    multi_selected: BTreeSet<usize>,
    busy: bool,
    status: String,
}

impl SplashScreen {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_devices(&mut self, devices: Vec<DeviceRow>) {
        self.devices = devices;
        self.selected = 0;
        self.multi_selected.clear();
        self.busy = false;
        self.status.clear();
    }

    pub fn add_device(&mut self, name: impl Into<String>, state: DeviceState) {
        self.devices.push(DeviceRow::new(name, state));
    }

    pub fn devices(&self) -> &[DeviceRow] {
        &self.devices
    }

    pub fn selected_index(&self) -> usize {
        self.selected
    }

    pub fn selected_device(&self) -> Option<&DeviceRow> {
        self.devices.get(self.selected)
    }

    pub fn multi_selected(&self) -> &BTreeSet<usize> {
        &self.multi_selected
    }

    pub fn is_busy(&self) -> bool {
        self.busy
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    fn clamp_selection(&mut self) {
        if self.devices.is_empty() {
            self.selected = 0;
        } else if self.selected >= self.devices.len() {
            self.selected = self.devices.len() - 1;
        }
    }

    fn start(&mut self, ctx: &mut Ctx<'_>) -> Result<ControlFlow, ScreenError> {
        if self.busy {
            self.status = "busy: wait for the current operation".to_string();
            return Ok(ControlFlow::Continue);
        }
        let Some(device) = self.devices.get(self.selected).cloned() else {
            self.status = "no devices found".to_string();
            return Ok(ControlFlow::Continue);
        };
        match device.state {
            DeviceState::Ready => {
                self.status = format!("starting scanner on {}", device.name);
                ctx.navigate(Navigation::Push("scanner"))
                    .map_err(|error| ScreenError::failed(self.id(), error.to_string()))?;
            }
            DeviceState::NeedsSetup => {
                self.status = format!("setup required: {}", device.name);
            }
            DeviceState::Busy => {
                self.status = format!("device busy: {}", device.name);
            }
            DeviceState::Error(message) => {
                self.status = format!("device error: {message}");
            }
        }
        Ok(ControlFlow::Continue)
    }

    fn uninstall(&mut self) {
        if self.busy {
            self.status = "busy: wait for the current operation".to_string();
            return;
        }
        let Some(device) = self.devices.get_mut(self.selected) else {
            self.status = "no devices found".to_string();
            return;
        };
        self.busy = true;
        self.status = format!("uninstalling {}", device.name);
        device.state = DeviceState::Busy;
    }

    fn replug(&mut self) {
        let Some(device) = self.devices.get_mut(self.selected) else {
            self.status = "no devices found".to_string();
            return;
        };
        self.busy = false;
        if device.state == DeviceState::Busy {
            device.state = DeviceState::Ready;
        }
        self.status = format!("replugged {}", device.name);
    }
}

impl Screen for SplashScreen {
    fn id(&self) -> &'static str {
        "splash"
    }

    fn bindings(&self) -> &'static [(Key, &'static str)] {
        BINDINGS
    }

    fn handle(&mut self, ctx: &mut Ctx<'_>, event: Event) -> Result<ControlFlow, ScreenError> {
        let Event::Action(action) = event else {
            return Ok(ControlFlow::Continue);
        };
        match action.as_str() {
            "splash:prev" if !self.busy => {
                self.clamp_selection();
                self.selected = self.selected.saturating_sub(1);
            }
            "splash:next" if !self.busy => {
                self.clamp_selection();
                if self.selected + 1 < self.devices.len() {
                    self.selected += 1;
                }
            }
            "splash:toggle" if !self.busy && !self.devices.is_empty() => {
                if !self.multi_selected.remove(&self.selected) {
                    self.multi_selected.insert(self.selected);
                }
            }
            "splash:start" => return self.start(ctx),
            "splash:uninstall" => self.uninstall(),
            "splash:replug" => self.replug(),
            _ => {}
        }
        Ok(ControlFlow::Continue)
    }

    fn snapshot(&self) -> ScreenSnapshot {
        let mut snapshot = ScreenSnapshot::new(self.id(), "Splash / devices");
        snapshot = snapshot.with_line(format!(
            "busy={} selected={} status={}",
            self.busy, self.selected, self.status
        ));
        for (index, device) in self.devices.iter().enumerate() {
            let cursor = if index == self.selected { ">" } else { " " };
            let mark = if self.multi_selected.contains(&index) { "*" } else { " " };
            snapshot =
                snapshot.with_line(format!("{cursor}{mark} {} [{}]", device.name, device.status()));
        }
        snapshot
    }
}
