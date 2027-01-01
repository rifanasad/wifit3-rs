//! DeviceManager: bring-up orchestration with injectable seams and rollback.
//!
//! Mirrors the baseline `wifit3.device.manager.DeviceManager`: owns bring-up +
//! setup (connect, attach, permissions). The USB backend, family probe, privileged
//! setup and card connector all stay behind traits so fault-injection tests run
//! without hardware; driver construction itself is a typed gap until Phases 4-6
//! port the chipset drivers, and every failure path rolls the partial claim back.

use wifit3_types::UsbDeviceIdentity;

use crate::device::backend::UsbBackend;
use crate::device::eject::{EjectSeam, ZeroCdEjector};
use crate::device::family::DeviceProbe;

/// Terminal outcome of a bring-up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Ready,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BringupResult {
    pub status: Status,
    pub message: String,
}

impl BringupResult {
    pub fn ready() -> Self {
        Self { status: Status::Ready, message: String::new() }
    }
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self { status: Status::Cancelled, message: message.into() }
    }
    pub fn failed(message: impl Into<String>) -> Self {
        Self { status: Status::Failed, message: message.into() }
    }
}

/// A bring-up fault with its stage, mirroring baseline `BringUpError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BringUpError {
    pub stage: &'static str,
    pub detail: String,
}

impl BringUpError {
    pub fn new(stage: &'static str, detail: impl Into<String>) -> Self {
        Self { stage, detail: detail.into() }
    }
}

impl std::fmt::Display for BringUpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.detail.is_empty() {
            write!(f, "{} failed", self.stage)
        } else {
            write!(f, "{} failed: {}", self.stage, self.detail)
        }
    }
}

/// Privileged setup seam (the splash's Install / ✕ buttons).
pub trait SetupSeam: Send {
    fn requires_setup(&self, id: &UsbDeviceIdentity) -> bool;
    fn install(&mut self, id: &UsbDeviceIdentity, ui: &mut dyn UiSeam)
    -> Option<UsbDeviceIdentity>;
    fn uninstall(&mut self, id: &UsbDeviceIdentity, ui: &mut dyn UiSeam) -> SetupOutcome;
}

/// Outcome of a privileged setup/teardown action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupOutcome {
    pub ok: bool,
    pub message: String,
    pub cancelled: bool,
    pub detail: Option<String>,
}

/// What setup needs from the UI (sync subset of the baseline Prompter).
pub trait UiSeam: Send {
    fn status(&mut self, message: &str);
    fn error(&mut self, title: &str, body: &str);
    fn wait_replug(&mut self, id: &UsbDeviceIdentity) -> Option<UsbDeviceIdentity>;
    fn run_with_terminal(&mut self, run: Box<dyn FnOnce() -> i32 + '_>) -> Option<i32>;
    fn confirm(&mut self, title: &str, body: &str, accept: &str) -> bool;
    fn choose(&mut self, title: &str, options: &[&str]) -> Option<usize>;
}

/// Card connector seam: bring one card up and attach it to the array.
pub trait CardConnector: Send {
    fn connect_attach(&mut self, id: &UsbDeviceIdentity, name: &str) -> Result<(), ConnectFault>;
    fn close_partial(&mut self, id: &UsbDeviceIdentity);
}

/// How a connect+attach step failed; permissions faults fall through to setup.
#[derive(Debug)]
pub enum ConnectFault {
    BringUp(BringUpError),
    Usb(std::io::Error),
    Permissions { stage: &'static str, detail: String },
}

/// Typed gap: chipset drivers are not ported yet, so no card can connect.
#[derive(Debug, Default)]
pub struct DriverGapConnector;

impl CardConnector for DriverGapConnector {
    fn connect_attach(&mut self, id: &UsbDeviceIdentity, name: &str) -> Result<(), ConnectFault> {
        let _ = (id, name);
        Err(ConnectFault::BringUp(BringUpError::new(
            "init",
            "chipset driver construction is not ported yet (Phases 4-6); bring-up is a typed gap",
        )))
    }

    fn close_partial(&mut self, id: &UsbDeviceIdentity) {
        let _ = id;
    }
}

/// DeviceManager owns bring-up over the injected seams.
pub struct DeviceManager {
    backend: Box<dyn UsbBackend>,
    probe: Box<dyn DeviceProbe>,
    setup: Box<dyn SetupSeam>,
    connector: Box<dyn CardConnector>,
    ejector: ZeroCdEjector,
    ui: Box<dyn UiSeam>,
    name_counter: usize,
}

impl DeviceManager {
    pub fn new(
        backend: Box<dyn UsbBackend>,
        probe: Box<dyn DeviceProbe>,
        setup: Box<dyn SetupSeam>,
        connector: Box<dyn CardConnector>,
        ui: Box<dyn UiSeam>,
        eject: Box<dyn EjectSeam>,
    ) -> Self {
        Self {
            backend,
            probe,
            setup,
            connector,
            ejector: ZeroCdEjector::new(eject),
            ui,
            name_counter: 0,
        }
    }

    pub fn devices(&self) -> Vec<UsbDeviceIdentity> {
        crate::device::manager::devices(self.backend.as_ref(), self.probe.as_ref())
    }

    pub fn device(&self, vid: u16, pid: u16) -> Option<UsbDeviceIdentity> {
        crate::device::manager::device(self.backend.as_ref(), self.probe.as_ref(), vid, pid)
    }

    pub fn status_hint(&self) -> Option<String> {
        self.backend.status_hint()
    }

    pub fn eject_zerocd_devices(&mut self) {
        if let Ok(raw) = crate::device::manager::raw_devices(self.backend.as_ref()) {
            self.ejector.eject_present(&raw);
        }
    }

    pub fn bringup(
        &mut self,
        device_id: &UsbDeviceIdentity,
        bail_at_permissions: bool,
    ) -> BringupResult {
        let mut current = device_id.clone();
        if self.setup.requires_setup(&current) {
            if bail_at_permissions {
                return BringupResult::failed(
                    "Installation required. START it from the main menu.",
                );
            }
            match self.setup.install(&current, self.ui.as_mut()) {
                Some(replugged) => current = replugged,
                None => return BringupResult::cancelled(""),
            }
        }
        match self.connect_and_attach(&current) {
            Ok(()) => BringupResult::ready(),
            Err(ConnectFault::Permissions { stage, detail }) => {
                if bail_at_permissions {
                    return BringupResult::failed(
                        "Installation required. START it from the main menu.",
                    );
                }
                self.fallthrough_setup(&mut current, stage, &detail)
            }
            Err(ConnectFault::BringUp(err)) => {
                BringupResult::failed(fault_message(device_id.chipset.as_str(), &err))
            }
            Err(ConnectFault::Usb(err)) => {
                BringupResult::failed(usb_fault_message(device_id.chipset.as_str(), &err))
            }
        }
    }

    fn fallthrough_setup(
        &mut self,
        current: &mut UsbDeviceIdentity,
        _stage: &str,
        _detail: &str,
    ) -> BringupResult {
        match self.setup.install(current, self.ui.as_mut()) {
            Some(replugged) => *current = replugged,
            None => return BringupResult::cancelled(""),
        }
        match self.connect_and_attach(current) {
            Ok(()) => BringupResult::ready(),
            Err(ConnectFault::BringUp(err)) => {
                BringupResult::failed(fault_message(current.chipset.as_str(), &err))
            }
            Err(ConnectFault::Usb(err)) => {
                BringupResult::failed(usb_fault_message(current.chipset.as_str(), &err))
            }
            Err(ConnectFault::Permissions { stage, detail }) => {
                let fault = BringUpError::new(stage, detail);
                BringupResult::failed(fault_message(current.chipset.as_str(), &fault))
            }
        }
    }

    fn connect_and_attach(&mut self, device_id: &UsbDeviceIdentity) -> Result<(), ConnectFault> {
        let name = self.next_name();
        let outcome = self.connector.connect_attach(device_id, &name);
        if outcome.is_err() {
            // Roll the partial claim back so a following setup or retry is not
            // blocked by us holding it.
            self.connector.close_partial(device_id);
        }
        outcome
    }

    pub fn uninstall(&mut self, device_id: &UsbDeviceIdentity) -> SetupOutcome {
        self.setup.uninstall(device_id, self.ui.as_mut())
    }

    fn next_name(&mut self) -> String {
        let name = format!("wlan{}", self.name_counter);
        self.name_counter += 1;
        name
    }
}

impl crate::device::watch::DeviceScan for DeviceManager {
    fn eject_zerocd_devices(&mut self) {
        self.eject_zerocd_devices();
    }

    fn devices(&mut self) -> Result<Vec<UsbDeviceIdentity>, String> {
        Ok(crate::device::manager::devices(self.backend.as_ref(), self.probe.as_ref()))
    }
}

/// `"{chip}: {stage} failed"` plus the detail when present.
pub fn fault_message(chipset: &str, err: &BringUpError) -> String {
    let base = format!("{chipset}: {} failed", err.stage);
    if err.detail.is_empty() { base } else { format!("{base}: {}", err.detail) }
}

/// USB bring-up fault text: a disconnected adapter and a dead dongle name remedies.
pub fn usb_fault_message(chipset: &str, err: &std::io::Error) -> String {
    if is_device_gone(err) {
        return format!("{chipset}: adapter disconnected during bring-up; replug it and try again");
    }
    let Some(code) = err.raw_os_error() else {
        return format!("{chipset}: USB I/O failed during bring-up: {err}");
    };
    if code == libc::EIO || code == libc::ENODEV {
        return format!("{chipset}: adapter disconnected during bring-up; replug it and try again");
    }
    if code == libc::ENOENT {
        return format!(
            "{chipset}: the dongle is present but not answering -- it enumerates without an \
             interface. Unplug it, wait a few seconds, and replug it."
        );
    }
    format!("{chipset}: USB I/O failed during bring-up: {err}")
}

fn is_device_gone(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(19)
}
