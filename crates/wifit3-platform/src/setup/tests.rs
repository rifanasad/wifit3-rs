//! Batch 10.3 typed-gap tests: capabilities report supported=false with reasons.

use crate::setup::base::{Prompter, Setup};

struct RecordingPrompter {
    errors: std::sync::Mutex<Vec<(String, String)>>,
    statuses: std::sync::Mutex<Vec<String>>,
}

impl RecordingPrompter {
    fn new() -> Self {
        Self {
            errors: std::sync::Mutex::new(Vec::new()),
            statuses: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl Prompter for RecordingPrompter {
    fn ask_confirm(&mut self, _title: &str, _body: &str, _accept: &str) -> bool {
        true
    }
    fn ask_choice(&mut self, _title: &str, _options: &[&str]) -> Option<usize> {
        Some(0)
    }
    fn wait_replug(
        &mut self,
        id: &wifit3_types::UsbDeviceIdentity,
    ) -> Option<wifit3_types::UsbDeviceIdentity> {
        Some(id.clone())
    }
    fn status(&mut self, message: &str) {
        self.statuses.lock().unwrap().push(message.to_string());
    }
    fn error(&mut self, title: &str, body: &str) {
        self.errors.lock().unwrap().push((title.to_string(), body.to_string()));
    }
    fn run_with_terminal(&mut self, run: Box<dyn FnOnce() -> i32 + '_>) -> Option<i32> {
        Some(run())
    }
}

#[cfg(target_os = "windows")]
#[test]
fn windows_setup_reports_typed_gap_with_reason() {
    let setup = crate::setup::windows::SetupWindows;
    let report = setup.capability();
    assert!(!report.supported);
    assert_eq!(report.action, "winusb-bind-and-restore");
    assert!(report.reason.contains("Phase 13"));
    let mut ui = RecordingPrompter::new();
    let device = wifit3_types::UsbDeviceIdentity::from_raw(0x0bda, 0x8812, "RTL8812AU");
    let installed = setup.install(&device, &mut ui);
    assert!(installed.is_none());
    let errors = ui.errors.lock().unwrap();
    assert!(!errors.is_empty());
    assert!(errors[0].0.contains("WinUSB"));
    let outcome = setup.uninstall(&device, &mut ui);
    assert!(!outcome.ok);
    assert!(!outcome.cancelled);
    assert!(outcome.detail.as_deref().unwrap_or("").contains("helper"));
}

#[test]
fn windows_pnp_capability_is_explicit() {
    let report = crate::device::windows_pnp::pnp_capability();
    assert!(!report.supported);
    assert!(!report.reason.is_empty());
}

#[test]
fn zerocd_eject_capability_is_explicit() {
    let report = crate::device::eject::eject_capability();
    assert!(!report.supported);
    assert!(!report.reason.is_empty());
}

#[test]
fn termux_setup_capability_is_supported_without_root() {
    let mut setup = crate::setup::termux::SetupTermux;
    let report = setup.capability();
    assert!(report.supported);
    assert!(report.reason.contains("no root/proot/Python"));
    let mut ui = RecordingPrompter::new();
    let device = wifit3_types::UsbDeviceIdentity::from_raw(0x0cf3, 0x9271, "AR9271");
    assert!(setup.install(&device, &mut ui).is_none());
    let outcome = setup.uninstall(&device, &mut ui);
    assert!(outcome.ok);
}

#[test]
fn linux_setup_capability_reports_the_pair() {
    let setup = crate::setup::linux::SetupLinux::new();
    let report = setup.capability();
    assert!(report.supported);
    assert!(report.action.contains("udev"));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_setup_capability_states_no_privileged_step() {
    let setup = crate::setup::macos::SetupMacOS;
    let report = setup.capability();
    assert!(!report.supported);
    assert!(report.reason.contains("macOS"));
}
