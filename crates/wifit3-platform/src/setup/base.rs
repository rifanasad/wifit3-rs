//! The device-setup contract: one privileged, OS-specific strategy behind a trait.
//!
//! Mirrors the baseline `wifit3.setup.base`: bringing a card to a driveable state
//! can need a privileged step the kernel/OS won't do (WinUSB binding on Windows,
//! a udev rule + modprobe blacklist on Linux). `Setup` is that step; the
//! bring-up engine calls [`setup_for_platform`] once and never branches on the OS
//! again. Every user interaction goes through the injected [`Prompter`], so a
//! `Setup` is testable with no UI and no hardware.

use wifit3_types::UsbDeviceIdentity;

/// Outcome of a privileged setup/teardown action, for the caller to report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupResult {
    pub ok: bool,
    pub message: String,
    pub cancelled: bool,
    pub detail: Option<String>,
    pub wdi_code: Option<i32>,
}

impl SetupResult {
    pub fn simple(ok: bool, message: impl Into<String>) -> Self {
        Self { ok, message: message.into(), cancelled: false, detail: None, wdi_code: None }
    }
}

/// What a `Setup` needs from the UI; each implementation is a dumb adapter.
pub trait Prompter: Send {
    fn ask_confirm(&mut self, title: &str, body: &str, accept: &str) -> bool;
    fn ask_choice(&mut self, title: &str, options: &[&str]) -> Option<usize>;
    fn wait_replug(&mut self, id: &UsbDeviceIdentity) -> Option<UsbDeviceIdentity>;
    fn status(&mut self, message: &str);
    fn error(&mut self, title: &str, body: &str);
    fn run_with_terminal(&mut self, run: Box<dyn FnOnce() -> i32 + '_>) -> Option<i32>;
    fn begin_assistant(&mut self) {}
    fn end_assistant(&mut self, _ok: bool) {}
}

/// Per-OS capability report: supported actions and why not when unsupported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityReport {
    pub supported: bool,
    pub action: &'static str,
    pub reason: &'static str,
}

/// The privileged, OS-specific step that makes a card openable from userland.
pub trait Setup: Send {
    fn requires_setup(&self, id: &UsbDeviceIdentity) -> bool {
        let _ = id;
        false
    }

    /// Make `device_id` openable; returns the card to connect to (re-addressed
    /// after a replug), or None on decline or failure.
    fn install(
        &mut self,
        id: &UsbDeviceIdentity,
        ui: &mut dyn Prompter,
    ) -> Option<UsbDeviceIdentity>;

    /// Reverse a prior install; returns a result for the caller to report.
    fn uninstall(&mut self, id: &UsbDeviceIdentity, ui: &mut dyn Prompter) -> SetupResult;

    /// What this OS can actually do; unsupported operations stay explicit.
    fn capability(&self) -> CapabilityReport;
}

/// No privileged setup exists on this OS: nothing to install, nothing to reverse.
#[derive(Debug, Default)]
pub struct NoSetup;

impl Setup for NoSetup {
    fn install(
        &mut self,
        _id: &UsbDeviceIdentity,
        _ui: &mut dyn Prompter,
    ) -> Option<UsbDeviceIdentity> {
        None
    }

    fn uninstall(&mut self, _id: &UsbDeviceIdentity, _ui: &mut dyn Prompter) -> SetupResult {
        SetupResult::simple(true, "No device setup is needed on this platform.")
    }

    fn capability(&self) -> CapabilityReport {
        CapabilityReport {
            supported: false,
            action: "device-setup",
            reason: "no privileged setup exists on this OS",
        }
    }
}

/// The Setup for the current OS; Termux is handled first.
pub fn setup_for_platform() -> Box<dyn Setup> {
    if crate::is_termux() {
        return Box::new(crate::setup::termux::SetupTermux);
    }
    #[cfg(target_os = "windows")]
    {
        return Box::new(crate::setup::windows::SetupWindows);
    }
    #[cfg(target_os = "linux")]
    {
        return Box::new(crate::setup::linux::SetupLinux::new());
    }
    #[cfg(target_os = "macos")]
    {
        return Box::new(crate::setup::macos::SetupMacOS);
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Box::new(NoSetup)
    }
}
