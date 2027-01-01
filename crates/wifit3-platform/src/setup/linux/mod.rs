//! Linux "hand wifit3 this chipset" setup: the Zadig/WinUSB analog.
//!
//! A udev permission rule alone does not stop the kernel binding its driver, so
//! Linux mirrors the Windows model: the user opts in to give wifit3 complete
//! control of one chipset, which writes a per-chipset pair of files (udev access
//! rule + modprobe blacklist). Uninstall deletes both; the card returns to its
//! normal Wi-Fi driver on the next replug.

pub mod cmd;
pub mod discover;
pub mod elevate;
pub mod install;
pub mod remove;
pub mod rules;
pub mod uninstall;

use std::ffi::CStr;

use wifit3_types::UsbDeviceIdentity;

use crate::setup::base::{CapabilityReport, Prompter, Setup, SetupResult};
use crate::setup::linux::discover::kernel_driver_bound;
use crate::setup::linux::remove::remove_rule;
use crate::setup::linux::uninstall::plan_uninstall;
use crate::setup::target::{SetupTarget, target_for_vidpid};

/// Linux-only operation attempted elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupError {
    NotLinux,
}

/// The admin group of this user (sudo, wheel), or None outside them.
pub fn access_group() -> Option<String> {
    let mut count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count < 0 {
        count = 0;
    }
    let mut buffer: Vec<libc::gid_t> = vec![0; count as usize];
    let written = unsafe { libc::getgroups(buffer.len() as i32, buffer.as_mut_ptr()) };
    let mut mine: Vec<libc::gid_t> = vec![unsafe { libc::getgid() }];
    if written > 0 {
        mine.extend_from_slice(&buffer[..written as usize]);
    }
    for name in ["sudo", "wheel"] {
        let text = format!("{name}\0");
        let cname = match CStr::from_bytes_with_nul(text.as_bytes()) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let entry = unsafe { libc::getgrnam(cname.as_ptr()) };
        if entry.is_null() {
            continue;
        }
        // SAFETY: getgrnam returned a valid group entry for the duration of the read.
        let gid = unsafe { (*entry).gr_gid };
        if mine.contains(&gid) {
            return Some(name.to_string());
        }
    }
    None
}

/// The current user's login name.
pub fn current_user() -> String {
    let entry = unsafe { libc::getpwuid(libc::getuid()) };
    if entry.is_null() {
        return "user".to_string();
    }
    // SAFETY: getpwuid returned a valid passwd entry for the duration of the read.
    let name = unsafe { CStr::from_ptr((*entry).pw_name) };
    name.to_string_lossy().to_string()
}

/// Linux device setup: a udev access rule + a modprobe blacklist for the card's
/// chipset, written under one elevation prompt.
pub struct SetupLinux {
    platform_os: String,
    seam: Box<dyn crate::setup::linux::elevate::ExecSeam>,
}

impl Default for SetupLinux {
    fn default() -> Self {
        Self::new()
    }
}

impl SetupLinux {
    pub fn new() -> Self {
        Self {
            platform_os: std::env::consts::OS.to_string(),
            seam: Box::new(crate::setup::linux::elevate::RealExec),
        }
    }

    #[cfg(test)]
    pub fn with_seam(seam: Box<dyn crate::setup::linux::elevate::ExecSeam>) -> Self {
        Self { platform_os: "linux".to_string(), seam }
    }
}

impl Setup for SetupLinux {
    fn requires_setup(&self, id: &UsbDeviceIdentity) -> bool {
        kernel_driver_bound(&[(id.vid.get(), id.pid.get())])
    }

    fn install(
        &mut self,
        device_id: &UsbDeviceIdentity,
        ui: &mut dyn Prompter,
    ) -> Option<UsbDeviceIdentity> {
        let target = target_for_vidpid(device_id.vid.get(), device_id.pid.get());
        let Some(target) = target else {
            ui.error("Device setup", "This card isn't a supported chipset for setup.");
            return None;
        };
        let chip = device_id.chipset.clone();
        let confirmed = ui.ask_confirm(
            &format!("Wifit3 needs complete control of your wireless card ({chip})"),
            "One-time sudo setup for this card",
            "Install rule + blocklist",
        );
        if !confirmed {
            return None;
        }
        ui.status(&format!("Installing udev rule + blocklist for {chip}…"));
        let result = run_install(&target, device_id, self.seam.as_ref(), ui, &self.platform_os);
        match result {
            Ok(result) => {
                if !result.ok {
                    if !result.cancelled {
                        ui.error("Couldn't install the device rules", &result.message);
                    }
                    return None;
                }
            }
            Err(_) => {
                ui.error("Couldn't install the device rules", "linux-only operation");
                return None;
            }
        }
        let mut current = device_id.clone();
        if target.replug_after_modprobe {
            match ui.wait_replug(device_id) {
                Some(replugged) => current = replugged,
                None => {
                    ui.status(&format!("Rules installed for {chip}. Replug, then press START."));
                    return None;
                }
            }
        }
        ui.status("Applying device access…");
        if !self.wait_for_access(&current, true) {
            ui.error(
                "Device access didn't take effect",
                &format!(
                    "The udev rule + blocklist are installed, but {} hasn't picked up access yet. Unplug and replug the card, then press START.",
                    current.description()
                ),
            );
            return None;
        }
        Some(current)
    }

    fn uninstall(&mut self, device_id: &UsbDeviceIdentity, ui: &mut dyn Prompter) -> SetupResult {
        let target = target_for_vidpid(device_id.vid.get(), device_id.pid.get());
        let name = device_id.chipset.clone();
        let Some(target) = target else {
            return SetupResult::simple(false, "This card isn't a supported chipset.");
        };
        let plan = plan_uninstall(&target);
        if !plan.removable() {
            return SetupResult::simple(true, format!("No wifit3 rules installed for {name}."));
        }
        let choice =
            ui.ask_choice(&format!("Uninstall wifit3 rules for {name}"), &["narrow", "wide"]);
        let Some(choice) = choice else {
            return SetupResult {
                ok: false,
                cancelled: true,
                message: "Uninstall cancelled.".to_string(),
                detail: None,
                wdi_code: None,
            };
        };
        ui.status(&format!("Removing wifit3 rules for {}…", device_id.description()));
        let also: Vec<String> = if choice == 1 {
            plan.siblings.iter().map(|s| s.key.clone()).collect()
        } else {
            Vec::new()
        };
        let result =
            run_remove(&target, device_id, &also, self.seam.as_ref(), ui, &self.platform_os);
        let result = match result {
            Ok(result) => result,
            Err(_) => {
                return SetupResult::simple(false, "linux-only operation");
            }
        };
        if !result.ok {
            return result;
        }
        ui.status("Revoking device access…");
        if !self.wait_for_access(device_id, false) {
            return SetupResult {
                ok: true,
                cancelled: false,
                detail: result.detail.clone(),
                message: "Rules removed. Replug the card to fully revoke access.".to_string(),
                wdi_code: None,
            };
        }
        SetupResult {
            ok: true,
            cancelled: false,
            message: result.message.clone(),
            detail: result.detail.clone(),
            wdi_code: None,
        }
    }

    fn capability(&self) -> CapabilityReport {
        CapabilityReport {
            supported: true,
            action: "udev-rule-and-modprobe-blacklist",
            reason: "per-chipset pair under one pkexec/sudo prompt; reversible via uninstall",
        }
    }
}

impl SetupLinux {
    fn wait_for_access(&self, device_id: &UsbDeviceIdentity, writable: bool) -> bool {
        if unsafe { libc::geteuid() == 0 } {
            return true;
        }
        let Some(node) = usb_node(device_id) else {
            return false;
        };
        let cnode = match std::ffi::CString::new(node.as_bytes()) {
            Ok(c) => c,
            Err(_) => return false,
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let access = unsafe { libc::access(cnode.as_ptr(), 2) };
            if (access == 0) == writable {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}

fn run_install(
    target: &SetupTarget,
    device_id: &UsbDeviceIdentity,
    seam: &dyn crate::setup::linux::elevate::ExecSeam,
    ui: &mut dyn Prompter,
    platform: &str,
) -> Result<SetupResult, SetupError> {
    let node = usb_node(device_id);
    let mut terminal = make_terminal(ui);
    crate::setup::linux::install::install_rule(
        target,
        seam,
        terminal.as_mut(),
        node.as_deref(),
        platform,
    )
}

fn run_remove(
    target: &SetupTarget,
    device_id: &UsbDeviceIdentity,
    also: &[String],
    seam: &dyn crate::setup::linux::elevate::ExecSeam,
    ui: &mut dyn Prompter,
    platform: &str,
) -> Result<SetupResult, SetupError> {
    let node = usb_node(device_id);
    let mut terminal = make_terminal(ui);
    remove_rule(target, seam, terminal.as_mut(), node.as_deref(), also, platform)
}

fn usb_node(device_id: &UsbDeviceIdentity) -> Option<String> {
    let backend = crate::device::backend::platform_backend().unwrap_or_else(|_| {
        Box::new(crate::device::backend::StubBackend) as Box<dyn crate::device::backend::UsbBackend>
    });
    crate::device::manager::linux_node_path(
        backend.as_ref(),
        device_id.vid.get(),
        device_id.pid.get(),
        device_id.bus.map(|b| b as u8),
        device_id.address.map(|a| a as u8),
    )
}

fn make_terminal(ui: &mut dyn Prompter) -> Box<crate::setup::linux::elevate::RunTerm<'_>> {
    Box::new(move |run| ui.run_with_terminal(run))
}

#[cfg(test)]
mod tests;
