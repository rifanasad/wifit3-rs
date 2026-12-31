//! macOS device setup: no privileged step. macOS ships no driver for wifit3's
//! RTL/MT/RT/AR chips, so userland claims them directly.

use wifit3_types::UsbDeviceIdentity;

use crate::setup::base::{CapabilityReport, Prompter, Setup, SetupResult};

const NOOP_MSG: &str = "macOS needs no driver setup. Retrying the connection…";
const UNINSTALL_MSG: &str =
    "Nothing is installed on macOS: no driver binding or access rules to remove.";

/// No-op macOS setup: install returns the device for one connect retry.
#[derive(Debug, Default)]
pub struct SetupMacOS;

impl Setup for SetupMacOS {
    fn install(
        &mut self,
        id: &UsbDeviceIdentity,
        ui: &mut dyn Prompter,
    ) -> Option<UsbDeviceIdentity> {
        ui.status(NOOP_MSG);
        Some(id.clone())
    }

    fn uninstall(&mut self, _id: &UsbDeviceIdentity, _ui: &mut dyn Prompter) -> SetupResult {
        SetupResult::simple(true, UNINSTALL_MSG)
    }

    fn capability(&self) -> CapabilityReport {
        CapabilityReport {
            supported: false,
            action: "privileged-device-setup",
            reason: "macOS needs no driver setup: no kernel driver binds these cards",
        }
    }
}
