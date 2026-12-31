//! Windows WinUSB binding (batch 10.3 typed-gap seam; stub while 10.2 lands).

use wifit3_types::UsbDeviceIdentity;

use crate::setup::base::{CapabilityReport, Prompter, Setup, SetupResult};

#[derive(Debug, Default)]
pub struct SetupWindows;

impl Setup for SetupWindows {
    fn install(
        &mut self,
        _id: &UsbDeviceIdentity,
        _ui: &mut dyn Prompter,
    ) -> Option<UsbDeviceIdentity> {
        None
    }
    fn uninstall(&mut self, _id: &UsbDeviceIdentity, _ui: &mut dyn Prompter) -> SetupResult {
        SetupResult::simple(false, "Windows WinUSB setup is not ported yet")
    }
    fn capability(&self) -> CapabilityReport {
        CapabilityReport { supported: false, action: "winusb-bind", reason: "not ported yet" }
    }
}
