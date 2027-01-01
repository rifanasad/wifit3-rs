//! Termux/Android setup: Android grants USB access through the startup
//! `termux-usb` permission prompt; there is no privileged file step.

use wifit3_types::UsbDeviceIdentity;

use crate::setup::base::{CapabilityReport, Prompter, Setup, SetupResult};

/// No privileged step: the `termux-usb -r` permission dialog is the setup.
#[derive(Debug, Default)]
pub struct SetupTermux;

impl Setup for SetupTermux {
    fn install(
        &mut self,
        _id: &UsbDeviceIdentity,
        ui: &mut dyn Prompter,
    ) -> Option<UsbDeviceIdentity> {
        ui.error(
            "USB access",
            "Android grants USB access when an adapter is attached. Plug it in and accept \
             the permission dialog.\n\nThe Termux:API app must be installed (the termux-api \
             package alone is not enough).\n\nList attached devices with: wifit3 --list-usb",
        );
        None
    }

    fn uninstall(&mut self, _id: &UsbDeviceIdentity, _ui: &mut dyn Prompter) -> SetupResult {
        SetupResult::simple(true, "Android grants USB access per app; nothing to remove.")
    }

    fn capability(&self) -> CapabilityReport {
        CapabilityReport {
            supported: true,
            action: "termux-usb-permission",
            reason: "Android's own USB authorization service is the setup; no root/proot/Python",
        }
    }
}
