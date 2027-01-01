//! Windows WinUSB binding via the bundled wdi-simple.exe: typed gap seam.
//!
//! Baseline `wifit3.setup.windows` binds WinUSB through libwdi's wdi-simple.exe
//! elevated via ShellExecuteExW, then restores with pnputil. The WinUSB/PnP
//! lifecycle (SetupAPI/cfgmgr32 FFI, UAC elevation) is deferred to the Phase 13
//! packaging lane, so this seam reports the capability explicitly and never
//! invokes the bundled helper; its embedded asset path is only referenced.

use wifit3_types::UsbDeviceIdentity;

use crate::setup::base::{CapabilityReport, Prompter, Setup, SetupResult};

/// Why WinUSB setup is unavailable in this build.
pub const WINUSB_GAP: &str = "WinUSB binding needs the bundled wdi-simple.exe elevated through ShellExecuteExW plus SetupAPI/cfgmgr32 FFI; deferred to the Phase 13 packaging lane (no helper download at runtime)";

#[derive(Debug, Default)]
pub struct SetupWindows;

impl Setup for SetupWindows {
    fn requires_setup(&self, _id: &UsbDeviceIdentity) -> bool {
        cfg!(target_os = "windows")
    }

    fn install(
        &mut self,
        device_id: &UsbDeviceIdentity,
        ui: &mut dyn Prompter,
    ) -> Option<UsbDeviceIdentity> {
        ui.error(
            "WinUSB install unavailable",
            "This build cannot bind WinUSB yet. The bundled helper is referenced but never invoked; see the capability report.",
        );
        let _ = device_id;
        None
    }

    fn uninstall(&mut self, _id: &UsbDeviceIdentity, ui: &mut dyn Prompter) -> SetupResult {
        ui.status("WinUSB restore unavailable in this build");
        SetupResult {
            ok: false,
            cancelled: false,
            message: "WinUSB driver restore is not available in this build.".to_string(),
            detail: Some(helper_asset_reference()),
            wdi_code: None,
        }
    }

    fn capability(&self) -> CapabilityReport {
        CapabilityReport { supported: false, action: "winusb-bind-and-restore", reason: WINUSB_GAP }
    }
}

/// The bundled helper asset path, referenced but never invoked.
pub fn helper_asset_reference() -> String {
    match crate::windows_helper() {
        Some(asset) => format!("embedded helper asset {} (referenced, not invoked)", asset.id),
        None => "no embedded Windows helper on this platform".to_string(),
    }
}
