//! Windows PnP (cfgmgr32) enumeration: typed gap seam.
//!
//! Baseline `wifit3.device.windows_pnp.present_usb_ids()` walks the Windows device
//! tree so a supported card that is present but driverless still surfaces. The
//! cfgmgr32 FFI (`CM_Get_Device_ID_ListW`) is not ported in this phase, so the
//! seam reports the capability explicitly instead of silently returning empty.

/// Present USB `(vid, pid)` pairs per the Windows device tree.
///
/// Typed gap: returns empty everywhere; [`pnp_capability`] states why Windows
/// itself cannot enumerate PnP-only cards yet.
pub fn present_usb_ids() -> Vec<(u16, u16)> {
    Vec::new()
}

/// Windows PnP enumeration capability.
pub fn pnp_capability() -> crate::setup::base::CapabilityReport {
    let reason = if cfg!(target_os = "windows") {
        "cfgmgr32 CM_Get_Device_ID_ListW FFI is not ported; WinUSB/PnP lifecycle deferred to the Phase 13 packaging lane"
    } else {
        "PnP enumeration is Windows-only; not applicable on this platform"
    };
    crate::setup::base::CapabilityReport {
        supported: false,
        action: "windows-pnp-enumeration",
        reason,
    }
}
