//! Shared-VID/PID family resolution behind an injectable probe seam.
//!
//! Mirrors the baseline `device/manager.py` `resolve_driver`: a family's resolver
//! is applied to the live device's probe outcome, error outcomes fall back to the
//! resolver default, and unshared slots resolve straight from the registry. The
//! probe itself (vendor control read, endpoint scan) needs an open descriptor, so
//! it stays behind [`DeviceProbe`]; tests inject scripted outcomes without
//! hardware.

use wifit3_drivers::{DriverId, FamilyProbe, ProbeOutcome, resolve_family};
use wifit3_types::UsbDeviceIdentity;
use wifit3_usb::UsbDeviceDescriptor;

use crate::device::registry::{claim_for_row, supported_identity};

/// One live-device probe outcome supplier.
pub trait DeviceProbe: Send {
    /// The 4-byte little-endian vendor control value, or None when the read failed.
    fn vendor_control_asic(&self, dev: &UsbDeviceDescriptor) -> Option<u32>;
    /// True when the active configuration has a bulk-IN endpoint 0x85, or None on error.
    fn active_config_has_bulk_in85(&self, dev: &UsbDeviceDescriptor) -> Option<bool>;
}

/// Resolved driver for the live device instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDriver {
    pub driver: DriverId,
    pub key: &'static str,
    pub identity: UsbDeviceIdentity,
}

/// The driver claiming `vid:pid` for the live device, or None.
pub fn resolve_driver(
    vid: u16,
    pid: u16,
    dev: &UsbDeviceDescriptor,
    probe: &dyn DeviceProbe,
) -> Option<ResolvedDriver> {
    let family = wifit3_drivers::family_resolver(vid, pid)?;
    let outcome = match family.probe {
        FamilyProbe::VendorControlAsicVersion => match probe.vendor_control_asic(dev) {
            Some(value) => ProbeOutcome::VendorControlValue(value),
            None => ProbeOutcome::Error,
        },
        FamilyProbe::EndpointScanBulkIn85 => match probe.active_config_has_bulk_in85(dev) {
            Some(present) => ProbeOutcome::BulkIn85(present),
            None => ProbeOutcome::Error,
        },
    };
    let driver = resolve_family(family, outcome);
    claim_for_driver(vid, pid, driver).or_else(|| default_claim(vid, pid))
}

/// The registry claim held by exactly `driver` for `vid:pid`.
fn claim_for_driver(vid: u16, pid: u16, driver: DriverId) -> Option<ResolvedDriver> {
    let row = wifit3_drivers::ids_for_usb(vid, pid).into_iter().find(|row| row.driver == driver)?;
    let claim = claim_for_row(row);
    Some(ResolvedDriver { driver: claim.driver, key: claim.key, identity: claim.identity })
}

/// The registry default claim (error outcomes keep the resolver's default chip).
fn default_claim(vid: u16, pid: u16) -> Option<ResolvedDriver> {
    let claim = supported_identity(vid, pid)?;
    Some(ResolvedDriver { driver: claim.driver, key: claim.key, identity: claim.identity.clone() })
}

/// Production probe over the usbfs node; compiled where usbfs exists.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Debug, Default)]
pub struct UsbfsDeviceProbe;

#[cfg(any(target_os = "linux", target_os = "android"))]
impl DeviceProbe for UsbfsDeviceProbe {
    fn vendor_control_asic(&self, dev: &UsbDeviceDescriptor) -> Option<u32> {
        let context = open_context(dev)?;
        let mut data = [0u8; 4];
        let Ok(_) = context.control_transfer(0xC0, 0x07, 0, 0x0000, &mut data, 300) else {
            return None;
        };
        Some(u32::from_le_bytes(data))
    }

    fn active_config_has_bulk_in85(&self, dev: &UsbDeviceDescriptor) -> Option<bool> {
        let context = open_context(dev)?;
        active_config_endpoints(&context).map(|endpoints| endpoints.contains(&0x85))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_context(dev: &UsbDeviceDescriptor) -> Option<wifit3_usb::UsbfsContext> {
    let node = format!("/dev/bus/usb/{:03}/{:03}", dev.bus, dev.address);
    let file = std::fs::OpenOptions::new().read(true).write(true).open(&node).ok()?;
    let owned: std::os::fd::OwnedFd = file.into();
    let granted = wifit3_usb::GrantedFd::from_owned(owned);
    wifit3_usb::UsbfsContext::new(&node, granted).ok()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn active_config_endpoints(context: &wifit3_usb::UsbfsContext) -> Option<Vec<u8>> {
    let mut value = [0u8; 1];
    let Ok(_) = context.control_transfer(0x80, 0x08, 0, 0, &mut value, 1_000) else {
        return None;
    };
    let active = value[0];
    let mut buffer = [0u8; 512];
    for index in 0..8u8 {
        let w_value = 0x0200u16 | u16::from(index);
        let Ok(n) = context.control_transfer(0x80, 0x06, w_value, 0, &mut buffer, 1_000) else {
            continue;
        };
        let Some(endpoints) = config_endpoints(&buffer[..n], active) else {
            continue;
        };
        if !endpoints.is_empty() {
            return Some(endpoints);
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn config_endpoints(bytes: &[u8], active: u8) -> Option<Vec<u8>> {
    if bytes.len() < 9 || bytes[0] < 9 {
        return None;
    }
    if bytes[5] != active {
        return None;
    }
    let mut endpoints = Vec::new();
    let mut pos = usize::from(bytes[0]);
    while pos + 2 <= bytes.len() {
        let length = usize::from(bytes[pos]);
        let kind = bytes[pos + 1];
        if length < 2 || pos + length > bytes.len() {
            break;
        }
        if kind == 5 && pos + 3 <= bytes.len() {
            endpoints.push(bytes[pos + 2]);
        }
        pos += length;
    }
    Some(endpoints)
}

/// Production probe selection.
pub fn production_probe() -> Box<dyn DeviceProbe> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        Box::new(UsbfsDeviceProbe)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        Box::new(UnavailableProbe)
    }
}

/// Hosts without usbfs: every probe errors, so families keep their default chip.
#[derive(Debug, Default)]
pub struct UnavailableProbe;

impl DeviceProbe for UnavailableProbe {
    fn vendor_control_asic(&self, _dev: &UsbDeviceDescriptor) -> Option<u32> {
        None
    }

    fn active_config_has_bulk_in85(&self, _dev: &UsbDeviceDescriptor) -> Option<bool> {
        None
    }
}
