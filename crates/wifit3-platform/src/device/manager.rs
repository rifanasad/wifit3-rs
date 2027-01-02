//! Stateless bus-scan queries over the injectable backend.
//!
//! Mirrors the baseline `wifit3.device.manager` module functions: `devices()`,
//! `device()`, `raw_devices()` and `linux_node_path()`. Family resolution tags the
//! resolved chip's catalog entry with the live `(bus, address)` so identical
//! siblings stay distinct instances; Windows PnP-only cards are a typed gap
//! (batch 10.3).

use std::sync::Mutex;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::{Arc, OnceLock};

use wifit3_types::{Result, UsbDeviceIdentity};
use wifit3_usb::UsbDeviceDescriptor;

use crate::device::backend::{UsbBackend, platform_backend};
use crate::device::family::{DeviceProbe, resolve_driver};
use crate::device::registry::supported_identity;

/// Every supported device present on the USB bus right now, tagged live.
pub fn devices(backend: &dyn UsbBackend, probe: &dyn DeviceProbe) -> Vec<UsbDeviceIdentity> {
    let Ok(raw) = backend.enumerate() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for dev in raw {
        let slot = (dev.vid, dev.pid);
        let Some(claim) = supported_identity(slot.0, slot.1) else {
            continue;
        };
        let mut entry = claim.identity.clone();
        if wifit3_drivers::family_resolver(slot.0, slot.1).is_some() {
            if let Some(resolved) = resolve_driver(slot.0, slot.1, &dev, probe) {
                entry = resolved.identity;
            }
        }
        entry.bus = Some(u32::from(dev.bus));
        entry.address = Some(u32::from(dev.address));
        out.push(entry);
    }
    out
}

/// The live device with `device_id`'s VID:PID, tagged with its current bus/address.
pub fn device(
    backend: &dyn UsbBackend,
    probe: &dyn DeviceProbe,
    vid: u16,
    pid: u16,
) -> Option<UsbDeviceIdentity> {
    devices(backend, probe).into_iter().find(|d| d.vid.get() == vid && d.pid.get() == pid)
}

/// Every raw device on the bus right now, unfiltered (the ZeroCD ejector's view).
pub fn raw_devices(backend: &dyn UsbBackend) -> Result<Vec<UsbDeviceDescriptor>> {
    backend.enumerate()
}

/// The usbfs node `/dev/bus/usb/BBB/DDD` of the present card matching `device_id`.
pub fn linux_node_path(
    backend: &dyn UsbBackend,
    vid: u16,
    pid: u16,
    bus: Option<u8>,
    address: Option<u8>,
) -> Option<String> {
    let dev = backend.find(vid, pid, bus, address)?;
    backend.node_path(&dev)
}

/// The production backend pair (backend + probe), mirroring `usb_backend()`.
pub fn open_bus() -> Result<(Box<dyn UsbBackend>, Box<dyn DeviceProbe>)> {
    let backend = platform_backend()?;
    let probe: Box<dyn DeviceProbe> = crate::device::family::production_probe();
    Ok((backend, probe))
}

/// Shared Termux manager singleton; the watcher thread reconciles it in place.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn termux_manager() -> Arc<Mutex<crate::termux_usb::TermuxManager<crate::termux_usb::TermuxOps>>>
{
    static MANAGER: OnceLock<
        Arc<Mutex<crate::termux_usb::TermuxManager<crate::termux_usb::TermuxOps>>>,
    > = OnceLock::new();
    MANAGER
        .get_or_init(|| {
            let manager =
                crate::termux_usb::TermuxManager::new(crate::termux_usb::TermuxOps::new());
            let shared = Arc::new(Mutex::new(manager));
            if let Ok(handle) = crate::termux_usb::spawn_watcher(Arc::clone(&shared)) {
                // The watcher outlives every caller; leaking the stop handle keeps the
                // daemon thread (and its granted contexts) alive for the process.
                std::mem::forget(handle);
            }
            shared
        })
        .clone()
}

/// Poison-tolerant lock guard used across the crate.
pub fn lock_manager<T>(locked: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    locked.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
