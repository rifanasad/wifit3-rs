//! Injectable USB backend: one trait the device manager scans the bus through.
//!
//! Mirrors the baseline `wifit3.device.backend`: desktop libusb enumeration and
//! the Termux per-fd aggregation behind one `UsbBackend`. The raw device shape is
//! [`wifit3_usb::UsbDeviceDescriptor`], which carries bus/address identity, so two
//! identical adapters stay independently addressable without pyusb objects. The
//! desktop transport reads the sysfs USB tree (the same nodes libusb enumerates)
//! without linking libusb; opening a node for transfers stays behind the seams in
//! `family.rs`.

use wifit3_types::{Result, Wifit3Error};
use wifit3_usb::{UsbDeviceDescriptor, UsbSpeed};

/// Contract every platform USB backend implements for the device manager.
pub trait UsbBackend: Send {
    /// Every device the transport currently exposes.
    fn enumerate(&self) -> Result<Vec<UsbDeviceDescriptor>>;

    /// One matching device, or `None`. A `(bus, address)` pair selects an exact
    /// instance; a partial pair is ignored, mirroring pyusb's `find(**extra)`.
    fn find(
        &self,
        vid: u16,
        pid: u16,
        bus: Option<u8>,
        address: Option<u8>,
    ) -> Option<UsbDeviceDescriptor>;

    /// Every device with this VID:PID.
    fn find_all(&self, vid: u16, pid: u16) -> Vec<UsbDeviceDescriptor>;

    /// The usbfs node for `dev` where the transport has one (desktop Linux).
    fn node_path(&self, dev: &UsbDeviceDescriptor) -> Option<String> {
        let _ = dev;
        None
    }

    /// A short platform error for the UI, or None when there is nothing to report.
    fn status_hint(&self) -> Option<String> {
        None
    }
}

/// Desktop Linux: one sysfs scan per call.
#[derive(Debug, Default)]
pub struct DesktopBackend {
    sysfs_root: String,
}

impl DesktopBackend {
    pub fn new() -> Self {
        Self { sysfs_root: "/sys/bus/usb/devices".to_string() }
    }

    #[cfg(test)]
    pub fn with_root(root: impl Into<String>) -> Self {
        Self { sysfs_root: root.into() }
    }

    fn scan(&self) -> Vec<UsbDeviceDescriptor> {
        let Ok(entries) = std::fs::read_dir(&self.sysfs_root) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(text) = name.to_str() else {
                continue;
            };
            if !text.contains('-') {
                continue; // usbN host-controller roots, not devices
            }
            let dir = entry.path();
            let vid = match read_hex(&dir.join("idVendor")) {
                Some(value) => value,
                None => continue,
            };
            let pid = match read_hex(&dir.join("idProduct")) {
                Some(value) => value,
                None => continue,
            };
            let bus = read_u8(&dir.join("busnum")).unwrap_or(0);
            let address = read_u8(&dir.join("devnum")).unwrap_or(0);
            let speed = read_speed(&dir.join("speed"));
            out.push(UsbDeviceDescriptor { bus, address, vid, pid, speed });
        }
        out
    }
}

fn read_hex(path: &std::path::Path) -> Option<u16> {
    std::fs::read_to_string(path).ok().and_then(|text| u16::from_str_radix(text.trim(), 16).ok())
}

fn read_u8(path: &std::path::Path) -> Option<u8> {
    std::fs::read_to_string(path).ok().and_then(|text| text.trim().parse::<u8>().ok())
}

/// sysfs `speed` is Mbps; map it onto the usbfs speed classes.
fn read_speed(path: &std::path::Path) -> UsbSpeed {
    let Ok(text) = std::fs::read_to_string(path) else {
        return UsbSpeed::Unknown;
    };
    let Ok(mbps) = text.trim().parse::<f32>() else {
        return UsbSpeed::Unknown;
    };
    if mbps <= 2.0 {
        UsbSpeed::Low
    } else if mbps <= 20.0 {
        UsbSpeed::Full
    } else if mbps <= 500.0 {
        UsbSpeed::High
    } else {
        UsbSpeed::Super
    }
}

impl UsbBackend for DesktopBackend {
    fn enumerate(&self) -> Result<Vec<UsbDeviceDescriptor>> {
        Ok(self.scan())
    }

    fn find(
        &self,
        vid: u16,
        pid: u16,
        bus: Option<u8>,
        address: Option<u8>,
    ) -> Option<UsbDeviceDescriptor> {
        self.scan().into_iter().find(|dev| matches_slot(dev, vid, pid, bus, address))
    }

    fn find_all(&self, vid: u16, pid: u16) -> Vec<UsbDeviceDescriptor> {
        self.scan().into_iter().filter(|dev| dev.vid == vid && dev.pid == pid).collect()
    }

    fn node_path(&self, dev: &UsbDeviceDescriptor) -> Option<String> {
        Some(format!("/dev/bus/usb/{:03}/{:03}", dev.bus, dev.address))
    }
}

/// Android/Termux: every granted fd owns a context; results are aggregated.
#[derive(Debug, Default)]
pub struct TermuxBackend;

#[cfg(any(target_os = "linux", target_os = "android"))]
impl UsbBackend for TermuxBackend {
    fn enumerate(&self) -> Result<Vec<UsbDeviceDescriptor>> {
        let singleton = crate::device::manager::termux_manager();
        let mut manager = crate::device::manager::lock_manager(&singleton);
        Ok(manager.enumerate_devices().into_iter().map(|instance| instance.descriptor).collect())
    }

    fn find(
        &self,
        vid: u16,
        pid: u16,
        bus: Option<u8>,
        address: Option<u8>,
    ) -> Option<UsbDeviceDescriptor> {
        let singleton = crate::device::manager::termux_manager();
        let mut manager = crate::device::manager::lock_manager(&singleton);
        manager.find_device(vid, pid, bus, address).map(|instance| instance.descriptor)
    }

    fn find_all(&self, vid: u16, pid: u16) -> Vec<UsbDeviceDescriptor> {
        let singleton = crate::device::manager::termux_manager();
        let mut manager = crate::device::manager::lock_manager(&singleton);
        manager.find_all_devices(vid, pid).into_iter().map(|instance| instance.descriptor).collect()
    }

    fn status_hint(&self) -> Option<String> {
        let binding = crate::device::manager::termux_manager();
        let manager = crate::device::manager::lock_manager(&binding);
        manager.last_error().map(str::to_string)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl UsbBackend for TermuxBackend {
    fn enumerate(&self) -> Result<Vec<UsbDeviceDescriptor>> {
        Err(Wifit3Error::Unsupported(
            "the Termux backend is compiled only for Linux and Android".to_string(),
        ))
    }

    fn find(
        &self,
        _vid: u16,
        _pid: u16,
        _bus: Option<u8>,
        _address: Option<u8>,
    ) -> Option<UsbDeviceDescriptor> {
        None
    }

    fn find_all(&self, _vid: u16, _pid: u16) -> Vec<UsbDeviceDescriptor> {
        Vec::new()
    }
}

/// True when `dev` matches `(vid, pid)` and, when both are given, the exact instance.
fn matches_slot(
    dev: &UsbDeviceDescriptor,
    vid: u16,
    pid: u16,
    bus: Option<u8>,
    address: Option<u8>,
) -> bool {
    if dev.vid != vid || dev.pid != pid {
        return false;
    }
    match (bus, address) {
        (Some(wanted_bus), Some(wanted_address)) => {
            dev.bus == wanted_bus && dev.address == wanted_address
        }
        _ => true,
    }
}

/// Backend selection mirroring `wifit3.device.backend.usb_backend()`.
pub fn platform_backend() -> Result<Box<dyn UsbBackend>> {
    if crate::is_termux() {
        return Ok(Box::new(TermuxBackend));
    }
    if cfg!(any(target_os = "linux", target_os = "android")) && std::env::consts::OS == "linux" {
        Ok(Box::new(DesktopBackend::new()))
    } else {
        Err(Wifit3Error::Unsupported(
            "no USB transport is compiled for this host (see ADR-0001)".to_string(),
        ))
    }
}

/// Placeholder backend for hosts without a compiled-in USB transport.
#[derive(Debug, Default)]
pub struct StubBackend;

impl UsbBackend for StubBackend {
    fn enumerate(&self) -> Result<Vec<UsbDeviceDescriptor>> {
        Err(Wifit3Error::Unsupported(
            "no USB transport is compiled for this host (see ADR-0001)".to_string(),
        ))
    }

    fn find(
        &self,
        _vid: u16,
        _pid: u16,
        _bus: Option<u8>,
        _address: Option<u8>,
    ) -> Option<UsbDeviceDescriptor> {
        None
    }

    fn find_all(&self, _vid: u16, _pid: u16) -> Vec<UsbDeviceDescriptor> {
        Vec::new()
    }
}
