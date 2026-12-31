//! ZeroCD (USB mass-storage stub) ejection: rate-limited, seam-injectable.
//!
//! Mirrors the baseline `wifit3.device.zerocd`: drivers opt in via `ZEROCD_IDS`,
//! the eject step is per-platform behind [`EjectSeam`], and a stubborn stub can't
//! be ejected in a tight spin (max attempts per physical port per window). The
//! Windows cfgmgr32/IOCTL path is a typed gap reported by [`windows_eject_gap`].

use std::collections::{HashMap, VecDeque};

use wifit3_usb::UsbDeviceDescriptor;

use crate::device::registry::zerocd_ids;

const MAX_ATTEMPTS: usize = 3;
const WINDOW_SECS: f64 = 60.0;

/// One eject attempt over a raw device; True when the command was sent.
pub trait EjectSeam: Send {
    fn eject(&self, dev: &UsbDeviceDescriptor) -> bool;
}

/// Production eject seam: usbfs interface claim is not exposed yet (typed gap).
#[derive(Debug, Default)]
pub struct UsbfsEjectGap;

impl EjectSeam for UsbfsEjectGap {
    fn eject(&self, dev: &UsbDeviceDescriptor) -> bool {
        let _ = dev;
        false
    }
}

/// Ejects present ZeroCD stubs, rate-limited per physical port.
pub struct ZeroCdEjector {
    eject_fn: Box<dyn EjectSeam>,
    clock: fn() -> f64,
    attempts: HashMap<(u8, u8), VecDeque<f64>>,
    exhausted: Vec<(u8, u8)>,
}

impl ZeroCdEjector {
    pub fn new(eject_fn: Box<dyn EjectSeam>) -> Self {
        Self { eject_fn, clock: now_secs, attempts: HashMap::new(), exhausted: Vec::new() }
    }

    #[cfg(test)]
    pub fn with_clock(eject_fn: Box<dyn EjectSeam>, clock: fn() -> f64) -> Self {
        Self { eject_fn, clock, attempts: HashMap::new(), exhausted: Vec::new() }
    }

    pub fn eject_present(&mut self, raw: &[UsbDeviceDescriptor]) {
        let ids = zerocd_ids();
        if ids.is_empty() {
            return;
        }
        for dev in raw {
            let slot = (dev.vid, dev.pid);
            if !ids.contains(&slot) || !self.allow(dev) {
                continue;
            }
            if self.eject_fn.eject(dev) {
                // logged by the caller's log seam in the app crate
            }
        }
    }

    fn allow(&mut self, dev: &UsbDeviceDescriptor) -> bool {
        let port = (dev.bus, dev.address);
        let now = (self.clock)();
        let history = self.attempts.entry(port).or_default();
        while history.front().is_some_and(|stamp| now - stamp > WINDOW_SECS) {
            history.pop_front();
        }
        if history.len() >= MAX_ATTEMPTS {
            if !self.exhausted.contains(&port) {
                self.exhausted.push(port);
            }
            return false;
        }
        history.push_back(now);
        self.exhausted.retain(|candidate| *candidate != port);
        true
    }
}

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Windows ZeroCD eject capability: cfgmgr32/IOCTL FFI is not ported.
pub fn windows_eject_gap() -> (&'static str, &'static str) {
    (
        "false",
        "Windows ZeroCD eject needs cfgmgr32 device-tree walk + IOCTL_STORAGE_EJECT_MEDIA FFI; deferred to the Phase 13 packaging lane",
    )
}
