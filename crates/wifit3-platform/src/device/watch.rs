//! Always-on USB arrival/departure watch, plus the replug-aware waits.
//!
//! Mirrors the baseline `wifit3.device.watch`: polls the cheap enumeration
//! through its [`DeviceScan`] and reports what changed; the app drives the timer
//! and decides what to do. A dumb detector: no UI, no bring-up, no persistence
//! (a replug is a fresh arrival).

use std::thread;
use std::time::{Duration, Instant};

use wifit3_types::UsbDeviceIdentity;

/// What the watch needs from the device manager: eject stubs, then enumerate.
pub trait DeviceScan: Send {
    fn eject_zerocd_devices(&mut self);
    fn devices(&mut self) -> Result<Vec<UsbDeviceIdentity>, String>;
}

/// `(current, arrived, departed)` change report.
pub type OnChange =
    Box<dyn Fn(Vec<UsbDeviceIdentity>, Vec<UsbDeviceIdentity>, Vec<UsbDeviceIdentity>) + Send>;
/// Latch after a fatal backend error so it is not re-reported every tick.
pub type OnFatal = Box<dyn Fn(String) + Send>;

/// Owns the last-seen device set; the app calls `poll` on a timer.
pub struct DeviceWatch {
    scan: Box<dyn DeviceScan>,
    on_change: OnChange,
    on_fatal: Option<OnFatal>,
    seen: Vec<UsbDeviceIdentity>,
    paused: bool,
    stopped: bool,
    polling: bool,
}

impl DeviceWatch {
    pub fn new(scan: Box<dyn DeviceScan>, on_change: OnChange, on_fatal: Option<OnFatal>) -> Self {
        Self {
            scan,
            on_change,
            on_fatal,
            seen: Vec::new(),
            paused: false,
            stopped: false,
            polling: false,
        }
    }

    pub fn pause(&mut self) {
        self.paused = true;
    }

    pub fn resume(&mut self) {
        self.paused = false;
    }

    pub fn present(&self) -> &[UsbDeviceIdentity] {
        &self.seen
    }

    fn scan_bus(&mut self) -> Result<Vec<UsbDeviceIdentity>, String> {
        self.scan.eject_zerocd_devices();
        self.scan.devices()
    }

    /// One bus scan; when the present set changed, fire `on_change`.
    pub fn poll(&mut self) {
        if self.paused || self.stopped || self.polling {
            return;
        }
        self.polling = true;
        let scanned = self.scan_bus();
        match scanned {
            Ok(current) => {
                if !self.paused && !self.stopped {
                    let (arrived, departed) = diff(&current, &self.seen);
                    if !arrived.is_empty() || !departed.is_empty() {
                        self.seen = current.clone();
                        (self.on_change)(current, arrived, departed);
                    }
                }
            }
            Err(message) => {
                self.stopped = true;
                if let Some(on_fatal) = &self.on_fatal {
                    on_fatal(message);
                }
            }
        }
        self.polling = false;
    }

    /// Block until `device_id`'s exact instance leaves the bus, or `timeout` elapses.
    pub fn wait_departure(
        &mut self,
        device_id: &UsbDeviceIdentity,
        timeout: Duration,
        interval: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let present: Vec<_> = match self.scan_bus() {
                Ok(list) => list.into_iter().map(|d| d.instance_key()).collect(),
                Err(_) => {
                    self.stopped = true;
                    return false;
                }
            };
            if !present.contains(&device_id.instance_key()) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(interval);
        }
    }

    /// The card matching `device_id`'s VID:PID once it appears on the bus, or None on timeout.
    pub fn wait_arrival(
        &mut self,
        device_id: &UsbDeviceIdentity,
        timeout: Duration,
        interval: Duration,
    ) -> Option<UsbDeviceIdentity> {
        let deadline = Instant::now() + timeout;
        let baseline: Vec<_> = match self.scan_bus() {
            Ok(list) => list.into_iter().map(|d| d.instance_key()).collect(),
            Err(_) => {
                self.stopped = true;
                return None;
            }
        };
        loop {
            let scanned = match self.scan_bus() {
                Ok(list) => list,
                Err(_) => {
                    self.stopped = true;
                    return None;
                }
            };
            for d in scanned {
                if d.vid.get() == device_id.vid.get()
                    && d.pid.get() == device_id.pid.get()
                    && !baseline.contains(&d.instance_key())
                {
                    return Some(d);
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(interval);
        }
    }
}

/// `(arrived, departed)` keyed by each card's instance key, so two identical
/// models on different ports are distinct arrivals and a replug reads as a
/// departure plus a fresh arrival. Order is not significant.
pub fn diff(
    current: &[UsbDeviceIdentity],
    seen: &[UsbDeviceIdentity],
) -> (Vec<UsbDeviceIdentity>, Vec<UsbDeviceIdentity>) {
    let cur: Vec<_> = current.iter().map(|d| d.instance_key()).collect();
    let old: Vec<_> = seen.iter().map(|d| d.instance_key()).collect();
    let arrived: Vec<_> =
        current.iter().filter(|d| !old.contains(&d.instance_key())).cloned().collect();
    let departed: Vec<_> =
        seen.iter().filter(|d| !cur.contains(&d.instance_key())).cloned().collect();
    (arrived, departed)
}
