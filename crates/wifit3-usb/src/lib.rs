//! USB transport abstraction, granted-descriptor ownership and pure-Rust usbfs access.
//!
//! Phase 2 selects the pure-Rust usbfs path (ADR-0001 Option A): Termux grants an
//! already-authorized usbfs descriptor through `termux-usb`, `GrantedFd` owns it
//! exactly once, and [`UsbfsContext`] reads device identity and descriptors through
//! Linux/Android usbfs ioctls without linking libusb. `MockBackend` and
//! `MockContext` provide deterministic fault-injection seams for tests.

#[cfg(unix)]
mod granted;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod usbfs;

#[cfg(unix)]
pub use granted::GrantedFd;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use usbfs::{UsbfsContext, UsbfsError};

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use wifit3_types::{Result, Wifit3Error};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Serializes tests that open pipes and inspect raw descriptor numbers, because a
/// concurrently opened descriptor can reuse a just-closed number before it is checked.
#[cfg(test)]
pub(crate) fn fd_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Result of probing the compiled-in USB backend at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendProbe {
    pub name: &'static str,
    pub available: bool,
    pub detail: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbSpeed {
    Low,
    Full,
    High,
    Super,
    Unknown,
}

/// Identity of one attached USB device. Bus and address are part of the identity so
/// two identical adapters remain independently addressable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbDeviceDescriptor {
    pub bus: u8,
    pub address: u8,
    pub vid: u16,
    pub pid: u16,
    pub speed: UsbSpeed,
}

/// A device descriptor paired with the granted context path that exposed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInstance {
    pub context_path: String,
    pub descriptor: UsbDeviceDescriptor,
}

/// Contract for one descriptor-backed USB context (one granted FD on Termux).
///
/// Each context owns its granted descriptor and reports only the device reachable
/// through it; aggregation belongs to the manager above the contexts.
pub trait UsbContext: Send {
    fn path(&self) -> &str;
    fn devices(&self) -> Vec<UsbDeviceDescriptor>;
    fn hung_up(&self) -> bool;
}

/// Contract every platform USB backend implements.
pub trait UsbTransport: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn enumerate(&self) -> Result<Vec<UsbDeviceDescriptor>>;
    fn describe(&self) -> String;
}

/// Placeholder backend for hosts without a compiled-in USB transport.
#[derive(Debug, Default)]
pub struct StubBackend;

impl UsbTransport for StubBackend {
    fn backend_name(&self) -> &'static str {
        "stub"
    }

    fn enumerate(&self) -> Result<Vec<UsbDeviceDescriptor>> {
        let msg = "no USB transport is compiled for this host (see ADR-0001)";
        Err(Wifit3Error::Unsupported(msg.to_string()))
    }

    fn describe(&self) -> String {
        "stub USB backend: no hardware access".to_string()
    }
}

/// Deterministic in-memory backend used by tests and fault-injection harnesses.
#[derive(Debug, Clone)]
pub struct MockBackend {
    devices: Vec<UsbDeviceDescriptor>,
    error: Option<String>,
}

impl MockBackend {
    pub fn new(devices: Vec<UsbDeviceDescriptor>) -> Self {
        Self { devices, error: None }
    }

    pub fn failing(message: impl Into<String>) -> Self {
        Self { devices: Vec::new(), error: Some(message.into()) }
    }
}

impl UsbTransport for MockBackend {
    fn backend_name(&self) -> &'static str {
        "mock"
    }

    fn enumerate(&self) -> Result<Vec<UsbDeviceDescriptor>> {
        match &self.error {
            Some(message) => Err(Wifit3Error::Message(message.clone())),
            None => Ok(self.devices.clone()),
        }
    }

    fn describe(&self) -> String {
        format!("mock USB backend with {} device(s)", self.devices.len())
    }
}

/// Mock per-FD context with controllable liveness and drop accounting.
pub struct MockContext {
    path: String,
    devices: Vec<UsbDeviceDescriptor>,
    #[cfg(unix)]
    fd: Option<GrantedFd>,
    alive: Arc<AtomicBool>,
    drops: Arc<AtomicUsize>,
}

impl MockContext {
    pub fn new(path: impl Into<String>, devices: Vec<UsbDeviceDescriptor>) -> Self {
        Self {
            path: path.into(),
            devices,
            #[cfg(unix)]
            fd: None,
            alive: Arc::new(AtomicBool::new(true)),
            drops: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[cfg(unix)]
    pub fn with_fd(
        path: impl Into<String>,
        devices: Vec<UsbDeviceDescriptor>,
        fd: GrantedFd,
    ) -> Self {
        Self {
            path: path.into(),
            devices,
            fd: Some(fd),
            alive: Arc::new(AtomicBool::new(true)),
            drops: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn alive_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.alive)
    }

    pub fn drop_counter(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.drops)
    }

    fn descriptor_fd_hung_up(&self) -> bool {
        #[cfg(unix)]
        {
            self.fd.as_ref().is_some_and(GrantedFd::hung_up)
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

impl UsbContext for MockContext {
    fn path(&self) -> &str {
        &self.path
    }

    fn devices(&self) -> Vec<UsbDeviceDescriptor> {
        self.devices.clone()
    }

    fn hung_up(&self) -> bool {
        !self.alive.load(Ordering::SeqCst) || self.descriptor_fd_hung_up()
    }
}

impl Drop for MockContext {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

/// Probe the compiled-in backend without touching hardware.
pub fn probe_backend() -> BackendProbe {
    if cfg!(any(target_os = "linux", target_os = "android")) {
        BackendProbe {
            name: "usbfs",
            available: true,
            detail: "pure-Rust usbfs transport (ADR-0001 Option A); hardware validation pending",
        }
    } else {
        BackendProbe {
            name: "stub",
            available: false,
            detail: "pure-Rust usbfs transport is compiled only for Linux and Android",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(vid: u16, pid: u16) -> UsbDeviceDescriptor {
        UsbDeviceDescriptor { bus: 1, address: 2, vid, pid, speed: UsbSpeed::High }
    }

    #[test]
    fn stub_backend_reports_itself_truthfully() {
        let backend = StubBackend;
        assert_eq!(backend.backend_name(), "stub");
        assert!(backend.enumerate().is_err());
        let probe = probe_backend();
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert_eq!(probe.name, "usbfs");
            assert!(probe.available);
        } else {
            assert_eq!(probe.name, "stub");
            assert!(!probe.available);
        }
        assert!(!probe.detail.is_empty());
    }

    #[test]
    fn mock_backend_enumerates_and_fails_on_demand() {
        let device = descriptor(0x2357, 0x0120);
        let backend = MockBackend::new(vec![device.clone()]);
        assert_eq!(backend.backend_name(), "mock");
        assert_eq!(backend.enumerate().expect("mock enumerate"), vec![device]);
        let failing = MockBackend::failing("injected failure");
        assert!(failing.enumerate().is_err());
        assert!(failing.describe().contains("0 device"));
    }

    #[test]
    fn mock_context_tracks_liveness_and_drop() {
        let context = MockContext::new("/dev/bus/usb/001/002", vec![descriptor(1, 2)]);
        let alive = context.alive_flag();
        let drops = context.drop_counter();
        assert_eq!(context.path(), "/dev/bus/usb/001/002");
        assert_eq!(context.devices().len(), 1);
        assert!(!context.hung_up());
        alive.store(false, Ordering::SeqCst);
        assert!(context.hung_up());
        drop(context);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[cfg(unix)]
    #[test]
    fn mock_context_observes_granted_fd_hangup() {
        use std::os::fd::{FromRawFd, OwnedFd};

        let _guard = fd_test_lock();
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: fds points at two valid integers for the pipe pair.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: both descriptors are freshly created and owned here.
        let read = unsafe { GrantedFd::from_raw_fd(fds[0]) };
        let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let context = MockContext::with_fd("/dev/bus/usb/001/002", Vec::new(), read);
        assert!(!context.hung_up());
        drop(write);
        assert!(context.hung_up());
    }
}
