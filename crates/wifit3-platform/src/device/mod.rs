//! Device layer over an injectable USB backend: identity, watch, eject, bring-up.
//!
//! Mirrors the baseline `wifit3.device` package: the stateless bus-scan queries
//! (`manager.py`), the arrival/departure watch (`watch.py`), the ZeroCD ejector
//! (`zerocd.py`) and the bring-up engine (`DeviceManager`). The USB transport
//! itself stays behind [`wifit3_usb::UsbTransport`]; this crate owns the
//! device-identity reconciliation on top of it.

pub mod backend;
pub mod bringup;
pub mod eject;
pub mod family;
pub mod manager;
pub mod registry;
pub mod watch;
pub mod windows_pnp;

#[cfg(test)]
mod tests;

pub use backend::{DesktopBackend, TermuxBackend, UsbBackend};
pub use bringup::{BringUpError, BringupResult, DeviceManager, Status};
pub use eject::ZeroCdEjector;
pub use family::DeviceProbe;
/// Production usbfs probe; only exists where usbfs nodes exist (plan §13.2).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use family::UsbfsDeviceProbe;
pub use registry::supported_identity;
pub use watch::DeviceWatch;
