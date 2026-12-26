//! USB transport abstraction.
//!
//! Phase 1 ships the trait, descriptor types and a stub probe backend. No native USB
//! library is linked: ADR-0001 selects the Termux/desktop backend in Phase 2 once the
//! proof-of-concept on real hardware settles the Termux FD handoff design.

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

use wifit3_types::{Result, Wifit3Error};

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

/// Contract every platform USB backend implements.
pub trait UsbTransport: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn enumerate(&self) -> Result<Vec<UsbDeviceDescriptor>>;
    fn describe(&self) -> String;
}

/// Placeholder backend used until Phase 2 implements the real transport.
#[derive(Debug, Default)]
pub struct StubBackend;

impl UsbTransport for StubBackend {
    fn backend_name(&self) -> &'static str {
        "stub"
    }

    fn enumerate(&self) -> Result<Vec<UsbDeviceDescriptor>> {
        let msg = "native USB backend is not implemented in Phase 1 (see ADR-0001)";
        Err(Wifit3Error::Unsupported(msg.to_string()))
    }

    fn describe(&self) -> String {
        "stub USB backend: no hardware access in Phase 1".to_string()
    }
}

/// Probe the compiled-in backend without touching hardware.
pub fn probe_backend() -> BackendProbe {
    BackendProbe {
        name: "stub",
        available: false,
        detail: "stub backend (no native USB backend linked in Phase 1; ADR-0001)",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_backend_reports_itself_truthfully() {
        let backend = StubBackend;
        assert_eq!(backend.backend_name(), "stub");
        assert!(backend.enumerate().is_err());
        let probe = probe_backend();
        assert_eq!(probe.name, "stub");
        assert!(!probe.available);
    }
}
