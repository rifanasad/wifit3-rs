//! Workflow audit trail, campaign lifecycle and default log redaction.
//!
//! Plan sections 9 and 27 require task start/stop/result records that never leak
//! credentials, keys or identifying network data in logs or debug bundles. The
//! bounded in-memory trail here is the pure foundation; the campaign state
//! machines (`campaign`) arrive with Phase 9, persistent rotation with Phase 13.

use std::collections::VecDeque;

pub mod campaign;
pub mod csa;
pub mod deauth;
pub mod decloak;
pub mod eap;
pub mod enterprise;
pub mod eviltwin;
pub mod pbc;
pub mod pin;
pub mod pmkid;
pub mod portal;
pub mod probe;
pub mod saenguine;
pub mod treelog;
pub mod verify;
pub mod wep;
pub mod wps;

pub use campaign::{Campaign, CampaignContext, CampaignSlot, IfaceSelector, LogSink, LogWriter};
pub use deauth::{DeauthBroadcastOnce, DeauthCampaign, DeauthClientOnce, DeauthResult};
pub use decloak::{DecloakCampaign, DecloakInput, KnownDecloakCampaign, candidates_from_sibling};
pub use pbc::{EnrolleeAttempt, WpsPbcCampaign};
pub use pin::{
    CampaignState, WpsCampaign, WpsInput, compact_count, fmt_eta, load_run_state, run_progress_line,
};
pub use pmkid::{PmkidFail, PmkidHarvestAttack};
pub use portal::{
    ClockFn, DEFAULT_PORTAL_BUTTON_TEXT, DEFAULT_PORTAL_MESSAGE, DEFAULT_PORTAL_TITLE,
    HandshakeLookup, PortalAp, PortalApOptions, PortalApStats, PortalCampaign, PortalClientPhase,
    PortalClientProgress, PortalHarvest, PortalInput, PortalNet, PortalSteering, PortalTemplates,
    PskFn, Reply, SteerCard, default_portal_dir, open_assoc_resp, open_beacon_clone,
    save_portal_psk, seed_portal_dir, verify_psk,
};
pub use probe::{BaseApProbe, ProbeResult, WpsM1Probe, probe_ap};
pub use saenguine::SaeCommitCampaign;
pub use verify::{VerifyOutcome, VerifyPinCampaign, VerifyPskCampaign, VerifyWepCampaign};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Default number of audit events kept in memory.
pub const DEFAULT_TRAIL_CAPACITY: usize = 512;

pub const REDACTED_BSSID: &str = "<redacted-bssid>";
pub const REDACTED_SSID: &str = "<redacted-ssid>";

/// Kinds of workflow event worth recording without private network identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditEventKind {
    AppStart,
    AppShutdown,
    PassiveObservation,
    ActiveTaskRequested,
    ActiveTaskApproved,
    ActiveTaskStopped,
    UsbDeviceAttached,
    UsbDeviceDetached,
    UsbBackendError,
    JobSubmitted,
    JobFinished,
    ConfigChanged,
    AssetCheck,
}

impl AuditEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditEventKind::AppStart => "app.start",
            AuditEventKind::AppShutdown => "app.shutdown",
            AuditEventKind::PassiveObservation => "task.passive",
            AuditEventKind::ActiveTaskRequested => "task.active.requested",
            AuditEventKind::ActiveTaskApproved => "task.active.approved",
            AuditEventKind::ActiveTaskStopped => "task.active.stopped",
            AuditEventKind::UsbDeviceAttached => "usb.attached",
            AuditEventKind::UsbDeviceDetached => "usb.detached",
            AuditEventKind::UsbBackendError => "usb.backend_error",
            AuditEventKind::JobSubmitted => "job.submitted",
            AuditEventKind::JobFinished => "job.finished",
            AuditEventKind::ConfigChanged => "config.changed",
            AuditEventKind::AssetCheck => "asset.check",
        }
    }
}

/// One recorded event. `seq` is monotonic within a trail; `detail` must already
/// be redacted by the caller (see [`redact_bssid`] and [`redact_ssid`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub seq: u64,
    pub kind: AuditEventKind,
    pub detail: String,
}

/// Bounded FIFO of audit events.
#[derive(Debug)]
pub struct AuditTrail {
    capacity: usize,
    next_seq: u64,
    events: VecDeque<AuditEvent>,
}

impl AuditTrail {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self { capacity, next_seq: 1, events: VecDeque::with_capacity(capacity) }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn record(&mut self, kind: AuditEventKind, detail: &str) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        if self.events.len() == self.capacity {
            self.events.pop_front();
        }
        self.events.push_back(AuditEvent { seq, kind, detail: detail.to_string() });
        seq
    }

    pub fn events(&self) -> impl Iterator<Item = &AuditEvent> {
        self.events.iter()
    }

    pub fn last(&self) -> Option<&AuditEvent> {
        self.events.back()
    }
}

/// Replace a BSSID/MAC with a fixed placeholder for debug bundles and logs.
pub fn redact_bssid(_bssid: &str) -> &'static str {
    REDACTED_BSSID
}

/// Replace an SSID with a fixed placeholder for debug bundles and logs.
pub fn redact_ssid(_ssid: &str) -> &'static str {
    REDACTED_SSID
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_names_are_dotted_and_stable() {
        assert_eq!(AuditEventKind::AppStart.as_str(), "app.start");
        assert_eq!(AuditEventKind::ActiveTaskApproved.as_str(), "task.active.approved");
        assert_eq!(AuditEventKind::UsbBackendError.as_str(), "usb.backend_error");
        assert_eq!(AuditEventKind::AssetCheck.as_str(), "asset.check");
    }

    #[test]
    fn trail_is_bounded_and_keeps_sequence_numbers() {
        let mut trail = AuditTrail::new(3);
        assert!(trail.is_empty());
        assert_eq!(trail.record(AuditEventKind::AppStart, "phase 1"), 1);
        assert_eq!(trail.record(AuditEventKind::AssetCheck, "40 assets ok"), 2);
        assert_eq!(trail.record(AuditEventKind::PassiveObservation, "started"), 3);
        assert_eq!(trail.len(), 3);
        assert_eq!(trail.record(AuditEventKind::AppShutdown, "clean"), 4);
        assert_eq!(trail.len(), 3);
        assert_eq!(trail.capacity(), 3);
        let seqs: Vec<u64> = trail.events().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![2, 3, 4]);
        assert_eq!(trail.last().expect("last").kind, AuditEventKind::AppShutdown);
        let mut zero = AuditTrail::new(0);
        assert_eq!(zero.capacity(), 1);
        zero.record(AuditEventKind::AppStart, "");
        assert_eq!(zero.len(), 1);
    }

    #[test]
    fn redaction_never_echoes_the_identifier() {
        assert_eq!(redact_bssid("aa:bb:cc:dd:ee:ff"), "<redacted-bssid>");
        assert_eq!(redact_ssid("Home WiFi"), "<redacted-ssid>");
        assert!(!redact_bssid("aa:bb:cc:dd:ee:ff").contains("aa"));
        assert!(!redact_ssid("Home WiFi").contains("Home"));
    }
}
