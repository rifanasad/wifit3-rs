//! Enterprise credential capture (Phase 9): the rogue 802.1X twin that captures
//! enterprise credentials over EAP (`campaigns/enterprise/`).
//!
//! [`EnterpriseResponder`] is the mechanism (beacon + mgmt responder + per-station
//! [`EapEngine`](crate::eap::engine::EapEngine)); the campaign that owns the radio,
//! provisions identity and saves captures lives in [`campaign`]. Real TLS for the PEAP
//! tunnel is a known gap behind the [`TlsBridge`](crate::eap::tls_bridge::TlsBridge)
//! seam — see that module and [`cert`](crate::eap::cert) for the typed seams.

pub mod campaign;
pub mod responder;

pub use campaign::{EnterpriseCampaign, EnterpriseInput, cert_names_for, save_enterprise_captures};
pub use responder::{
    BEACON_PERIOD, DEFAULT_IDLE_TIMEOUT, DEFAULT_POST_CAPTURE_GRACE, EnterpriseApStats,
    EnterpriseClientPhase, EnterpriseOptions, EnterpriseResponder,
};
