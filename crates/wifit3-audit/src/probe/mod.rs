//! Active AP identity probes (`campaigns/probe/*`).
//!
//! Probes lease a card, associate to the target AP and run one protocol
//! exchange that reveals identity attributes; the Focus action runs the
//! applicable probes and records the winner in `ap.identity`. The WPS M1
//! probe needs [`wifit3_wireless::station::AssociationBuilder`], and the
//! Broadcom implementation probe classifies wps_monitor vs hostapd from a
//! zero-length WSC first fragment.

pub mod ap_probe;
pub mod base;
pub mod broadcom_wps;
pub mod wps_m1;

pub use ap_probe::{DEFAULT_PROBES, probe_ap};
pub use base::{BaseApProbe, ProbeResult};
pub use broadcom_wps::{
    ApEvent, FRAME_DEAUTH, FRAME_DISASSOC, RESPONSE_TIMEOUT, RETRANSMIT_INTERVAL,
    WpsImplementation, describe_eap, enter_wps, next_event, probe_wps_implementation,
    send_fragment, zero_length_first_fragment,
};
pub use wps_m1::{WpsM1Probe, trigger_m1};
