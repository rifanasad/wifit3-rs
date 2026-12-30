//! Active identity-probe boundary (`campaigns/probe/base.py`).
//!
//! A probe leases a card, associates to the target AP and runs one protocol
//! exchange that may reveal identity attributes. The baseline's `async`
//! `probe` becomes a blocking call on the probe worker thread; the auth/assoc
//! exchange is the injectable [`AssociationBuilder`] boundary, so the probe
//! takes it as a call parameter (the baseline constructs `Association`
//! directly inside `WpsM1Probe`).

use wifit3_types::models::AccessPoint;
use wifit3_wireless::radio::RadioArray;
use wifit3_wireless::station::AssociationBuilder;

/// Outcome of an active AP probe exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeResult {
    pub ok: bool,
    pub source: String,
    pub detail: String,
    pub vendor: Option<String>,
    pub model: Option<String>,
}

/// Identity probe against an `AccessPoint` on a dedicated interface.
pub trait BaseApProbe: Send + Sync {
    /// Registry key used in failure summaries and logs.
    fn name(&self) -> &'static str;

    /// Predicate checking whether the AP meets this probe's prerequisites.
    fn can_probe(&self, ap: &AccessPoint) -> bool;

    /// Execute the active probe exchange on a device leased from `array`.
    /// `ap` is mutable because a successful exchange records its attributes in
    /// `ap.identity` (the baseline mutates the live object in place).
    fn probe(
        &self,
        array: &dyn RadioArray,
        ap: &mut AccessPoint,
        association_builder: &mut AssociationBuilder,
    ) -> ProbeResult;
}
