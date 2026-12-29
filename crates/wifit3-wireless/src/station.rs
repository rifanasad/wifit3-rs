//! The 802.11 state-machine boundary campaigns drive (`wlan/station.py`,
//! the campaign-facing slice): open-system Authentication + Association
//! Request against one AP, with the reply-wait the exchange needs.
//!
//! Same plan §16 Phase 9 split as [`crate::radio`]: the campaign state
//! machines are engine-pure and drive this trait, while the real exchange
//! (frame builders, RX matching, timeouts over a live interface) lands with
//! Phase 6 behind hardware sign-off. The baseline's `Association` is a
//! concrete class the campaigns construct directly; here the campaign takes
//! an injectable builder so the exchange stays a boundary (and the baseline's
//! own tests inject a fake the same way — `tests/campaigns/test_decloak.py`).
//!
//! Typed difference: the baseline's `async` waits become blocking calls on
//! the campaign's worker thread; `authenticate`/`associate_as` return the
//! same observable verdicts (`bool` / `Option<status code>`).

/// Where a station stands with one AP (802.11-2020 11.3). `Authenticated`
/// means the 802.11 open-system exchange succeeded, not 802.1X authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssocState {
    Unauthenticated,
    Authenticated,
    Associated,
}

/// Builds the auth/assoc exchange for one leased interface (the baseline's
/// `Association(iface, ...)` constructor call, injected so the exchange stays
/// a boundary until Phase 6; the baseline's tests inject a fake the same way).
/// The builder closes over the AP-specific parameters (trailer IEs, beacon
/// frame, stop predicate); the caller supplies the interface + our MAC.
pub type AssociationBuilder =
    Box<dyn FnMut(&mut dyn RadioInterface, [u8; 6]) -> Box<dyn Association> + Send>;

use crate::radio::RadioInterface;

/// One open-system auth + association session against a single AP.
pub trait Association: Send {
    /// Begin listening for this session's replies.
    fn start(&mut self);

    /// Stop listening (the baseline's `association.stop()` in `finally`).
    fn stop(&mut self);

    /// Set the trailing IEs the Association Request carries (the baseline's
    /// `assoc_trailer_ies` constructor kwarg): a forced RSN IE for the verify
    /// exchange, a WPS vendor IE for registrar/PIN exchanges. Default no-op
    /// — the injected boundary's builder owns its per-campaign parameters.
    fn set_assoc_trailer_ies(&mut self, _ies: &[u8]) {}

    /// Run the open-system Authentication exchange; true when the AP replied
    /// status 0.
    fn authenticate(&mut self) -> bool;

    /// The last Authentication status code, when a reply arrived at all.
    fn auth_status(&self) -> Option<u16>;

    /// Open-auth + assoc as one exchange. Returns true once the AP accepts us
    /// (status 0); an explicit Auth or Assoc reject ends it, silence and
    /// deauths retry up to `attempts` (the baseline's `Association.associate`).
    fn associate(&mut self, attempts: usize) -> bool;

    /// Why the last `associate` failed, or `None` while it succeeded (or has
    /// not run).
    fn fail_reason(&self) -> Option<String>;

    /// Associate under `ssid_bytes` (the raw SSID element payload — the
    /// baseline's Association carries bytes, so a non-UTF-8 SSID survives to
    /// the air); `Some(0)` when the AP accepted, `Some(code)` on a refusal,
    /// `None` when no reply arrived.
    fn associate_as(&mut self, ssid_bytes: &[u8]) -> Option<u16>;

    /// The current state of this session.
    fn state(&self) -> AssocState;

    /// The Association Request frame `associate_as` sends for `ssid_bytes`
    /// (the baseline's `assoc_req_frame`, surfaced for the decloak reveal
    /// record).
    fn assoc_req_frame(&self, ssid_bytes: &[u8]) -> Vec<u8>;
}
