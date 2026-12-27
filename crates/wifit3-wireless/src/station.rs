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

/// One open-system auth + association session against a single AP.
pub trait Association: Send {
    /// Begin listening for this session's replies.
    fn start(&mut self);

    /// Stop listening (the baseline's `association.stop()` in `finally`).
    fn stop(&mut self);

    /// Run the open-system Authentication exchange; true when the AP replied
    /// status 0.
    fn authenticate(&mut self) -> bool;

    /// The last Authentication status code, when a reply arrived at all.
    fn auth_status(&self) -> Option<u16>;

    /// Associate under `ssid`; `Some(0)` when the AP accepted, `Some(code)`
    /// on a refusal, `None` when no reply arrived.
    fn associate_as(&mut self, ssid: &str) -> Option<u16>;

    /// The current state of this session.
    fn state(&self) -> AssocState;

    /// The Association Request frame `associate_as` sends for `ssid_bytes`
    /// (the baseline's `assoc_req_frame`, surfaced for the decloak reveal
    /// record).
    fn assoc_req_frame(&self, ssid_bytes: &[u8]) -> Vec<u8>;
}
