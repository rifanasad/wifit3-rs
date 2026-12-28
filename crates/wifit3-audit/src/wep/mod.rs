//! The WEP attack suite (`campaigns/wep/`): the fake-auth gate first, then
//! the IV-generating sub-attacks (ARP replay, ChopChop) and the
//! "Generate IVs" campaign orchestrator that owns them.
//!
//! Batched port (plan §41.9): fake_auth, arp_replay, chopchop and the
//! `WepCampaign` orchestrator land here.

pub mod arp_replay;
pub mod campaign;
pub mod chopchop;
pub mod fake_auth;

use std::sync::Arc;

/// The engines' log sink: shared (Clone) across fake-auth/replay/chopchop —
/// the baseline passes `log_callback=self.log` to all three. Engine logging
/// happens on the campaign's own thread; `Arc` makes the sink Clone (a
/// `Box<dyn FnMut>` sink is not) and `Send + Sync` keeps the campaign `Send`
/// for the slot driver.
pub type EngineLog = Arc<dyn Fn(String) + Send + Sync>;

/// The seed/counter surface both WEP sub-attacks read from the capture store
/// (the baseline's `WlanArray.wep_store`). Implemented for
/// [`wifit3_storage::wep_store::WepCaptureStore`]; the tests use fakes.
pub trait WepStore {
    /// Replay seeds: captured ARP-sized broadcast frames, oldest-first.
    fn arp_candidates(&self, bssid: &str) -> Vec<Vec<u8>>;

    /// Unique IVs tallied for the BSSID (the stop-log / UI counter).
    fn unique_count(&self, bssid: &str) -> u64;

    /// ChopChop seeds: broadcast WEP data frames of any usable size.
    fn chop_candidates(&self, bssid: &str) -> Vec<Vec<u8>>;
}

impl WepStore for wifit3_storage::wep_store::WepCaptureStore {
    fn arp_candidates(&self, bssid: &str) -> Vec<Vec<u8>> {
        wifit3_storage::wep_store::WepCaptureStore::arp_candidates(self, bssid)
    }

    fn unique_count(&self, bssid: &str) -> u64 {
        wifit3_storage::wep_store::WepCaptureStore::unique_count(self, bssid)
    }

    fn chop_candidates(&self, bssid: &str) -> Vec<Vec<u8>> {
        wifit3_storage::wep_store::WepCaptureStore::chop_candidates(self, bssid)
    }
}
