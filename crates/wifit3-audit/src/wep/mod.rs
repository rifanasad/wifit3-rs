//! The WEP attack suite (`campaigns/wep/`): the fake-auth gate first, then
//! the IV-generating sub-attacks (ARP replay, ChopChop) and the
//! "Generate IVs" campaign orchestrator that owns them.
//!
//! Batched port (plan §41.9): fake_auth, arp_replay and chopchop land here;
//! the `WepCampaign` orchestrator follows in a later batch.

pub mod arp_replay;
pub mod chopchop;
pub mod fake_auth;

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
