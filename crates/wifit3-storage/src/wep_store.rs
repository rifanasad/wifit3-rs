//! Passive WEP capture store (always-on, RX-only) (`wlan/wep_store.py`).
//!
//! The single sink for everything we passively learn from WEP-encrypted Data
//! frames on the RX/parse path. One [`WepCaptureStore::observe`] call routes a
//! frame to all the right buckets:
//!
//!   - unique 3-byte IVs (deduped) → the count that drives "ETA to 10k"
//!   - broadcast ARP-sized frames → replay seeds for the ARP-replay attack
//!   - those same frames' (IV, ciphertext) → PTW crack samples (known plaintext)
//!
//! Keeping the routing here (not in the interface) means callers never need
//! to know ARP sizes or cipher offsets. No TX, no association. It works
//! equally from the Scanner (channel hopping) and Focus (parked), the only
//! difference being how fast frames arrive.
//!
//! The light, UI-facing counters live on `AccessPoint.wep` (a `WepStats`);
//! the heavy buffers live here so the `WepStats` model stays cheap to poll.
//!
//! Typed differences (plan §41.9): the injectable `now: Optional[float]`
//! becomes `now: Option<f64>` (epoch seconds; `None` = the system clock);
//! `record` returns the `WepStats` **by value** (the baseline hands back the
//! same mutable object — Rust callers clone it onto the AP and re-record);
//! BSSID keys are lower-cased so case never splits a registry.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use wifit3_protocol::packet::{Packet, PacketBody};
use wifit3_types::models::WepStats;

/// Unique-IV count at which a 40-bit (5-byte) WEP key typically becomes
/// recoverable with PTW. Drives the Focus "ETA to Nk" line.
pub const WEP_CRACK_IV_THRESHOLD: usize = 10_000;

/// WEP-encrypted ARP REQUEST recognition (passive, no decrypt). ARP requests
/// are broadcast; the on-air 802.11 length is the tell:
///   24 (MAC hdr) + 4 (IV+KeyID) + 8 (LLC/SNAP) + 28 (ARP) + 4 (ICV) = 68
///   +2 for a QoS header (26-byte MAC hdr)                            = 70
/// Some stacks pad to 86/88. VERIFY against the hardware debug dump
/// (wifit3-wep-arp.log) before trusting these. Driver framing varies.
pub const ARP_REQUEST_LENGTHS: &[usize] = &[68, 70, 86, 88];

/// We store EVERY ARP-sized broadcast WEP frame: BOTH directions. The replay
/// engine re-addresses each into a ToDS frame sourced from our associated MAC
/// (the 802.11 header is cleartext; only the IV+body is encrypted), so a
/// FromDS relay is just as replayable as a client's ToDS request. Recognition
/// isn't foolproof either, so breadth + the engine's yield-test pruning beats
/// a clever filter. Ring is per-BSSID, newest-last; cap keeps memory bounded.
pub const ARP_RING_MAXLEN: usize = 256;

/// ChopChop can chop ANY broadcast WEP data frame, not just ARP-sized ones
/// (it re-frames the cipher, so the original addressing is irrelevant, and
/// the LLC/SNAP head is always-known plaintext), so we keep a broader ring of
/// broadcast data frames as chop seeds. This is what lets ChopChop fall back
/// to IP broadcasts (DHCP / mDNS / …) when no ARP is in the air. Min length
/// gates out runts too short to yield the ~40 keystream bytes a forged ARP
/// needs: 24 (MAC hdr) + 4 (IV+KeyID) + >=40 cipher (8 SNAP + >=28 + 4 ICV) = 68.
pub const CHOP_RING_MAXLEN: usize = 64;
pub const CHOP_MIN_LEN: usize = 68;

/// Frames whose destination is broadcast are ARP-replay / crack candidates.
const BROADCAST: &str = "ff:ff:ff:ff:ff:ff";

/// One PTW crack sample: the frame's IV and its 16-byte ARP ciphertext.
pub type CrackSample = (Vec<u8>, Vec<u8>);

fn epoch_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs_f64())
        .unwrap_or_default()
}

/// Sliding-window event-rate estimator (events/second).
///
/// Records event timestamps and reports the rate over a trailing window.
/// [`RateTracker::rate`] prunes to *now* on every call, so the rate decays
/// correctly toward zero when events stop arriving — important for the ETA
/// readout, which must not freeze on the last-seen rate when a target goes
/// quiet.
#[derive(Debug, Clone)]
pub struct RateTracker {
    window_s: f64,
    events: VecDeque<f64>,
}

impl RateTracker {
    pub fn new(window_s: f64) -> Self {
        Self { window_s, events: VecDeque::new() }
    }

    pub fn mark(&mut self, now: f64) {
        self.events.push_back(now);
        self.prune(now);
    }

    pub fn rate(&mut self, now: f64) -> f64 {
        self.prune(now);
        if self.events.is_empty() {
            return 0.0;
        }
        let span = now - self.events[0];
        if span <= 0.0 {
            // All events landed this same instant, not enough spread to
            // divide by; report the raw count as a 1-second rate floor.
            return self.events.len() as f64;
        }
        self.events.len() as f64 / span
    }

    fn prune(&mut self, now: f64) {
        let cutoff = now - self.window_s;
        while self.events.front().is_some_and(|first| *first < cutoff) {
            self.events.pop_front();
        }
    }
}

/// Per-interface registry of WEP capture state, keyed by BSSID.
///
/// `observe` is the single RX entry point; the `record_*` methods are the
/// low-level buckets it routes to (and are unit-tested directly). Everything
/// else is read-only accessors for the UI / cracker (counts, rate, ETA,
/// seeds, samples).
#[derive(Debug, Clone, Default)]
pub struct WepCaptureStore {
    rate_window_s: f64,
    unique_ivs: BTreeMap<String, BTreeSet<Vec<u8>>>,
    stats: BTreeMap<String, WepStats>,
    rates: BTreeMap<String, RateTracker>,
    /// Per-BSSID ring of replayable (ToDS) ARP-like frames (raw bytes).
    arp_candidates: BTreeMap<String, VecDeque<Vec<u8>>>,
    /// Broadcast WEP data frames of any size: ChopChop chop seeds (superset
    /// of the ARP-sized ring above; includes IP broadcasts).
    chop_candidates: BTreeMap<String, VecDeque<Vec<u8>>>,
    /// Per-BSSID count of ALL broadcast WEP frames seen (both directions,
    /// any size), for visibility ("N seen / M usable seeds").
    broadcast_seen: BTreeMap<String, usize>,
    /// Per-BSSID PTW crack samples: (iv, cipher16) for ARP-sized broadcast
    /// frames (known plaintext), deduped by IV. This is the cracker's input,
    /// kept separate from the small replay-seed ring because the cracker
    /// needs tens of thousands of distinct IVs.
    crack_samples: BTreeMap<String, Vec<CrackSample>>,
    crack_ivs: BTreeMap<String, BTreeSet<Vec<u8>>>,
    /// Sample acquisition rate (samples/s), for the crack ETA.
    sample_rates: BTreeMap<String, RateTracker>,
}

impl WepCaptureStore {
    pub fn new(rate_window_s: f64) -> Self {
        Self { rate_window_s, ..Self::default() }
    }

    fn key(bssid: &str) -> String {
        bssid.to_lowercase()
    }

    pub fn remove(&mut self, bssid: &str) {
        let key = Self::key(bssid);
        self.unique_ivs.remove(&key);
        self.stats.remove(&key);
        self.rates.remove(&key);
        self.arp_candidates.remove(&key);
        self.chop_candidates.remove(&key);
        self.broadcast_seen.remove(&key);
        self.crack_samples.remove(&key);
        self.crack_ivs.remove(&key);
        self.sample_rates.remove(&key);
    }

    /// Route one parsed WEP Data frame into every relevant bucket.
    ///
    /// The single RX entry point: the caller only has to know "this is a
    /// confirmed-WEP data frame on a known AP"; all the ARP size /
    /// cipher-offset knowledge lives here. Returns the BSSID's `WepStats`
    /// (so the caller can attach it to the AP on first sight), or `None` if
    /// the frame had no IV (or wasn't WEP data at all).
    pub fn observe(&mut self, bssid: &str, pkt: &Packet) -> Option<WepStats> {
        let PacketBody::WepData { iv, cipher } = &pkt.body else {
            return None;
        };
        let iv = iv.as_ref()?;
        if iv.is_empty() {
            return None;
        }
        let stats = self.record(bssid, iv, None);
        if !pkt.base.raw.is_empty() && pkt.base.dest == BROADCAST {
            // record_broadcast_frame returns true iff it was ARP-sized: reuse
            // that as the single size gate for the crack sample too (the
            // ciphertext's plaintext is only known for ARP-sized frames).
            let arp_sized = self.record_broadcast_frame(bssid, &pkt.base.raw);
            if arp_sized {
                if let Some(cipher) = cipher {
                    if cipher.len() == 16 {
                        self.record_crack_sample(bssid, iv, cipher, None);
                    }
                }
            }
        }
        Some(stats)
    }

    /// Tally one WEP Data frame's IV for `bssid`.
    ///
    /// Bumps `unique_ivs` and marks the rate tracker only when `iv` is one we
    /// haven't seen for this BSSID (unique IVs are what cracking actually
    /// needs: replayed frames reuse a fixed IV and must not inflate the count
    /// or the rate). Returns the BSSID's `WepStats` so the caller can attach
    /// it to the AP on first sight.
    pub fn record(&mut self, bssid: &str, iv: &[u8], now: Option<f64>) -> WepStats {
        let key = Self::key(bssid);
        let stats = self.stats.entry(key.clone()).or_default();
        let seen = self.unique_ivs.entry(key.clone()).or_default();
        if seen.insert(iv.to_vec()) {
            stats.unique_ivs += 1;
            self.rates
                .entry(key)
                .or_insert_with(|| RateTracker::new(self.rate_window_s))
                .mark(now.unwrap_or_else(epoch_now));
        }
        *stats
    }

    pub fn stats(&self, bssid: &str) -> Option<WepStats> {
        self.stats.get(&Self::key(bssid)).copied()
    }

    pub fn unique_count(&self, bssid: &str) -> u64 {
        self.stats.get(&Self::key(bssid)).map_or(0, |stats| stats.unique_ivs)
    }

    /// Unique-IV acquisition rate (IVs/second) over the trailing window.
    pub fn rate(&mut self, bssid: &str, now: Option<f64>) -> f64 {
        match self.rates.get_mut(&Self::key(bssid)) {
            Some(tracker) => tracker.rate(now.unwrap_or_else(epoch_now)),
            None => 0.0,
        }
    }

    /// Seconds until `target` unique IVs at the current rate.
    ///
    /// Returns `Some(0.0)` if already at/past the target, and `None` when
    /// there's no usable rate yet (can't estimate: caller renders a
    /// placeholder).
    pub fn eta_seconds(&mut self, bssid: &str, target: usize, now: Option<f64>) -> Option<f64> {
        let count = self.unique_count(bssid);
        if count >= target as u64 {
            return Some(0.0);
        }
        let rate = self.rate(bssid, now);
        if rate <= 0.0 {
            return None;
        }
        Some((target as u64 - count) as f64 / rate)
    }

    // ---- Broadcast-frame candidates (ARP replay + ChopChop seeds) -----------

    /// File one broadcast WEP Data frame into the candidate rings.
    ///
    /// Counts every broadcast frame seen (for the UI's 'N seen / M usable'
    /// visibility), keeps any of usable size as a ChopChop seed, and (for
    /// frames matching the ARP-request length heuristic, regardless of DS
    /// direction) also keeps it in the ARP-replay ring (the replay engine
    /// re-addresses it into a replayable ToDS frame). Returns true if it was
    /// ARP-sized (i.e. landed in the ARP ring).
    ///
    /// Typed difference: the baseline's unused `source` parameter is dropped.
    pub fn record_broadcast_frame(&mut self, bssid: &str, raw: &[u8]) -> bool {
        let key = Self::key(bssid);
        *self.broadcast_seen.entry(key.clone()).or_default() += 1;
        // Any broadcast WEP data frame of usable size is a ChopChop seed (ARP
        // or IP alike). Keep a broad ring so ChopChop isn't limited to ARP frames.
        if raw.len() >= CHOP_MIN_LEN {
            push_capped(
                self.chop_candidates.entry(key.clone()).or_default(),
                raw.to_vec(),
                CHOP_RING_MAXLEN,
            );
        }
        if !ARP_REQUEST_LENGTHS.contains(&raw.len()) {
            return false;
        }
        push_capped(self.arp_candidates.entry(key).or_default(), raw.to_vec(), ARP_RING_MAXLEN);
        true
    }

    /// Snapshot of stored ARP-replay candidates (raw captured frames,
    /// oldest-first).
    pub fn arp_candidates(&self, bssid: &str) -> Vec<Vec<u8>> {
        self.arp_candidates
            .get(&Self::key(bssid))
            .map(|ring| ring.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Snapshot of broadcast WEP data frames usable as ChopChop seeds (raw
    /// captured frames, any size, ARP and IP alike).
    pub fn chop_candidates(&self, bssid: &str) -> Vec<Vec<u8>> {
        self.chop_candidates
            .get(&Self::key(bssid))
            .map(|ring| ring.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn arp_candidate_count(&self, bssid: &str) -> usize {
        self.arp_candidates.get(&Self::key(bssid)).map_or(0, VecDeque::len)
    }

    /// All broadcast WEP frames seen (any size/direction), for the UI's
    /// 'N seen / M usable' visibility.
    pub fn broadcast_seen_count(&self, bssid: &str) -> usize {
        self.broadcast_seen.get(&Self::key(bssid)).copied().unwrap_or(0)
    }

    // ---- PTW crack samples --------------------------------------------------

    /// Store one (IV, cipher) PTW sample, deduped by IV. Caller passes these
    /// only for ARP-sized broadcast frames, where the plaintext (hence
    /// keystream) is known. Returns true if it was a new IV.
    pub fn record_crack_sample(
        &mut self,
        bssid: &str,
        iv: &[u8],
        cipher: &[u8],
        now: Option<f64>,
    ) -> bool {
        let key = Self::key(bssid);
        let seen = self.crack_ivs.entry(key.clone()).or_default();
        if !seen.insert(iv.to_vec()) {
            return false;
        }
        self.crack_samples.entry(key.clone()).or_default().push((iv.to_vec(), cipher.to_vec()));
        // Track the SAMPLE acquisition rate separately from unique IVs.
        // Samples (ARP-sized broadcast, known-plaintext) are a subset, and
        // they're what actually gates cracking, so the crack ETA must use
        // this rate, not the unique-IV rate (which races ahead via the
        // client's organic traffic).
        self.sample_rates
            .entry(key)
            .or_insert_with(|| RateTracker::new(self.rate_window_s))
            .mark(now.unwrap_or_else(epoch_now));
        true
    }

    /// Append-only list of (iv, cipher16) PTW samples for `bssid`.
    pub fn crack_samples(&self, bssid: &str) -> Vec<CrackSample> {
        self.crack_samples.get(&Self::key(bssid)).cloned().unwrap_or_default()
    }

    pub fn crack_sample_count(&self, bssid: &str) -> usize {
        self.crack_samples.get(&Self::key(bssid)).map_or(0, Vec::len)
    }

    /// Usable-IV (crack-sample) acquisition rate, samples/second.
    pub fn crack_rate(&mut self, bssid: &str, now: Option<f64>) -> f64 {
        match self.sample_rates.get_mut(&Self::key(bssid)) {
            Some(tracker) => tracker.rate(now.unwrap_or_else(epoch_now)),
            None => 0.0,
        }
    }

    /// Seconds until `target` crack samples at the current sample rate.
    /// This is the REAL ETA-to-crackable (the cracker gates on samples, not
    /// unique IVs). `Some(0.0)` if already there; `None` when there's no
    /// usable rate.
    pub fn crack_eta_seconds(
        &mut self,
        bssid: &str,
        target: usize,
        now: Option<f64>,
    ) -> Option<f64> {
        let count = self.crack_sample_count(bssid);
        if count >= target {
            return Some(0.0);
        }
        let rate = self.crack_rate(bssid, now);
        if rate <= 0.0 {
            return None;
        }
        Some((target - count) as f64 / rate)
    }
}

/// `deque(maxlen=cap)` append: drop the oldest when full.
fn push_capped(ring: &mut VecDeque<Vec<u8>>, frame: Vec<u8>, cap: usize) {
    if ring.len() == cap {
        ring.pop_front();
    }
    ring.push_back(frame);
}

#[cfg(test)]
mod tests {
    use super::*;

    const BSSID: &str = "11:22:33:44:55:66";

    // tests/wlan/test_wep_store.py — 19 mirrored.

    #[test]
    fn dedup_counts_unique_ivs() {
        let mut store = WepCaptureStore::new(10.0);
        store.record(BSSID, &[1, 2, 3], None);
        store.record(BSSID, &[1, 2, 3], None); // duplicate IV
        store.record(BSSID, &[4, 5, 6], None);
        assert_eq!(store.stats(BSSID).expect("stats").unique_ivs, 2);
        assert_eq!(store.unique_count(BSSID), 2);
    }

    #[test]
    fn remove_purges_all_state_for_one_bssid() {
        let mut store = WepCaptureStore::new(10.0);
        store.record(BSSID, &[1, 2, 3], None);
        store.record_broadcast_frame(BSSID, &[0; 68]);
        store.record_crack_sample(BSSID, &[1, 2, 3], &[0; 16], None);

        store.remove(BSSID);

        assert!(store.stats(BSSID).is_none());
        assert_eq!(store.unique_count(BSSID), 0);
        assert_eq!(store.arp_candidate_count(BSSID), 0);
        assert!(store.chop_candidates(BSSID).is_empty());
        assert_eq!(store.broadcast_seen_count(BSSID), 0);
        assert_eq!(store.crack_sample_count(BSSID), 0);
    }

    #[test]
    fn per_bssid_isolation() {
        let mut store = WepCaptureStore::new(10.0);
        store.record("aa:aa:aa:aa:aa:aa", &[1, 1, 1], None);
        store.record("bb:bb:bb:bb:bb:bb", &[1, 1, 1], None);
        assert_eq!(store.unique_count("aa:aa:aa:aa:aa:aa"), 1);
        assert_eq!(store.unique_count("bb:bb:bb:bb:bb:bb"), 1);
    }

    #[test]
    fn record_returns_the_running_stats() {
        // The interface attaches the returned WepStats to the AP once, then
        // relies on later records mutating that same instance in place (the
        // baseline's identity; here the value carries the same count).
        let mut store = WepCaptureStore::new(10.0);
        let first = store.record(BSSID, &[1, 2, 3], None);
        let second = store.record(BSSID, &[4, 5, 6], None);
        assert_eq!(first.unique_ivs, 1);
        assert_eq!(second.unique_ivs, 2);
    }

    #[test]
    fn rate_over_known_span() {
        let mut store = WepCaptureStore::new(10.0);
        store.record(BSSID, &[0, 0, 1], Some(0.0));
        store.record(BSSID, &[0, 0, 2], Some(1.0));
        store.record(BSSID, &[0, 0, 3], Some(2.0));
        // 3 unique IVs across a 2.0s span → 1.5 IV/s.
        assert!((store.rate(BSSID, Some(2.0)) - 1.5).abs() < 1e-9);
    }

    #[test]
    fn rate_decays_when_idle() {
        let mut tracker = RateTracker::new(10.0);
        tracker.mark(0.0);
        tracker.mark(1.0);
        // Long after the window, all events have aged out → zero.
        assert_eq!(tracker.rate(100.0), 0.0);
    }

    #[test]
    fn eta_estimates_remaining_time() {
        let mut store = WepCaptureStore::new(10.0);
        for (index, time) in [0.0, 1.0, 2.0].into_iter().enumerate() {
            store.record(BSSID, &[0, 0, index as u8], Some(time));
        }
        // 3 IVs at 1.5/s; 7 remaining to reach 10 → ~4.67s.
        let eta = store.eta_seconds(BSSID, 10, Some(2.0)).expect("eta");
        assert!((eta - 7.0 / 1.5).abs() < 1e-9);
    }

    #[test]
    fn eta_zero_when_target_reached() {
        let mut store = WepCaptureStore::new(10.0);
        store.record(BSSID, &[0, 0, 1], Some(0.0));
        store.record(BSSID, &[0, 0, 2], Some(1.0));
        assert_eq!(store.eta_seconds(BSSID, 2, Some(1.0)), Some(0.0));
    }

    #[test]
    fn eta_none_when_no_rate() {
        let mut store = WepCaptureStore::new(10.0);
        // No IVs recorded for this BSSID → no rate → can't estimate.
        assert_eq!(store.eta_seconds(BSSID, 10, Some(5.0)), None);
    }

    #[test]
    fn crack_eta_tracks_samples_not_unique_ivs() {
        // The crack ETA must use the SAMPLE rate, not the unique-IV rate:
        // samples (usable IVs) gate cracking and lag unique IVs (the gap =
        // organic traffic). Regression: the UI used to gate on unique IVs,
        // so cracking "should start" at 10k IVs but didn't begin until ~10k
        // samples (often ~2x the IVs).
        let mut store = WepCaptureStore::new(10.0);
        // Lots of unique IVs (fast)...
        for index in 0..20 {
            store.record(
                BSSID,
                &[0, (index / 256) as u8, (index % 256) as u8],
                Some(index as f64 * 0.1),
            );
        }
        // ...but only a few crack samples (slow): 2 samples across a 2.0s
        // span = 1/s.
        store.record_crack_sample(BSSID, &[1, 0, 0], &[0; 16], Some(0.0));
        store.record_crack_sample(BSSID, &[1, 0, 1], &[0; 16], Some(2.0));
        assert!((store.crack_rate(BSSID, Some(2.0)) - 1.0).abs() < 1e-9);
        // 2 samples at 1/s, 8 remaining to reach 10 → 8s (NOT driven by the 20 IVs).
        assert!((store.crack_eta_seconds(BSSID, 10, Some(2.0)).expect("eta") - 8.0).abs() < 1e-9);
    }

    #[test]
    fn crack_eta_none_when_no_samples() {
        let mut store = WepCaptureStore::new(10.0);
        store.record(BSSID, &[0, 0, 1], Some(0.0)); // unique IV but no crack sample
        assert_eq!(store.crack_eta_seconds(BSSID, 10, Some(1.0)), None);
    }

    // ---- ARP replay candidates -------------------------------------------------

    #[test]
    fn arp_candidate_retained_when_size_matches() {
        let mut store = WepCaptureStore::new(10.0);
        let frame = [0u8; 68]; // canonical WEP ARP-request length
        assert!(store.record_broadcast_frame(BSSID, &frame));
        assert_eq!(store.arp_candidate_count(BSSID), 1);
        assert_eq!(store.arp_candidates(BSSID), vec![frame.to_vec()]);
    }

    #[test]
    fn arp_candidate_rejected_on_wrong_size() {
        let mut store = WepCaptureStore::new(10.0);
        assert!(!store.record_broadcast_frame(BSSID, &[0; 100]));
        assert_eq!(store.arp_candidate_count(BSSID), 0);
    }

    #[test]
    fn arp_candidates_stored_both_directions() {
        // We keep ALL ARP-sized broadcast frames regardless of direction: the
        // replay engine re-addresses them and prunes non-yielding ones later.
        let mut store = WepCaptureStore::new(10.0);
        for index in 0..5 {
            let mut frame = vec![0u8; 68];
            frame[0] = index;
            store.record_broadcast_frame(BSSID, &frame);
        }
        assert_eq!(store.arp_candidate_count(BSSID), 5);
    }

    #[test]
    fn arp_ring_capped() {
        let mut store = WepCaptureStore::new(10.0);
        for index in 0..(ARP_RING_MAXLEN + 50) {
            let mut frame = vec![0u8; 68];
            frame[0..2].copy_from_slice(&(index as u16).to_be_bytes());
            store.record_broadcast_frame(BSSID, &frame);
        }
        assert_eq!(store.arp_candidate_count(BSSID), ARP_RING_MAXLEN);
    }

    #[test]
    fn broadcast_seen_counts_all_sizes() {
        let mut store = WepCaptureStore::new(10.0);
        store.record_broadcast_frame(BSSID, &[0; 68]); // stored
        store.record_broadcast_frame(BSSID, &[0; 368]); // wrong size, still 'seen'
        assert_eq!(store.broadcast_seen_count(BSSID), 2);
        assert_eq!(store.arp_candidate_count(BSSID), 1);
    }

    #[test]
    fn chop_candidates_include_non_arp_broadcast_frames() {
        // ChopChop's seed pool is broader than the ARP-replay one: any
        // broadcast WEP data frame of usable size (incl. IP broadcasts) is
        // kept, even though only the ARP-sized one lands in the (replay)
        // ARP ring.
        let mut store = WepCaptureStore::new(10.0);
        store.record_broadcast_frame(BSSID, &[0; 68]); // ARP-sized → both rings
        store.record_broadcast_frame(BSSID, &[0; 90]); // non-ARP IP-ish → chop only
        assert_eq!(store.arp_candidate_count(BSSID), 1); // ARP ring: ARP-sized only
        assert_eq!(store.chop_candidates(BSSID).len(), 2); // chop ring: both
    }

    #[test]
    fn chop_candidates_skip_runts() {
        let mut store = WepCaptureStore::new(10.0);
        store.record_broadcast_frame(BSSID, &[0; CHOP_MIN_LEN - 1]); // too short
        assert!(store.chop_candidates(BSSID).is_empty());
    }

    #[test]
    fn crack_samples_dedup_by_iv() {
        let mut store = WepCaptureStore::new(10.0);
        assert!(store.record_crack_sample(BSSID, &[1, 2, 3], &[0xaa; 16], None));
        assert!(!store.record_crack_sample(BSSID, &[1, 2, 3], &[0xbb; 16], None)); // dup IV
        assert!(store.record_crack_sample(BSSID, &[4, 5, 6], &[0xcc; 16], None));
        assert_eq!(store.crack_sample_count(BSSID), 2);
        assert_eq!(store.crack_samples(BSSID)[0], (vec![1, 2, 3], vec![0xaa; 16]));
    }
}
