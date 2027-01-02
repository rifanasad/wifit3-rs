//! Deferred, per-client aggregation of EAPOL frames into one handshake tree.
//!
//! The granular capture detector surfaces every EAPOL frame the instant it lands;
//! logged raw that's a wall of near-duplicate `M1 …` lines during a deauth
//! storm. This aggregator buffers a client's frames and emits one tidy tree
//! instead (port of `ui/eapol_aggregate.py`, plain text + injected clock):
//!
//! ```text
//! 4-Way Handshake · Client: aa:bb:cc:dd:ee:ff
//!  ├─► M1 ×20 (AP→Client) ANonce✓ PMKID✓
//!  ├─► M2     (AP←Client) SNonce✓ MIC✓ EAPOL✓
//!  └─► ✓ Handshake captured (M1+M2)
//! ```
//!
//! Flush policy (chosen with the user in the baseline):
//! * **First crackable pair → flush immediately.** The win shows the instant the
//!   handshake is crackable, usually at M2, *before* M4.
//! * **Then suppress that client until a new ANonce instance completes.** A
//!   genuine re-handshake re-announces (`capture ×2`).
//! * **Partial bursts** flush after `settle_s` of quiet with no verdict leaf, so
//!   a client spamming M1 is still surfaced once.
//!
//! Pure + clock-injected (`now` is passed in), so it unit-tests with no UI and
//! no hardware; side effects (saving the .pcap) stay in the screen lane.

mod burst;
mod frame;
mod render;

#[cfg(test)]
mod tests;

pub use frame::{
    EapolFrameSeen, HandshakeCaptured, eapol_fields, saved_psk_badge, saved_psk_note, short_sta,
    tick_mark,
};

use std::collections::{BTreeMap, HashMap, HashSet};

use burst::Burst;
use render::{render_reannounce, render_tree};

/// Default quiet period (seconds) before a partial burst flushes.
pub const DEFAULT_SETTLE_S: f64 = 3.0;

/// Buffers EAPOL frames per client and renders handshake trees on a deferred
/// schedule. The screen feeds it events + `now` and logs whatever it returns;
/// [`EapolAggregator::tick`] must be called each UI tick to flush settled
/// partials.
#[derive(Debug, Clone)]
pub struct EapolAggregator {
    settle_s: f64,
    bursts: BTreeMap<String, Burst>,
    /// Clients whose handshake already announced.
    captured: HashSet<String>,
    /// Client -> number of instances announced.
    instances: HashMap<String, usize>,
}

impl Default for EapolAggregator {
    fn default() -> Self {
        Self::new()
    }
}

impl EapolAggregator {
    pub fn new() -> Self {
        Self {
            settle_s: DEFAULT_SETTLE_S,
            bursts: BTreeMap::new(),
            captured: HashSet::new(),
            instances: HashMap::new(),
        }
    }

    /// Override the settle period (seconds of quiet before a partial flushes).
    pub fn with_settle(mut self, settle_s: f64) -> Self {
        self.settle_s = settle_s;
        self
    }

    /// Drop all state: on a target switch (the new AP starts fresh).
    pub fn reset(&mut self) {
        self.bursts.clear();
        self.captured.clear();
        self.instances.clear();
    }

    /// Buffer a new EAPOL frame, unless its client is already captured (then
    /// we suppress until a new instance completes).
    pub fn on_eapol(&mut self, ev: &EapolFrameSeen, now: f64) {
        if self.captured.contains(&ev.client_mac) {
            return;
        }
        self.bursts.entry(ev.client_mac.clone()).or_default().add(ev, now);
    }

    /// A crackable pair completed (one HANDSHAKE per instance). First time for
    /// a client → flush its buffered tree with the verdict (and the screen's
    /// `save_hint` as the closing leaf); afterwards → a compact `×N`
    /// re-announce. Returns the plain-text lines to log now.
    pub fn on_handshake(
        &mut self,
        ev: &HandshakeCaptured,
        save_hint: Option<&str>,
        psk_badge: Option<&str>,
    ) -> Vec<String> {
        let count = self.instances.entry(ev.client_mac.clone()).or_insert(0);
        *count += 1;
        let instance = *count;
        if !self.captured.contains(&ev.client_mac) {
            self.captured.insert(ev.client_mac.clone());
            let burst = self.bursts.remove(&ev.client_mac).unwrap_or_default();
            return render_tree(
                &ev.client_mac,
                &burst,
                Some(ev),
                instance,
                save_hint,
                None,
                psk_badge,
            );
        }
        render_reannounce(&ev.client_mac, ev, instance)
    }

    /// Flush per-client bursts quiet for >= `settle_s`. `uncrackable_for(mac)`
    /// supplies a reason (SAE/FT/…) to close a real-but-uncrackable handshake's
    /// tree. Clients flush in sorted-MAC order (typed difference from the
    /// baseline's insertion order, for deterministic output).
    pub fn tick(
        &mut self,
        now: f64,
        mut uncrackable_for: impl FnMut(&str) -> Option<String>,
    ) -> Vec<Vec<String>> {
        let stale: Vec<String> = self
            .bursts
            .iter()
            .filter(|(_, burst)| now - burst.last_ts >= self.settle_s)
            .map(|(mac, _)| mac.clone())
            .collect();
        let mut out = Vec::new();
        for mac in stale {
            let burst = self.bursts.remove(&mac).expect("stale mac came from bursts");
            let reason = uncrackable_for(&mac);
            out.push(render_tree(&mac, &burst, None, 0, None, reason.as_deref(), None));
        }
        out
    }
}
