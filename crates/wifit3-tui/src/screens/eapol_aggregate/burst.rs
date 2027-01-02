//! Per-client burst buffering: message aggregation, direction labels and the
//! missing-message verdict (`eapol_aggregate.py` `_MsgAgg`/`_Burst`/helpers).

use std::collections::BTreeMap;

use super::frame::EapolFrameSeen;

/// AP is always drawn on the left; the arrow shows the frame's direction.
pub fn dir_label(msg_num: u8) -> &'static str {
    match msg_num {
        1 | 3 => "AP→Client",
        2 | 4 => "AP←Client",
        _ => "?",
    }
}

/// How "complete" a frame is, used to pick the representative when a message
/// is aggregated, so `M1 ×20` shows the best M1 actually seen (not a synthetic
/// OR of fields across frames).
fn field_score(ev: &EapolFrameSeen) -> u8 {
    let pmkid = u8::from(ev.has_pmkid == Some(true));
    u8::from(ev.has_nonce) + u8::from(ev.has_mic) + u8::from(ev.eapol_complete) + pmkid
}

/// One message number's aggregation: the most-complete representative frame
/// plus how many frames arrived.
#[derive(Debug, Clone)]
pub struct MsgAgg {
    pub rep: EapolFrameSeen,
    pub count: usize,
}

impl MsgAgg {
    pub fn new(rep: EapolFrameSeen) -> Self {
        Self { rep, count: 1 }
    }

    pub fn merge(&mut self, ev: &EapolFrameSeen) {
        self.count += 1;
        if field_score(ev) > field_score(&self.rep) {
            self.rep = ev.clone();
        }
    }
}

/// One client's buffered frames until flush (capture, settle timeout, or reset).
#[derive(Debug, Clone, Default)]
pub struct Burst {
    pub last_ts: f64,
    /// msg_num -> aggregation. A `BTreeMap` (sorted) instead of Python's
    /// insertion-ordered dict so flush order is deterministic; rendering sorts
    /// by message number anyway.
    pub msgs: BTreeMap<u8, MsgAgg>,
}

impl Burst {
    pub fn add(&mut self, ev: &EapolFrameSeen, now: f64) {
        self.last_ts = now;
        match self.msgs.get_mut(&ev.msg_num) {
            None => {
                self.msgs.insert(ev.msg_num, MsgAgg::new(ev.clone()));
            }
            Some(agg) => agg.merge(ev),
        }
    }
}

/// A crackable pair needs an ANonce donor (M1/M3) and a MIC keystone (M2/M4).
pub fn missing_message(burst: &Burst) -> &'static str {
    let nums: Vec<u8> = burst.msgs.keys().copied().collect();
    if !nums.iter().any(|m| matches!(m, 2 | 4)) {
        "Missing M2"
    } else if !nums.iter().any(|m| matches!(m, 1 | 3)) {
        "Missing M1"
    } else {
        "No usable pair"
    }
}

/// `M{n}`, `M{n} ×{count}` when repeated, `EAPOL?` when unclassified (0).
pub fn msg_label(msg_num: u8, count: usize) -> String {
    let base = if msg_num == 0 { "EAPOL?".to_string() } else { format!("M{msg_num}") };
    if count > 1 { format!("{base} ×{count}") } else { base }
}
