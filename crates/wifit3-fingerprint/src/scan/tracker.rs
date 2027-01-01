//! Per-(source, frame-name) IE accumulator that emits only real changes.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use crate::frame::{Frame, FrameIes, IE, IeKey, Value};

use super::Record;

#[derive(Debug, Clone, Default)]
struct StoredIes(Vec<(IeKey, Value)>);

impl StoredIes {
    fn from_frame(ies: &FrameIes) -> Self {
        StoredIes(ies.iter().map(|(key, value)| (key, value.clone())).collect())
    }

    fn get(&self, key: IeKey) -> Option<&Value> {
        self.0.iter().find(|(k, _)| *k == key).map(|(_, value)| value)
    }

    fn insert(&mut self, key: IeKey, value: Value) {
        if let Some(slot) = self.0.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
            return;
        }
        self.0.push((key, value));
    }
}

/// Accumulates decoded IEs per (source, frame name) and returns a Record only on
/// a real change. Pure logic: `observe` never prints. Removals are not reported:
/// a frame simply not carrying an IE this time is not a change, and stored IEs
/// only accumulate.
#[derive(Debug, Default, Clone)]
pub struct Tracker {
    mac: Option<String>,
    stored: BTreeMap<(String, String), StoredIes>,
    emitted: usize,
}

impl Tracker {
    /// `mac_filter` is lower-cased; an empty string disables filtering (no trim,
    /// matching Python `mac_filter.lower() or None`).
    pub fn new(mac_filter: &str) -> Self {
        let lower = mac_filter.to_ascii_lowercase();
        Tracker {
            mac: if lower.is_empty() { None } else { Some(lower) },
            stored: BTreeMap::new(),
            emitted: 0,
        }
    }

    /// Fold one parsed frame into accumulated state. Returns `Some(Record)` when
    /// it is new or changed, else `None`. Frames that are `None`, carry no IEs,
    /// or miss the MAC filter are ignored.
    pub fn observe(&mut self, frame: Option<&Frame>) -> Option<Record> {
        let frame = frame?;
        if frame.ies.is_empty() {
            return None;
        }
        if let Some(mac) = &self.mac {
            if frame.src != *mac && frame.dst != *mac {
                return None;
            }
        }
        let key = (frame.src.clone(), frame.name.clone());
        let stored = match self.stored.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(StoredIes::from_frame(&frame.ies));
                self.emitted += 1;
                return Some(Record::New {
                    src: frame.src.clone(),
                    name: frame.name.clone(),
                    ies: frame.ies.clone(),
                });
            }
            Entry::Occupied(entry) => entry.into_mut(),
        };

        let mut added = Vec::new();
        let mut changed = Vec::new();
        for (ie, value) in frame.ies.iter() {
            match stored.get(ie) {
                None => added.push((ie, value.clone())),
                Some(old) if old != value => changed.push((ie, old.clone(), value.clone())),
                Some(_) => {}
            }
        }
        let mut merged: Vec<(IeKey, Value)> =
            frame.ies.iter().map(|(k, v)| (k, v.clone())).collect();
        // A hidden AP flapping SSID to blank is noise: keep the name (and the
        // stored SSID) unless the blank SSID is a first sight.
        let ssid = IeKey::Ie(IE::Ssid);
        let ssid_blank_flap = changed.iter().any(|(k, _, _)| *k == ssid)
            && matches!(frame.ies.get(ssid), Some(Value::Bytes(b)) if b.is_empty());
        if ssid_blank_flap {
            changed.retain(|(k, _, _)| *k != ssid);
            merged.retain(|(k, _)| *k != ssid);
        }
        for (ie, value) in merged {
            stored.insert(ie, value);
        }
        if added.is_empty() && changed.is_empty() {
            return None;
        }
        self.emitted += 1;
        Some(Record::Diff { src: frame.src.clone(), name: frame.name.clone(), added, changed })
    }

    /// Number of records emitted (new + diff) so far.
    pub fn emitted(&self) -> usize {
        self.emitted
    }

    /// Distinct sources tracked so far.
    pub fn devices(&self) -> usize {
        self.stored.keys().map(|(src, _)| src.as_str()).collect::<BTreeSet<_>>().len()
    }

    /// Stored IE value for `(src, frame name)`; `src` is matched lower-cased.
    pub fn stored_ie(&self, src: &str, name: &str, ie: IeKey) -> Option<&Value> {
        let key = (src.to_ascii_lowercase(), name.to_string());
        self.stored.get(&key).and_then(|ies| ies.get(ie))
    }
}
