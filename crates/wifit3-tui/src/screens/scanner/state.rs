use std::collections::{BTreeMap, BTreeSet};

use wifit3_types::{AccessPoint, Bssid};

use crate::widgets::ScanFilter;

use super::super::scanner_sort::{compare, move_selected, next_power};
use super::{EVICT_DURATION_S, MAX_NICKNAMES, ap_age};

#[derive(Debug, Clone)]
pub struct ScannerScreen {
    pub(crate) aps: BTreeMap<Bssid, AccessPoint>,
    pub(crate) filter: ScanFilter,
    pub(crate) silenced: BTreeSet<Bssid>,
    pub(crate) nicknames: BTreeMap<Bssid, String>,
    pub(crate) channels: Option<BTreeSet<u8>>,
    pub(crate) sort_column: super::SortColumn,
    pub(crate) sort_reverse: bool,
    pub(crate) selected: usize,
    pub(crate) status: String,
}

impl Default for ScannerScreen {
    fn default() -> Self {
        Self {
            aps: BTreeMap::new(),
            filter: ScanFilter::default(),
            silenced: BTreeSet::new(),
            nicknames: BTreeMap::new(),
            channels: None,
            sort_column: super::SortColumn::default(),
            sort_reverse: true,
            selected: 0,
            status: String::new(),
        }
    }
}

impl ScannerScreen {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_ap(&mut self, ap: AccessPoint) {
        self.aps.insert(ap.bssid, ap);
    }

    pub fn set_aps(&mut self, aps: impl IntoIterator<Item = AccessPoint>) {
        self.aps.clear();
        for ap in aps {
            self.add_ap(ap);
        }
        self.selected = 0;
    }

    pub fn aps(&self) -> impl Iterator<Item = &AccessPoint> {
        self.aps.values()
    }

    pub fn filter(&self) -> &ScanFilter {
        &self.filter
    }

    pub fn set_filter_text(&mut self, text: impl Into<String>) {
        self.filter.text = text.into();
        self.selected = 0;
    }

    pub fn set_channel_filter(&mut self, channels: Option<BTreeSet<u8>>) {
        self.channels = channels;
        self.selected = 0;
    }

    pub fn set_silenced(&mut self, bssid: Bssid, silenced: bool) {
        if silenced {
            self.silenced.insert(bssid);
        } else {
            self.silenced.remove(&bssid);
        }
    }

    pub fn is_silenced(&self, bssid: Bssid) -> bool {
        self.silenced.contains(&bssid)
    }

    pub fn set_nickname(&mut self, bssid: Bssid, nickname: Option<&str>) {
        match nickname {
            Some(name) if !name.is_empty() => {
                if !self.nicknames.contains_key(&bssid) && self.nicknames.len() >= MAX_NICKNAMES {
                    return;
                }
                self.nicknames.insert(bssid, name.to_string());
            }
            _ => {
                self.nicknames.remove(&bssid);
            }
        }
    }

    pub fn nickname(&self, bssid: &Bssid) -> Option<&str> {
        self.nicknames.get(bssid).map(String::as_str)
    }

    pub fn sort_column(&self) -> super::SortColumn {
        self.sort_column
    }

    pub fn sort_reverse(&self) -> bool {
        self.sort_reverse
    }

    pub fn selected_index(&self) -> usize {
        self.selected
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn visible(&self) -> Vec<&AccessPoint> {
        let mut rows: Vec<&AccessPoint> = self
            .aps
            .values()
            .filter(|ap| {
                if let Some(channels) = &self.channels {
                    if !channels.contains(&ap.channel.get()) {
                        return false;
                    }
                }
                let nickname = self.nicknames.get(&ap.bssid).map(String::as_str);
                self.filter.matches(ap, self.silenced.contains(&ap.bssid), nickname, None)
            })
            .collect();
        // The comparator bakes the direction into its keys (baseline
        // `resort`: `sorted(key=sort_key(row, reverse), reverse=reverse)`),
        // so blanks sink and the stronger signal wins ties in both directions.
        rows.sort_by(|a, b| compare(a, b, self.sort_column, self.sort_reverse));
        rows
    }

    pub fn selected_ap(&self) -> Option<&AccessPoint> {
        let rows = self.visible();
        if rows.is_empty() {
            return None;
        }
        rows.get(self.selected.min(rows.len() - 1)).copied()
    }

    pub fn evict_expired(&mut self, now: f64, keep: Option<&Bssid>) -> usize {
        let mut to_drop: Vec<Bssid> = Vec::new();
        for (bssid, ap) in self.aps.iter() {
            if ap_age(ap, now) < EVICT_DURATION_S {
                continue;
            }
            let protected = keep.is_some_and(|kept| kept == bssid);
            if !protected {
                to_drop.push(*bssid);
            }
        }
        for bssid in &to_drop {
            self.aps.remove(bssid);
            self.nicknames.remove(bssid);
        }
        if !to_drop.is_empty() {
            self.clamp_selection();
        }
        to_drop.len()
    }

    pub fn refresh(&mut self, now: f64) -> usize {
        let keep = self.selected_ap().map(|ap| ap.bssid);
        let keep = keep.as_ref();
        self.evict_expired(now, keep)
    }

    pub(crate) fn clamp_selection(&mut self) {
        let len = self.visible().len();
        self.selected = if len == 0 { 0 } else { self.selected.min(len - 1) };
    }

    pub(crate) fn move_selection(&mut self, action: &str) {
        self.selected = move_selected(self.selected, self.visible().len(), action);
    }

    pub(crate) fn cycle_power(&mut self) {
        self.filter.min_signal = next_power(self.filter.min_signal);
        self.clamp_selection();
    }
}
