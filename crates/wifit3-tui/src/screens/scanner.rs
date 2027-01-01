//! Headless Scanner screen controller: AP cache, sort, filter, selection.

use std::collections::{BTreeMap, BTreeSet};

use wifit3_types::{AccessPoint, Bssid};

use crate::ctx::Ctx;
use crate::events::{Event, Key, Navigation};
use crate::runtime::ControlFlow;
use crate::screen::{Screen, ScreenError, ScreenSnapshot};
use crate::widgets::{EncryptionType, ScanFilter};

pub use super::scanner_sort::SortColumn;
use super::scanner_sort::{compare, move_selected, next_power};

/// Baseline `STALE_DURATION_S`: an AP whose age exceeds this is dimmed stale.
#[allow(dead_code)]
pub const STALE_DURATION_S: f64 = 10.0;
/// Baseline `EVICT_DURATION_S`: an AP at least this old is dropped from the
/// table unless it is the focused BSSID (baseline `_evict_expired_aps`).
pub const EVICT_DURATION_S: f64 = 30.0;
/// Bound on stored nicknames so the map cannot grow without limit.
pub const MAX_NICKNAMES: usize = 64;

/// Age of `ap` in seconds; negative ages clamp to 0.
pub fn ap_age(ap: &AccessPoint, now: f64) -> f64 {
    (now - ap.last_seen).max(0.0)
}

/// Stale dimming rule (baseline `is_stale = age > STALE_DURATION_S`).
#[allow(dead_code)]
pub fn is_stale(ap: &AccessPoint, now: f64) -> bool {
    ap_age(ap, now) > STALE_DURATION_S
}

const BINDINGS: &[(Key, &str)] = &[
    (Key::Up, "scanner:prev"),
    (Key::Down, "scanner:next"),
    (Key::Home, "scanner:top"),
    (Key::End, "scanner:bottom"),
    (Key::Enter, "scanner:open-focus"),
    (Key::Char('v'), "scanner:open-vault"),
    (Key::Char('s'), "scanner:cycle-sort"),
    (Key::Char('o'), "scanner:toggle-sort-dir"),
    (Key::Char('e'), "scanner:cycle-encryption"),
    (Key::Char('p'), "scanner:cycle-power"),
    (Key::Char('h'), "scanner:toggle-hide-silenced"),
];

#[derive(Debug, Clone)]
pub struct ScannerScreen {
    aps: BTreeMap<Bssid, AccessPoint>,
    filter: ScanFilter,
    silenced: BTreeSet<Bssid>,
    nicknames: BTreeMap<Bssid, String>,
    channels: Option<BTreeSet<u8>>,
    sort_column: SortColumn,
    sort_reverse: bool,
    selected: usize,
    status: String,
}

impl Default for ScannerScreen {
    fn default() -> Self {
        Self {
            aps: BTreeMap::new(),
            filter: ScanFilter::default(),
            silenced: BTreeSet::new(),
            nicknames: BTreeMap::new(),
            channels: None,
            sort_column: SortColumn::default(),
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

    pub fn sort_column(&self) -> SortColumn {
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
        rows.sort_by(|a, b| {
            let order = compare(a, b, self.sort_column);
            if self.sort_reverse { order.reverse() } else { order }
        });
        rows
    }

    pub fn selected_ap(&self) -> Option<&AccessPoint> {
        let rows = self.visible();
        if rows.is_empty() {
            return None;
        }
        rows.get(self.selected.min(rows.len() - 1)).copied()
    }

    /// Evict APs that reached `EVICT_DURATION_S`, keeping the BSSID in `keep`
    /// (the focused target). Mirrors baseline `_evict_expired_aps`; returns
    /// the number of APs dropped.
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

    /// Refresh the table: evict expired APs while protecting the currently
    /// selected AP, then clamp the selection.
    pub fn refresh(&mut self, now: f64) -> usize {
        let keep = self.selected_ap().map(|ap| ap.bssid);
        let keep = keep.as_ref();
        self.evict_expired(now, keep)
    }

    fn clamp_selection(&mut self) {
        let len = self.visible().len();
        self.selected = if len == 0 { 0 } else { self.selected.min(len - 1) };
    }

    fn move_selection(&mut self, action: &str) {
        self.selected = move_selected(self.selected, self.visible().len(), action);
    }

    fn cycle_power(&mut self) {
        self.filter.min_signal = next_power(self.filter.min_signal);
        self.clamp_selection();
    }
}

impl Screen for ScannerScreen {
    fn id(&self) -> &'static str {
        "scanner"
    }

    fn bindings(&self) -> &'static [(Key, &'static str)] {
        BINDINGS
    }

    fn handle(&mut self, ctx: &mut Ctx<'_>, event: Event) -> Result<ControlFlow, ScreenError> {
        let Event::Action(action) = event else {
            return Ok(ControlFlow::Continue);
        };
        match action.as_str() {
            "scanner:prev" | "scanner:next" | "scanner:top" | "scanner:bottom" => {
                self.move_selection(&action);
            }
            "scanner:cycle-sort" => {
                self.sort_column = self.sort_column.next();
                self.clamp_selection();
                self.status = format!("sort {}", self.sort_column.label());
            }
            "scanner:toggle-sort-dir" => {
                self.sort_reverse = !self.sort_reverse;
                self.clamp_selection();
                self.status = if self.sort_reverse { "sort desc" } else { "sort asc" }.to_string();
            }
            "scanner:cycle-encryption" => {
                self.filter.encryption = self.filter.encryption.next();
                self.selected = 0;
                self.status = format!("encrypt {}", self.filter.encryption.label());
            }
            "scanner:cycle-power" => {
                self.cycle_power();
                self.status = match self.filter.min_signal {
                    Some(value) => format!("power >{value}"),
                    None => "power all".to_string(),
                };
            }
            "scanner:toggle-hide-silenced" => {
                self.filter.hide_silenced = !self.filter.hide_silenced;
                self.clamp_selection();
                self.status =
                    if self.filter.hide_silenced { "hide silenced" } else { "show silenced" }
                        .to_string();
            }
            "scanner:open-focus" => {
                if self.selected_ap().is_some() {
                    self.status = "opening focus".to_string();
                    ctx.navigate(Navigation::Push("focus"))
                        .map_err(|error| ScreenError::failed(self.id(), error.to_string()))?;
                } else {
                    self.status = "no AP selected".to_string();
                }
            }
            "scanner:open-vault" => {
                self.status = "opening vault".to_string();
                ctx.navigate(Navigation::Push("vault"))
                    .map_err(|error| ScreenError::failed(self.id(), error.to_string()))?;
            }
            _ => {}
        }
        Ok(ControlFlow::Continue)
    }

    fn snapshot(&self) -> ScreenSnapshot {
        let rows = self.visible();
        let mut snapshot = ScreenSnapshot::new(self.id(), "Scanner");
        snapshot = snapshot.with_line(format!(
            "sort={} dir={} enc={} power={:?} hide_silenced={} selected={} status={}",
            self.sort_column.label(),
            if self.sort_reverse { "desc" } else { "asc" },
            self.filter.encryption.label(),
            self.filter.min_signal,
            self.filter.hide_silenced,
            self.selected,
            self.status
        ));
        for (index, ap) in rows.iter().enumerate() {
            let cursor = if index == self.selected { ">" } else { " " };
            let ssid = ap.ssid.as_deref().unwrap_or("<hidden>");
            snapshot = snapshot.with_line(format!(
                "{cursor} {} {} ch{} sig{} [{}]",
                ap.bssid,
                ssid,
                ap.channel.get(),
                ap.signal(),
                EncryptionType::from_ap(ap).label()
            ));
        }
        snapshot
    }
}

#[cfg(test)]
mod tests;
