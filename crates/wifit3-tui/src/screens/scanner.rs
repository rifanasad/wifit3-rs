//! Headless Scanner screen controller: AP cache, sort, filter, selection.

pub use super::scanner_sort::SortColumn;
#[allow(unused_imports)]
pub use wifit3_types::{AccessPoint, Bssid};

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

mod diff;
mod rows;
mod screen;
mod state;

pub use diff::{APTable, RowChange, RowsReport};
pub use rows::{APRow, Column, RowExtras};
pub use state::ScannerScreen;

#[cfg(test)]
#[path = "scanner/tests.rs"]
mod tests;
