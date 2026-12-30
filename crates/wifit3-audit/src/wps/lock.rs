//! WPS lockout detection + adaptive backoff (`campaigns/wps/lock.py`).
//!
//! Two lock signals, mirroring bully:
//! * the AP-Setup-Locked IE in beacons (`AccessPoint::wps_locked`), and
//! * a heuristic: N consecutive setup rejections / NACKs before the AP ever
//!   judges a PIN half (for APs that lock silently and never set the IE).
//!
//! Backoff is measured, not a blind constant: we time how long the AP stays
//! locked and bias the next wait toward that, so a fleet of differently
//! behaving routers each settle to their own real lockout period.

use std::time::Instant;

/// Lockout strike counter plus measured backoff.
#[derive(Debug, Clone)]
pub struct LockTracker {
    /// Consecutive rejects (before the AP judges a PIN half) treated as a silent lock.
    pub strike_threshold: u32,
    /// Backoff bounds (seconds). Start conservative; learn from there.
    pub min_wait: f64,
    pub max_wait: f64,
    pub initial_wait: f64,
    pub strikes: u32,
    locked_since: Option<Instant>,
    observed_durations: Vec<f64>,
}

impl Default for LockTracker {
    fn default() -> Self {
        Self {
            strike_threshold: 3,
            min_wait: 30.0,
            max_wait: 360.0,
            initial_wait: 60.0,
            strikes: 0,
            locked_since: None,
            observed_durations: Vec::new(),
        }
    }
}

impl LockTracker {
    /// Baseline `LockTracker(min_wait=..., max_wait=..., initial_wait=...)`;
    /// override the public `strike_threshold` field for a custom heuristic.
    pub fn new(min_wait: f64, max_wait: f64, initial_wait: f64) -> Self {
        Self { min_wait, max_wait, initial_wait, ..Self::default() }
    }

    /// A PIN half got decided (M5 or NACK): real progress, not a lock.
    pub fn note_progress(&mut self) {
        self.strikes = 0;
    }

    pub fn note_reject_before_pin_answer(&mut self) {
        self.strikes += 1;
    }

    /// AP explicitly signalled WPS Setup-Locked (WSC config_error 15): lock at
    /// once, rather than waiting for the silent-lock strike heuristic.
    pub fn note_setup_locked(&mut self) {
        self.strikes = self.strike_threshold;
    }

    pub fn is_locked(&self, beacon_locked: bool) -> bool {
        beacon_locked || self.strikes >= self.strike_threshold
    }

    pub fn begin_lock(&mut self) {
        if self.locked_since.is_none() {
            self.locked_since = Some(Instant::now());
        }
    }

    pub fn end_lock(&mut self) {
        if let Some(since) = self.locked_since.take() {
            self.observed_durations.push(since.elapsed().as_secs_f64());
        }
        self.strikes = 0;
    }

    /// True once at least one lock duration has been measured on this AP
    /// (the baseline's `has_observed`): the first soft-lock backoff is an
    /// untested guess, so callers cap it to a probe window.
    pub fn has_observed(&self) -> bool {
        !self.observed_durations.is_empty()
    }

    /// The lock durations measured so far (the baseline's `_observed_durations`),
    /// for tests and the adaptive-backoff inspection.
    pub fn observed_durations(&self) -> &[f64] {
        &self.observed_durations
    }

    /// Seconds to wait before re-checking. Biased toward the longest lock
    /// we've actually observed on this AP, clamped to `[min_wait, max_wait]`.
    pub fn backoff(&self) -> f64 {
        let learned = match self.observed_durations.iter().copied().fold(None, |max, d| {
            Some(match max {
                Some(current) if current >= d => current,
                _ => d,
            })
        }) {
            Some(longest) => longest * 1.1,
            None => self.initial_wait,
        };
        self.min_wait.max(self.max_wait.min(learned))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_backoff_grows_with_observation() {
        let mut tracker = LockTracker::new(30.0, 360.0, 60.0);
        assert_eq!(tracker.backoff(), 60.0);
        tracker.begin_lock();
        tracker.observed_durations.push(120.0);
        tracker.end_lock();
        let backoff = tracker.backoff();
        assert!((130.0..=140.0).contains(&backoff), "learned backoff {backoff}");
    }

    #[test]
    fn strikes_and_setup_locked_lock_immediately() {
        let mut tracker = LockTracker::default();
        assert!(!tracker.is_locked(false));
        tracker.note_reject_before_pin_answer();
        tracker.note_reject_before_pin_answer();
        assert!(!tracker.is_locked(false));
        tracker.note_reject_before_pin_answer();
        assert!(tracker.is_locked(false));
        tracker.note_progress();
        assert!(!tracker.is_locked(false));
        tracker.note_setup_locked();
        assert!(tracker.is_locked(false));
        assert!(tracker.is_locked(true));
    }

    #[test]
    fn backoff_clamps_to_bounds() {
        let mut tracker = LockTracker::new(30.0, 100.0, 60.0);
        tracker.begin_lock();
        tracker.observed_durations.push(500.0);
        tracker.end_lock();
        assert_eq!(tracker.backoff(), 100.0);
        let tracker = LockTracker::new(40.0, 100.0, 10.0);
        assert_eq!(tracker.backoff(), 40.0);
    }
}
