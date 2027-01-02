//! Beacon-rate sampler (baseline `beacon_rate`, focus_model.py:123-131).

use std::collections::VecDeque;

use wifit3_types::AccessPoint;

/// Windowed beacon rate plus the cumulative beacon count.
///
/// `samples` accumulates `(timestamp, beacon_count)` pairs and is owned by
/// the caller (the baseline's `deque`). `now` is the injected clock; the
/// window is `window_s` (baseline default 5 s).
pub fn beacon_rate(
    ap: &AccessPoint,
    samples: &mut VecDeque<(f64, u64)>,
    now: f64,
    window_s: f64,
) -> (Option<f64>, u64) {
    samples.push_back((now, ap.beacons));
    while samples.len() > 1 && now - samples.front().expect("non-empty").0 > window_s {
        samples.pop_front();
    }
    let (oldest_t, oldest_n) = samples.front().expect("at least one sample");
    let span = now - oldest_t;
    let rate = if span >= 1.0 {
        Some(((ap.beacons.saturating_sub(*oldest_n)) as f64) / span)
    } else {
        None
    };
    (rate, ap.beacons)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use wifit3_types::Bssid;

    fn ap_with_beacons(beacons: u64) -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse("00:11:22:33:44:55").expect("bssid"));
        ap.beacons = beacons;
        ap
    }

    #[test]
    fn beacon_rate_returns_none_below_one_second_span() {
        let ap = ap_with_beacons(5);
        let mut samples = VecDeque::new();
        let (rate, total) = beacon_rate(&ap, &mut samples, 10.0, 5.0);
        assert_eq!(rate, None);
        assert_eq!(total, 5);
    }

    #[test]
    fn beacon_rate_gate_and_cumulative_count() {
        let mut ap = ap_with_beacons(0);
        let mut samples = VecDeque::new();
        let (rate, total) = beacon_rate(&ap, &mut samples, 0.0, 5.0);
        assert_eq!(rate, None);
        assert_eq!(total, 0);
        ap.beacons = 4;
        let (rate, total) = beacon_rate(&ap, &mut samples, 2.0, 5.0);
        assert_eq!(rate, Some(2.0));
        assert_eq!(total, 4);
    }

    #[test]
    fn beacon_rate_evicts_samples_older_than_window() {
        let mut ap = ap_with_beacons(0);
        let mut samples = VecDeque::new();
        beacon_rate(&ap, &mut samples, 0.0, 5.0);
        ap.beacons = 3;
        beacon_rate(&ap, &mut samples, 2.0, 5.0);
        ap.beacons = 7;
        let (rate, total) = beacon_rate(&ap, &mut samples, 7.0, 5.0);
        assert_eq!(total, 7);
        assert_eq!(rate, Some(0.8));
    }
}
