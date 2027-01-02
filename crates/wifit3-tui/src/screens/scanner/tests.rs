use super::*;
use wifit3_types::AccessPoint;

fn bssid_of(index: usize) -> String {
    format!("00:00:00:00:00:{index:02x}")
}

fn bssid(index: usize) -> Bssid {
    Bssid::parse(&bssid_of(index)).expect("bssid")
}

fn ap_with_last_seen(index: usize, last_seen: f64) -> AccessPoint {
    let mut ap = AccessPoint::new(bssid(index));
    ap.last_seen = last_seen;
    ap
}

fn clock() -> f64 {
    1_000_000.0
}

#[test]
fn ap_age_clamps_negative_and_is_stale_follows_baseline() {
    let ap = ap_with_last_seen(1, clock() - 5.0);
    assert_eq!(ap_age(&ap, clock()), 5.0);
    assert!(!is_stale(&ap, clock()));
    let old = ap_with_last_seen(2, clock() - STALE_DURATION_S - 0.5);
    assert!(is_stale(&old, clock()));
    let future = ap_with_last_seen(3, clock() + 1.0);
    assert_eq!(ap_age(&future, clock()), 0.0);
}

#[test]
fn evict_expired_drops_old_aps_and_keeps_kept_bssid() {
    let now = clock();
    let mut screen = ScannerScreen::new();
    for index in 0..3 {
        screen.add_ap(ap_with_last_seen(index, now - 100.0));
    }
    screen.set_nickname(bssid(0), Some("n0"));
    screen.set_nickname(bssid(1), Some("n1"));
    let dropped = screen.evict_expired(now, Some(&bssid(1)));
    assert_eq!(dropped, 2);
    assert_eq!(screen.aps().count(), 1);
    let kept = screen.aps().next().expect("kept ap");
    assert_eq!(kept.bssid, bssid(1));
    assert!(screen.nickname(&bssid(0)).is_none(), "nickname of dropped ap");
    assert_eq!(screen.nickname(&bssid(1)), Some("n1"));
}

#[test]
fn evict_expired_without_keep_drops_all_expired() {
    let now = clock();
    let mut screen = ScannerScreen::new();
    screen.add_ap(ap_with_last_seen(0, now - 100.0));
    screen.add_ap(ap_with_last_seen(1, clock()));
    let dropped = screen.evict_expired(now, None);
    assert_eq!(dropped, 1);
    assert_eq!(screen.aps().count(), 1);
}

#[test]
fn refresh_keeps_the_only_ap_even_when_expired() {
    let now = clock();
    let mut screen = ScannerScreen::new();
    screen.add_ap(ap_with_last_seen(0, now - 100.0));
    let dropped = screen.refresh(now);
    assert_eq!(dropped, 0, "refresh protects the selected ap");
    assert_eq!(screen.aps().count(), 1);
}

#[test]
fn nickname_cap_bounds_new_entries() {
    let mut screen = ScannerScreen::new();
    for index in 0..MAX_NICKNAMES {
        screen.set_nickname(bssid(index), Some("n"));
    }
    let extra = bssid(MAX_NICKNAMES);
    screen.set_nickname(extra, Some("overflow"));
    assert!(screen.nickname(&extra).is_none(), "cap enforced");
    let first = bssid(0);
    screen.set_nickname(first, Some("renamed"));
    assert_eq!(screen.nickname(&first), Some("renamed"), "existing entries update");
}
