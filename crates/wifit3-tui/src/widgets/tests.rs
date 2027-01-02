use super::*;
use wifit3_types::{AccessPoint, Bssid};

fn ap(ssid: &str, bssid: &str, signal: i32) -> AccessPoint {
    let mut ap = AccessPoint::new(Bssid::parse(bssid).expect("bssid")).with_ssid(Some(ssid));
    ap.signal_by_card.insert("card0".to_string(), signal);
    ap
}

#[test]
fn encryption_buckets_follow_rsn_evidence() {
    let mut wpa3 = ap("A", "00:00:00:00:00:01", -50);
    wpa3.wpa3 = true;
    assert_eq!(EncryptionType::from_ap(&wpa3), EncryptionType::Wpa3);
    wpa3.transition_mode = true;
    assert_eq!(EncryptionType::from_ap(&wpa3), EncryptionType::Wpa3Transition);

    let mut wpa2 = ap("B", "00:00:00:00:00:02", -50);
    wpa2.akms.push("PSK".to_string());
    assert_eq!(EncryptionType::from_ap(&wpa2), EncryptionType::Wpa2);

    let mut wep = ap("C", "00:00:00:00:00:03", -50);
    wep.encryption = "WEP".to_string();
    assert_eq!(EncryptionType::from_ap(&wep), EncryptionType::Wep);

    let open = ap("D", "00:00:00:00:00:04", -50);
    assert_eq!(EncryptionType::from_ap(&open), EncryptionType::Open);
}

#[test]
fn text_matches_single_char_tokens_only_hit_ssid() {
    assert!(text_matches("c", "aa:bb:cc:dd:ee:ff", Some("cafe")));
    assert!(!text_matches("c", "cc:bb:cc:dd:ee:ff", None));
    assert!(!text_matches("c", "cc:bb:cc:dd:ee:ff", Some("butter")));
    assert!(text_matches("cc:bb", "AA:CC:BB:DD:EE:FF", None));
    assert!(text_matches("cafe net", "00:00:00:00:00:01", Some("Cafe Net")));
    assert!(!text_matches("cafe nope", "00:00:00:00:00:01", Some("Cafe Net")));
}

#[test]
fn scan_filter_combines_predicates() {
    let mut hidden = ap("Hidden", "00:00:00:00:00:05", -70);
    hidden.ssid = None;
    hidden.ssid_bytes = None;
    hidden.ssid_displayable = None;
    assert!(hidden.is_hidden());

    let mut filter = ScanFilter::default();
    assert!(filter.matches(&hidden, false, Some("nick"), Some("guessed")));
    assert!(filter.matches(&hidden, false, Some("nick"), None)); // baseline quirk: no names matches
    filter.text = "guessed".to_string();
    assert!(filter.matches(&hidden, false, Some("nick"), Some("guessed")));
    filter.text = "nick".to_string();
    assert!(filter.matches(&hidden, false, Some("nick"), Some("guessed")));
    filter.hide_silenced = true;
    assert!(!filter.matches(&hidden, true, Some("nick"), Some("guessed")));
    let mut weak = ap("Strong", "00:00:00:00:00:06", -80);
    weak.ssid = None;
    filter.hide_silenced = false;
    filter.text.clear();
    filter.min_signal = Some(-80);
    assert!(!filter.matches(&weak, false, None, None));
    filter.min_signal = Some(-90);
    assert!(filter.matches(&weak, false, None, None));
}

#[test]
fn encryption_filter_cycles_and_classifies_channels() {
    let mut filter = EncryptionFilter::All;
    for expected in [
        EncryptionFilter::Open,
        EncryptionFilter::Wep,
        EncryptionFilter::Wpa,
        EncryptionFilter::Wpa3Transition,
        EncryptionFilter::Wpa3,
        EncryptionFilter::All,
    ] {
        filter = filter.next();
        assert_eq!(filter, expected);
    }
    assert_eq!(EncryptionFilter::All.prev(), EncryptionFilter::Wpa3);
    assert!(EncryptionFilter::All.matches(&ap("x", "00:00:00:00:00:07", -50)));
    assert!(is_dfs_channel(52));
    assert!(!is_dfs_channel(36));
    assert!(format_channel_label(6).contains("2.4 GHz"));
    assert!(format_channel_label(60).contains("DFS"));
    assert!(format_channel_label(149).contains("5 GHz"));
}

#[test]
fn toast_queue_bounds_priority_and_expiry() {
    let mut queue = ToastQueue::new(2);
    let a = queue.push(ToastLevel::Info, "a", None);
    let b = queue.push(ToastLevel::Info, "b", None);
    assert!(queue.contains(a));
    assert!(queue.contains(b));
    let c = queue.push(ToastLevel::Error, "c", Some(5));
    assert_eq!(queue.len(), 2);
    assert!(queue.contains(c));
    assert!(!queue.contains(a), "oldest lowest-priority evicted");
    let d = queue.push(ToastLevel::Info, "d", None);
    assert!(queue.contains(d), "newest info survives");
    assert!(!queue.contains(b), "oldest lowest-priority info evicted first");
    assert!(queue.contains(c));
    assert_eq!(queue.snapshot_lines().len(), 2);
    queue.expire(5);
    assert!(!queue.contains(c), "expired error dropped");
    assert!(queue.contains(d));
    queue.expire(4);
    assert!(queue.contains(d), "non-expiring toast stays");
    assert_eq!(queue.capacity(), 2);
    assert!(ToastLevel::Error.label() == "error");
}
