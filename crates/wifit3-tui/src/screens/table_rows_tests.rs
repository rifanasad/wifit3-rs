use super::*;
use wifit3_types::{Bssid, CaptureType, PersistedCapture, Timestamp};

fn cap(
    ct: CaptureType,
    ssid: Option<&str>,
    bssid: &str,
    path: &str,
    value: Option<&str>,
    pin: Option<String>,
) -> PersistedCapture {
    PersistedCapture {
        capture_type: ct,
        timestamp: Timestamp::new(1),
        path: path.to_string(),
        bssid: Bssid::parse(bssid).expect("bssid"),
        value: value.map(str::to_string),
        ssid: ssid.map(str::to_string),
        pin,
        ssid_bytes: None,
    }
}

fn psk(ssid: &str, bssid: &str) -> PersistedCapture {
    cap(CaptureType::WpaPsk, Some(ssid), bssid, "captures/x.pcap", Some("hunter22"), None)
}

fn wep(ssid: &str, bssid: &str) -> PersistedCapture {
    cap(CaptureType::Wep, Some(ssid), bssid, "captures/y.pcap", None, None)
}

fn wps_pin(bssid: &str) -> PersistedCapture {
    cap(CaptureType::WpsPin, None, bssid, "captures/pin.pcap", None, Some("1234".to_string()))
}

#[test]
fn psk_wep_and_pin_predicates() {
    assert!(has_psk(&[psk("Home", "aa:bb:cc:dd:ee:ff")]));
    assert!(!has_wep_key(&[psk("Home", "aa:bb:cc:dd:ee:ff")]));
    assert!(!has_wps_pin(&[psk("Home", "aa:bb:cc:dd:ee:ff")]));
    assert!(has_wep_key(&[wep("Cafe", "aa:bb:cc:dd:ee:01")]));
    assert!(!has_psk(&[wep("Cafe", "aa:bb:cc:dd:ee:01")]));
    assert!(has_wps_pin(&[wps_pin("aa:bb:cc:dd:ee:02")]));
    assert!(!has_wps_pin(&[psk("Home", "aa:bb:cc:dd:ee:ff")]));
}

#[test]
fn tab_matches_follows_capture_kinds() {
    let psk_cap = psk("Home", "aa:bb:cc:dd:ee:ff");
    let wep_cap = wep("Cafe", "aa:bb:cc:dd:ee:01");
    assert!(tab_matches(VaultTab::All, std::slice::from_ref(&psk_cap)));
    assert!(tab_matches(VaultTab::Psk, std::slice::from_ref(&psk_cap)));
    assert!(!tab_matches(VaultTab::Psk, std::slice::from_ref(&wep_cap)));
    assert!(tab_matches(VaultTab::Wep, std::slice::from_ref(&wep_cap)));
    assert!(!tab_matches(VaultTab::Wep, std::slice::from_ref(&psk_cap)));
    assert!(tab_matches(VaultTab::Pin, std::slice::from_ref(&wps_pin("aa:bb:cc:dd:ee:02"))));
}

#[test]
fn capture_name_takes_last_path_segment() {
    assert_eq!(capture_name("captures/x.pcap"), "x.pcap");
    assert_eq!(capture_name("a/b/c.pcap"), "c.pcap");
    assert_eq!(capture_name("no-slash"), "no-slash");
}

#[test]
fn vault_badges_labels_follow_flags() {
    let badges = VaultBadges { psk: true, psk_stale: false, pin: true, wep: false };
    let labels = badges.labels();
    assert_eq!(labels, vec!["✓PSK", "✓PIN"]);
    let none = VaultBadges::default();
    assert!(none.labels().is_empty());
}
