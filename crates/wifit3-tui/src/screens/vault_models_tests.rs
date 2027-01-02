use super::date::{civil_date, date_text_at, epoch_sort_key};
use super::*;
use wifit3_types::{AP_RECOVERED_CAPTURE_TYPES, Bssid, CaptureType, PersistedCapture, Timestamp};

fn cap(ct: CaptureType, path: &str) -> PersistedCapture {
    PersistedCapture {
        capture_type: ct,
        timestamp: Timestamp::new(1),
        path: path.to_string(),
        bssid: Bssid::parse("aa:bb:cc:dd:ee:ff").expect("bssid"),
        value: None,
        ssid: None,
        pin: None,
        ssid_bytes: None,
    }
}

#[test]
fn password_status_metadata() {
    assert_eq!(PasswordStatus::Current.value(), "CURRENT PASSWORD");
    assert_eq!(PasswordStatus::NotVerified.value(), "NOT VERIFIED");
    assert_eq!(PasswordStatus::Stale.value(), "STALE PASSWORD");
    assert_eq!(PasswordStatus::NotCracked.value(), "NOT CRACKED");
    assert_eq!(PasswordStatus::Current.css_name(), "current");
    assert_eq!(PasswordStatus::NotCracked.status_color(), "$text-error");
    assert_eq!(PasswordStatus::Current.chip_style(), "black bold on lightgreen");
    assert!(PasswordStatus::ALL.len() == 4);
}

#[test]
fn key_id_is_password_and_newest_capture() {
    let mut key = Key::new(CaptureType::WpaPsk, "hunter22");
    assert_eq!(key.id(), (CaptureType::WpaPsk, "hunter22".to_string()));
    assert!(key.is_password());
    let wep = Key::new(CaptureType::Wep, "00112233445566778899aabbccddeeff");
    assert!(wep.is_password());
    let handshake = Key::new(CaptureType::Hs, "");
    assert!(!handshake.is_password());
    assert!(key.newest_capture().is_none());
    key.captures.push(cap(AP_RECOVERED_CAPTURE_TYPES[0], "captures/h.pcap"));
    assert!(key.newest_capture().is_some());
}

#[test]
fn dated_hashline_and_handshake_row_helpers() {
    let hashline = DatedHashline {
        id: "h1".to_string(),
        raw: "raw".to_string(),
        essid: Vec::new(),
        bssid: "aa:bb:cc:dd:ee:ff".to_string(),
        mac_sta: "aa:bb:cc:dd:ee:ff".to_string(),
        pair_label: "00:00".to_string(),
        authorized: true,
        captured: vec![10, 5],
    };
    assert_eq!(hashline.first_captured(), Some(5));
    let mac_hashline = DatedHashline {
        id: "h2".to_string(),
        raw: "raw".to_string(),
        essid: Vec::new(),
        bssid: "aa:bb:cc:dd:ee:ff".to_string(),
        mac_sta: "abcdef".to_string(),
        pair_label: "00:00".to_string(),
        authorized: true,
        captured: vec![0],
    };
    assert_eq!(mac_hashline.client_text(), "…bcdef");
    let handshake = HandshakeRow {
        first_seen: 1,
        messages_label: "2".to_string(),
        client_mac: "aa:bb:cc:dd:ee:ff".to_string(),
        ssid: "Home".to_string(),
        hashline_essid: None,
        authorized: false,
        matched_psk: Some("hunter22".to_string()),
    };
    assert!(handshake.matches_psk("hunter22"));
    assert!(!handshake.matches_psk("other"));
}

#[test]
fn sae_method_label_and_epoch_sort_key() {
    assert_eq!(SaeMethod::HuntAndPeck.label(), "H&P");
    assert_eq!(SaeMethod::HashToElement.label(), "H2E");
    assert_eq!(SaeMethod::Other.label(), "H2E+PK");
    assert_eq!(epoch_sort_key(Some(3)), (true, 3));
    assert_eq!(epoch_sort_key(None), (false, 0));
}

#[test]
fn civil_date_and_date_text_at() {
    assert_eq!(civil_date(0), (1970, 1, 1));
    let (year, _month, _day) = civil_date(1_700_000_000);
    assert_eq!(year, 2023);
    let text = date_text_at(Some(1_700_000_000), 1_700_000_000);
    assert!(text.contains("today"), "{text}");
    assert!(date_text_at(None, 0).contains("no date"));
}
