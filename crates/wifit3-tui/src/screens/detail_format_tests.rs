use super::*;
use std::collections::BTreeSet;
use wifit3_types::CaptureType;

fn key(kind: CaptureType, value: &str) -> Key {
    Key {
        kind,
        value: value.to_string(),
        captures: Vec::new(),
        hashline_ids: BTreeSet::new(),
        live_verifications: Vec::new(),
        manual_capture_names: BTreeSet::new(),
    }
}

fn hashline(id: &str, pair: &str) -> DatedHashline {
    DatedHashline {
        id: id.to_string(),
        raw: format!("raw-{id}"),
        essid: Vec::new(),
        bssid: "aa:bb:cc:dd:ee:ff".to_string(),
        mac_sta: "aa:bb:cc:dd:ee:ff".to_string(),
        pair_label: pair.to_string(),
        authorized: true,
        captured: vec![0],
    }
}

#[test]
fn ljust_pads_to_width() {
    assert_eq!(ljust("ab", 5), "ab   ");
    assert_eq!(ljust("abcdef", 3), "abcdef");
}

#[test]
fn verdict_column_and_tooltip_follow_authorized() {
    assert_eq!(verdict_column(true).0, "authorized");
    assert_eq!(verdict_column(false).0, "challenge");
    assert_eq!(verdict_tooltip(true), AUTHORIZED_TOOLTIP);
    assert_eq!(verdict_tooltip(false), CHALLENGE_TOOLTIP);
}

#[test]
fn key_badge_and_key_text_follow_kind() {
    assert_eq!(key_badge(CaptureType::WpaPsk), "PSK");
    assert_eq!(key_badge(CaptureType::WpsPin), "WPS");
    assert_eq!(key_badge(CaptureType::Wep), "WEP");
    assert_eq!(key_badge(CaptureType::Hs), "KEY");
    let wep = Key {
        kind: CaptureType::Wep,
        value: "00112233445566778899aabbccddeeff".to_string(),
        captures: Vec::new(),
        hashline_ids: BTreeSet::new(),
        live_verifications: Vec::new(),
        manual_capture_names: BTreeSet::new(),
    };
    assert_eq!(key_text(&wep), "00112233445566778899aabbccddeeff");
    let empty_pin = key(CaptureType::WpsPin, "");
    assert_eq!(key_text(&empty_pin), EMPTY_PIN_LABEL);
}

#[test]
fn key_summary_text_and_details_use_status() {
    let k = key(CaptureType::WpaPsk, "hunter22");
    let summary = key_summary_text(&k, PasswordStatus::NotCracked, 0);
    assert!(summary.contains("PSK"), "{summary}");
    assert!(summary.contains("not verified yet"), "{summary}");
    let details = key_details(&k, PasswordStatus::NotCracked, 0);
    assert_eq!(details, "not verified yet");
}

#[test]
fn hashline_groups_cluster_by_pair_and_epoch_bucket() {
    let a = hashline("h1", "00:00");
    let b = hashline("h2", "00:00");
    let c = hashline("h3", "00:01");
    let groups = hashline_groups(&[a.clone(), b.clone(), c.clone()]);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].len(), 2);
    assert_eq!(groups[1].len(), 1);
}

#[test]
fn last_five_returns_tail() {
    assert_eq!(last_five("1234567890"), "67890");
}
