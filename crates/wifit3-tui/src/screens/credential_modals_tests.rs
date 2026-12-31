use super::*;
use wifit3_types::CaptureType;

#[test]
fn bssid_must_be_colon_separated_lowercase_pairs() {
    assert!(valid_bssid("aa:bb:cc:dd:ee:ff"));
    assert!(!valid_bssid("aa:bb:cc:dd:ee"));
    assert!(!valid_bssid("AA:BB:CC:DD:EE:FF"));
    assert!(!valid_bssid("gg:bb:cc:dd:ee:ff"));
}

#[test]
fn psk_rules() {
    assert!(
        credential_error(b"ssid", "aa:bb:cc:dd:ee:ff", CaptureType::WpaPsk, "12345678").is_none()
    );
    assert!(credential_error(b"ssid", "aa:bb:cc:dd:ee:ff", CaptureType::WpaPsk, "1234").is_some());
    let hex64: String = "ab".repeat(32);
    assert!(credential_error(b"ssid", "aa:bb:cc:dd:ee:ff", CaptureType::WpaPsk, &hex64).is_none());
    assert!(credential_error(b"", "aa:bb:cc:dd:ee:ff", CaptureType::WpaPsk, "12345678").is_some());
}

#[test]
fn pin_and_wep_rules() {
    assert!(credential_error(b"ssid", "aa:bb:cc:dd:ee:ff", CaptureType::WpsPin, "1234").is_none());
    assert!(credential_error(b"ssid", "aa:bb:cc:dd:ee:ff", CaptureType::WpsPin, "123").is_some());
    assert!(credential_error(b"ssid", "aa:bb:cc:dd:ee:ff", CaptureType::Wep, "abcde").is_none());
    assert!(credential_error(b"ssid", "aa:bb:cc:dd:ee:ff", CaptureType::Wep, "abcd").is_some());
    let hex10: String = "ab".repeat(5);
    assert!(credential_error(b"ssid", "aa:bb:cc:dd:ee:ff", CaptureType::Wep, &hex10).is_none());
}

#[test]
fn add_credential_modal_submit_and_cancel() {
    let mut modal = AddCredentialModal::new("Home", "aa:bb:cc:dd:ee:ff", None);
    assert_eq!(modal.title(), ADD_TITLE);
    modal.set_value("short");
    assert!(modal.submit().is_none());
    assert!(!modal.status().is_empty());
    modal.set_value("hunter22");
    modal.bssid_input("AA:BB:CC:DD:EE:FF");
    let credential = modal.submit().expect("valid credential");
    assert_eq!(credential.ssid, "Home");
    assert_eq!(credential.bssid, "aa:bb:cc:dd:ee:ff");
    assert_eq!(credential.value, "hunter22");
    assert!(modal.dismissed().is_some());
    modal.cancel();
    assert!(modal.dismissed().is_none());
}

#[test]
fn add_credential_modal_locked_ssid() {
    let modal = AddCredentialModal::new("Home", "aa:bb:cc:dd:ee:ff", Some(b"Locked"));
    assert!(modal.ssid_locked());
    assert_eq!(modal.ssid_input(), "Locked");
}

#[test]
fn import_results_summary_and_ok() {
    let mut bssids = std::collections::BTreeSet::new();
    bssids.insert("aa:bb:cc:dd:ee:ff".to_string());
    let result = ImportResult {
        files: 2,
        handshakes: 1,
        pmkids: 0,
        keys: 1,
        bssids,
        duplicates: 0,
        problems: Vec::new(),
    };
    let mut modal = ImportResultsModal::new(result);
    assert!(modal.summary().contains("Imported 2 files:"));
    assert!(modal.summary().contains("Handshake"));
    modal.press_ok();
    assert!(modal.dismissed());
}

#[test]
fn confirm_modal_strips_markup_and_choices() {
    let mut modal = ConfirmModal::new("[green]Proceed[/]");
    assert_eq!(modal.prompt(), "Proceed");
    assert_eq!(modal.focus(), CONFIRM_NO);
    modal.press_yes();
    assert_eq!(modal.dismissed(), Some(true));
    let mut other = ConfirmModal::new("Proceed");
    other.press_no();
    assert_eq!(other.dismissed(), Some(false));
    other.cancel();
    assert_eq!(other.dismissed(), Some(false));
}
