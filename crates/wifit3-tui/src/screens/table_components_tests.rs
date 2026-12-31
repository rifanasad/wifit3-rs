use super::*;
use wifit3_types::{Bssid, CaptureType, PersistedCapture, Timestamp};

fn cap(
    ct: CaptureType,
    ssid: Option<&str>,
    bssid: &str,
    path: &str,
    value: Option<&str>,
) -> PersistedCapture {
    PersistedCapture {
        capture_type: ct,
        timestamp: Timestamp::new(1),
        path: path.to_string(),
        bssid: Bssid::parse(bssid).expect("bssid"),
        value: value.map(str::to_string),
        ssid: ssid.map(str::to_string),
        pin: None,
        ssid_bytes: None,
    }
}

fn psk(ssid: &str, bssid: &str) -> PersistedCapture {
    cap(CaptureType::WpaPsk, Some(ssid), bssid, "captures/x.pcap", Some("hunter22"))
}

fn wep(ssid: &str, bssid: &str) -> PersistedCapture {
    cap(CaptureType::Wep, Some(ssid), bssid, "captures/y.pcap", None)
}

#[test]
fn grouping_title_and_rows_follow_ssid_order() {
    let mut table = TableComponents::new();
    table.set_captures(vec![psk("Home", "aa:bb:cc:dd:ee:ff"), wep("Cafe", "aa:bb:cc:dd:ee:01")]);
    assert_eq!(table.ap_count(), 2);
    assert_eq!(table.title(), "VAULT (2 APs)");
    let shown = table.shown_bssids();
    assert_eq!(shown.len(), 2);
    assert_eq!(shown[0], "aa:bb:cc:dd:ee:01");
    assert_eq!(shown[1], "aa:bb:cc:dd:ee:ff");
    assert_eq!(table.rows().len(), 2);
    let psk_row = table.row("aa:bb:cc:dd:ee:ff").expect("row");
    assert!(psk_row.badges.psk);
    assert!(!psk_row.badges.wep);
    let wep_row = table.row("aa:bb:cc:dd:ee:01").expect("row");
    assert!(wep_row.badges.wep);
}

#[test]
fn tabs_filter_and_invalid_tab_is_ignored() {
    let mut table = TableComponents::new();
    table.set_captures(vec![psk("Home", "aa:bb:cc:dd:ee:ff"), wep("Cafe", "aa:bb:cc:dd:ee:01")]);
    let tabs = table.available_tabs();
    assert!(tabs.contains(&VaultTab::Psk));
    assert!(tabs.contains(&VaultTab::Wep));
    table.set_tab(VaultTab::Psk);
    assert_eq!(table.tab(), VaultTab::Psk);
    assert_eq!(table.shown_bssids().len(), 1);
    table.set_tab(VaultTab::Pin);
    assert_eq!(table.tab(), VaultTab::All);
}

#[test]
fn filter_matches_ssid_and_shows_no_match() {
    let mut table = TableComponents::new();
    table.set_captures(vec![psk("Home", "aa:bb:cc:dd:ee:ff"), wep("Cafe", "aa:bb:cc:dd:ee:01")]);
    table.set_filter_text("Cafe");
    assert_eq!(table.shown_bssids().len(), 1);
    assert_eq!(table.filter_text(), "Cafe");
    table.set_filter_text("zzz");
    assert!(table.shown_bssids().is_empty());
}

#[test]
fn selection_moves_next_top_bottom() {
    let mut table = TableComponents::new();
    table.set_captures(vec![psk("Home", "aa:bb:cc:dd:ee:ff"), psk("Cafe", "aa:bb:cc:dd:ee:01")]);
    let first = table.shown_bssids()[0].clone();
    assert_eq!(table.selected_bssid(), Some(first.as_str()));
    table.move_selection("next");
    assert_eq!(table.selected_index(), 1);
    table.move_selection("bottom");
    assert_eq!(table.selected_index(), 1);
    table.move_selection("top");
    assert_eq!(table.selected_index(), 0);
}

#[test]
fn nickname_and_stale_badge() {
    let mut table = TableComponents::new();
    table.set_captures(vec![psk("Home", "aa:bb:cc:dd:ee:ff")]);
    let bssid = Bssid::parse("aa:bb:cc:dd:ee:ff").unwrap();
    table.set_nickname("aa:bb:cc:dd:ee:ff", Some("Nick"));
    assert_eq!(table.display_name("aa:bb:cc:dd:ee:ff", Some("Home")), "Nick (Home)");
    table.set_stale(&bssid, true);
    let row = table.row("aa:bb:cc:dd:ee:ff").expect("row");
    assert!(row.badges.psk_stale);
}
