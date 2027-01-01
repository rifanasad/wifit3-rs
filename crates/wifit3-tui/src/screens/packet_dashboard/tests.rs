
use super::*;
use wifit3_types::Bssid;

fn ap_with_encryption(encryption: &str) -> AccessPoint {
    let mut ap = AccessPoint::new(Bssid::parse("00:00:00:00:00:01").expect("bssid"));
    ap.encryption = encryption.to_string();
    ap
}

#[test]
fn rows_follow_encryption_family() {
    let wep = dashboard_rows(&ap_with_encryption("WEP"));
    let keys: Vec<&str> = wep.iter().map(|row| row.key).collect();
    assert_eq!(keys, ["beacon", "data", "wep_iv", "inject", "deauth"]);
    let wpa = dashboard_rows(&ap_with_encryption("WPA2"));
    assert!(wpa.iter().any(|row| row.key == "eapol"));
    assert!(!wpa.iter().any(|row| row.key == "wep_iv"));
    let open = dashboard_rows(&ap_with_encryption("OPEN"));
    assert_eq!(open.len(), 4);
    let empty = dashboard_rows(&ap_with_encryption(""));
    assert_eq!(empty.len(), 4);
    assert!(!wpa[2].as_rate);
    assert_eq!(wpa[2].peak, 4);
    assert_eq!(wpa[0].color, "cyan");
}

#[test]
fn fake_samples_are_deterministic_and_pulse() {
    let rows = dashboard_rows(&ap_with_encryption("WPA2"));
    let mut a = PacketDashboard::new(rows.clone());
    let mut b = PacketDashboard::new(rows);
    for _ in 0..11 {
        a.sample_fake();
        b.sample_fake();
    }
    assert_eq!(a.history("inject"), b.history("inject"));
    assert_eq!(a.history("inject").expect("hist").last().copied(), Some(21));
    assert_eq!(a.history("data").expect("hist").len(), HISTORY);
}

#[test]
fn live_sampling_diffs_snapshots_and_drops_negative() {
    let rows = dashboard_rows(&ap_with_encryption("WPA2"));
    let mut dash = PacketDashboard::new(rows.clone());
    let mut first = BTreeMap::new();
    first.insert("beacon".to_string(), 100u64);
    dash.reconfigure(rows, Some("00:00:00:00:00:01"), Some(first.clone()));
    dash.tick(Some(&first));
    assert_eq!(dash.history("beacon").expect("hist").last().copied(), Some(0));
    let mut second = BTreeMap::new();
    second.insert("beacon".to_string(), 105u64);
    dash.tick(Some(&second));
    assert_eq!(dash.history("beacon").expect("hist").last().copied(), Some(5));
    let mut regressed = BTreeMap::new();
    regressed.insert("beacon".to_string(), 90u64);
    dash.tick(Some(&regressed));
    assert_eq!(dash.history("beacon").expect("hist").last().copied(), Some(0));
}

#[test]
fn render_one_row_two_row_footer_and_padding() {
    let rows = vec![BEACON];
    let mut dash = PacketDashboard::new(rows);
    let one = dash.render(20, None, false);
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].chars().count(), 20);
    assert!(one[0].starts_with("beacon "));
    assert!(dash.row_dimmed("beacon", 20));
    let two = dash.render(20, None, true);
    assert_eq!(two.len(), 2);
    assert_eq!(two[0].chars().count(), 20);
    assert!(dash.set_footer(Some(vec!["status".to_string()])));
    assert!(!dash.set_footer(Some(vec!["status".to_string()])));
    let padded = dash.render(20, Some(8), false);
    assert_eq!(padded.len(), 5);
    assert_eq!(padded[0], "");
    assert!(padded[3].trim_start().starts_with("beacon"));
    assert!(dash.set_footer(None));
    assert!(!dash.set_footer(Some(Vec::new())));
}
