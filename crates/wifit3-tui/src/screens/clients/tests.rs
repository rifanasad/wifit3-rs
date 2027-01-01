use super::*;

fn snap(mac: &str, signal: i32, packets: u64, fp: Option<ClientIdentity>) -> ClientSnapshot {
    ClientSnapshot { mac: mac.into(), signal, packets, fingerprint: fp }
}

#[test]
fn sync_adds_updates_removes_and_titles() {
    let fp = ClientIdentity::new("📱", "Apple iPhone");
    let mut list = ClientsList::new(&[snap("aa:bb:cc:dd:ee:01", -40, 10, Some(fp.clone()))]);
    assert_eq!(list.title(), "CLIENTS (1)");
    let row = list.row("aa:bb:cc:dd:ee:01").expect("row");
    assert_eq!(row.power_text, "-40");
    assert_eq!(row.packets_text, "10");
    assert_eq!(row.fp_glyph, "📱");
    assert_eq!(row.fp_tooltip.as_deref(), Some("Apple iPhone"));
    assert_eq!(row.deauth_button, "✕");
    assert_eq!(row.deauth_tooltip, "Deauthenticate Client");

    // First sync processes, second identical snapshot is a no-op.
    let same = [snap("aa:bb:cc:dd:ee:01", -40, 10, Some(fp.clone()))];
    assert!(list.sync(&same));
    assert!(!list.sync(&same));

    // Stats change in place.
    let updated = [snap("aa:bb:cc:dd:ee:01", -30, 25, Some(fp.clone()))];
    assert!(list.sync(&updated));
    assert_eq!(list.row("aa:bb:cc:dd:ee:01").expect("row").signal, -30);
    assert_eq!(list.row("aa:bb:cc:dd:ee:01").expect("row").packets_text, "25");

    // Add one, drop the other.
    let swapped = [snap("aa:bb:cc:dd:ee:02", -55, 3, None)];
    assert!(list.sync(&swapped));
    assert_eq!(list.title(), "CLIENTS (1)");
    assert!(list.row("aa:bb:cc:dd:ee:01").is_none());
    let row = list.row("aa:bb:cc:dd:ee:02").expect("row");
    assert_eq!(row.fp_glyph, "");
    assert_eq!(row.fp_tooltip, None);
}

#[test]
fn deauth_toggle_is_idempotent_and_updates_rows() {
    let mut list = ClientsList::new(&[snap("aa:bb:cc:dd:ee:01", -40, 10, None)]);
    assert!(list.set_deauth_enabled(true));
    assert!(!list.set_deauth_enabled(true));
    assert!(list.set_deauth_enabled(false));
    assert!(!list.set_deauth_enabled(false));
    assert!(list.row("aa:bb:cc:dd:ee:01").expect("row").deauth_disabled);
    assert!(list.set_deauth_enabled(true));
    assert!(!list.row("aa:bb:cc:dd:ee:01").expect("row").deauth_disabled);
    // New rows inherit the current toggle state.
    list.set_deauth_enabled(false);
    list.sync(&[snap("aa:bb:cc:dd:ee:02", -50, 1, None)]);
    assert!(list.row("aa:bb:cc:dd:ee:02").expect("row").deauth_disabled);
}

#[test]
fn fingerprint_modal_lines_clamp_and_cancel() {
    let fp = ClientIdentity::new("🖥", "Linux PC");
    let mut modal = FingerprintModal::new("aa:bb:cc:dd:ee:ff", fp.clone(), (100, 50));
    assert_eq!(modal.lines(), vec!["🖥 Linux PC".to_string(), "OUI: aa:bb:cc".to_string()]);
    assert_eq!(modal.clamp_offset(80, 24, 30, 4), (50, 20));
    assert_eq!(modal.clamp_offset(10, 2, 30, 4), (0, 0));
    assert_eq!(modal.cancel(), None);

    let list = ClientsList::new(&[snap("aa:bb:cc:dd:ee:01", -40, 10, None)]);
    assert!(list.fingerprint_modal("aa:bb:cc:dd:ee:01", (1, 2)).is_none());
}
