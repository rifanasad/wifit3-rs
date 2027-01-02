use super::*;
use crate::screens::iface::FakeMacSupport;

fn iface(name: &str, channels: &[u8], fake_mac: FakeMacSupport) -> HostIface {
    HostIface {
        name: name.into(),
        chipset: Some(format!("chip-{name}")),
        supported_channels: channels.to_vec(),
        fake_mac,
        ..HostIface::default()
    }
}

#[test]
fn trim_name_matches_baseline() {
    assert_eq!(trim_name("short"), "short");
    assert_eq!(trim_name("0123456789abcdef"), "0123456789abcdef");
    assert_eq!(trim_name("0123456789abcdefX"), "0123456789abcdef…");
    assert_eq!(trim_name("0123456789abcde   X"), "0123456789abcde…");
}

#[test]
fn build_rows_disabled_warn_and_current() {
    let members = vec![
        iface("w0", &[6], FakeMacSupport::Spoofable),
        iface("w1", &[6], FakeMacSupport::FixedMac),
        iface("w2", &[36], FakeMacSupport::Spoofable),
    ];
    let rows = build_rows(&members, Some(6), Some("w1"));
    assert_eq!(rows[0].prompt, "chip-w0");
    assert_eq!(rows[1].prompt, "! chip-w1  ✓");
    assert!(rows[1].current);
    assert!(rows[2].disabled);
    assert_eq!(rows[2].prompt, "chip-w2  (5 GHz)");
    assert!(!rows[0].disabled);

    let rows = build_rows(&members, None, None);
    assert!(rows.iter().all(|row| !row.disabled));
    assert_eq!(rows[1].prompt, "! chip-w1");
    assert_eq!(rows[2].prompt, "chip-w2");
    assert_eq!(rows[0].prompt, "chip-w0");
}

#[test]
fn picker_sync_open_highlight_select_closes() {
    let members = vec![
        iface("w0", &[6], FakeMacSupport::FixedMac),
        iface("w1", &[6], FakeMacSupport::Spoofable),
    ];
    let current = iface("w1", &[6], FakeMacSupport::Spoofable);
    let mut picker = TxDevicePicker::new("initial");
    assert!(picker.sync(&members, Some(6), Some(&current), false));
    assert_eq!(picker.text(), "chip-w1 ▼");
    assert!(picker.can_open());
    assert!(picker.open());
    assert!(!picker.open());
    assert_eq!(picker.highlighted(), Some(1));
    assert_eq!(picker.rows().len(), 2);
    let chosen = picker.select(0).expect("selected");
    assert_eq!(chosen.name, "w0");
    assert_eq!(picker.selected(), Some("w0"));
    assert!(!picker.is_open());

    // Disabled selection yields nothing but still closes.
    picker.open();
    let mut picker2 = TxDevicePicker::new("");
    let _ = picker2.sync(&members, Some(36), None, false);
    picker2.open();
    assert!(picker2.rows().iter().all(|row| row.disabled));
    assert!(picker2.select(0).is_none());
    assert!(!picker2.is_open());
}

#[test]
fn single_card_and_lock_prevent_opening_and_close_overlay() {
    let single = vec![iface("w0", &[6], FakeMacSupport::Spoofable)];
    let mut picker = TxDevicePicker::new("");
    assert!(picker.sync(&single, Some(6), None, false));
    assert!(!picker.can_open());
    assert_eq!(picker.text(), "no card");
    assert!(!picker.open());

    let members = vec![
        iface("w0", &[6], FakeMacSupport::Spoofable),
        iface("w1", &[6], FakeMacSupport::FixedMac),
    ];
    let current = iface("w0", &[6], FakeMacSupport::Spoofable);
    let mut picker = TxDevicePicker::new("");
    picker.sync(&members, Some(6), Some(&current), false);
    assert!(picker.open());
    assert!(picker.sync(&members, Some(6), Some(&current), true));
    assert!(!picker.can_open());
    assert!(!picker.is_open());
    assert_eq!(picker.text(), "chip-w0");
}
