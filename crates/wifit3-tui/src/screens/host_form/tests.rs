use super::*;

fn iface(name: &str, channels: &[u8], fake_mac: FakeMacSupport) -> HostIface {
    HostIface {
        name: name.into(),
        chipset: Some(name.to_ascii_uppercase()),
        supported_channels: channels.to_vec(),
        fake_mac,
        ..HostIface::default()
    }
}

#[test]
fn sorts_hosts_by_fake_mac_rank_and_skips_incapable() {
    let members = vec![
        iface("w0", &[6], FakeMacSupport::None),
        iface("w1", &[6], FakeMacSupport::FixedMac),
        iface("w2", &[6], FakeMacSupport::Spoofable),
    ];
    let form = HostForm::new("00:00:00:00:00:01", 6, &members, false);
    assert_eq!(form.host_names(), vec!["W2", "W1"]);
    assert_eq!(form.selected_host_name(), Some("w2"));
    assert_eq!(form.selected_punter_name(), Some("w0"));
    assert!(!form.single);
    assert!(form.spoofable());
    assert_eq!(form.default_bssid(), "00:00:00:00:00:01");
    assert_eq!(form.default_channel(), 6);
}

#[test]
fn single_card_locks_channel_and_plus_ones_bssid() {
    let members = vec![iface("w0", &[1, 36], FakeMacSupport::Spoofable)];
    let mut form = HostForm::new("00:00:00:00:00:0f", 36, &members, false);
    assert!(form.single);
    assert_eq!(form.channel_options(), vec![36]);
    assert_eq!(form.channel_label(36), "36 (target)");
    assert_eq!(form.bssid_text, "00:00:00:00:00:00");
    assert_eq!(form.default_channel(), 36);
    assert!(!form.select_channel(1));
}

#[test]
fn dfs_channels_filtered_unless_target_and_csa_preferred() {
    let members = vec![
        iface("w0", &[6], FakeMacSupport::Spoofable),
        iface("w1", &[36, 52, 149], FakeMacSupport::Spoofable),
    ];
    let mut form = HostForm::new("00:00:00:00:00:01", 52, &members, false);
    form.select_host(1);
    assert_eq!(form.channel_options(), vec![36, 52, 149]);
    assert_eq!(form.default_channel(), 52);
    let mut form = HostForm::new("00:00:00:00:00:01", 52, &members, true);
    form.select_host(1);
    let decoy = csa_target_channel(52);
    assert_eq!(form.default_channel(), if [36, 52, 149].contains(&decoy) { decoy } else { 36 });
    assert!(form.channel_options().contains(&52));
    assert!(form.select_channel(149));
    assert_eq!(form.channel, 149);
}

#[test]
fn non_spoofable_host_disables_bssid_and_uses_card_mac() {
    let mut fixed = iface("w0", &[6], FakeMacSupport::FixedMac);
    fixed.mac_address = Some("02:aa:bb:cc:dd:ee".into());
    let members = vec![fixed, iface("w1", &[6], FakeMacSupport::Spoofable)];
    let mut form = HostForm::new("00:00:00:00:00:01", 6, &members, false);
    // Spoofable host selected first (rank 0).
    assert!(!form.bssid_disabled());
    assert!(form.bssid_same());
    assert!(form.bssid_plus_one());
    assert_eq!(form.bssid_text, "00:00:00:00:00:02");
    assert!(form.bssid_random([1, 2, 3, 4, 5]));
    assert_eq!(form.bssid_text, "02:01:02:03:04:05");
    assert!(form.select_host(1));
    assert!(form.bssid_disabled());
    assert_eq!(form.bssid_text, "02:aa:bb:cc:dd:ee");
    assert!(!form.bssid_same());
    assert!(!form.bssid_plus_one());
    assert!(!form.bssid_random([0; 5]));
}

#[test]
fn punter_defaults_to_other_member_else_twin() {
    let one = vec![iface("w0", &[6], FakeMacSupport::Spoofable)];
    let form = HostForm::new("00:00:00:00:00:01", 6, &one, false);
    assert_eq!(form.selected_punter_name(), Some("w0"));
    assert!(form.same_host_and_punter());
    let two = vec![
        iface("w0", &[6], FakeMacSupport::Spoofable),
        iface("w1", &[6], FakeMacSupport::Spoofable),
    ];
    let mut form = HostForm::new("00:00:00:00:00:01", 6, &two, false);
    assert_eq!(form.selected_host_name(), Some("w0"));
    assert_eq!(form.selected_punter_name(), Some("w1"));
    assert!(!form.same_host_and_punter());
    assert!(form.select_punter(0));
    assert!(form.same_host_and_punter());
    assert!(!form.select_punter(5));
}
