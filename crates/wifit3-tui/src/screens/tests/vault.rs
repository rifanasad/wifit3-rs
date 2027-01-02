use super::*;

#[test]
fn vault_groups_tabs_filter_and_close_returns_to_scanner() {
    let mut app = TuiApp::ready_device("dev0");
    let alpha = psk_ap("Alpha", "00:00:00:00:00:01", 6, -40);
    let beta = psk_ap("Beta", "00:00:00:00:00:02", 11, -50);
    let alpha_id = alpha.bssid;
    let beta_id = beta.bssid;
    app.scanner_mut().set_aps(vec![alpha, beta]);
    let mut psk =
        capture(CaptureType::WpaPsk, alpha_id, "Alpha", "/caps/alpha.22000", Some("secret"));
    psk.value = Some("secret".to_string());
    let wep = capture(CaptureType::Wep, beta_id, "Beta", "/caps/beta.wep", None);
    app.vault_mut().set_captures(vec![wep, psk]);
    let (tx, mut runtime) = runtime_at(app, "scanner");

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('v'))]);
    assert_eq!(runtime.current_screen(), "vault");
    let vault = runtime.handler().vault();
    assert_eq!(vault.tab(), VaultTab::All);
    assert_eq!(vault.visible_bssids(), vec![alpha_id, beta_id]);
    assert_eq!(vault.available_tabs(), vec![VaultTab::All, VaultTab::Psk, VaultTab::Wep]);
    assert_eq!(vault.selected_bssid(), Some(alpha_id));

    step_events(&mut runtime, &tx, vec![key_event(Key::Tab)]);
    assert_eq!(runtime.handler().vault().tab(), VaultTab::Psk);
    assert_eq!(runtime.handler().vault().visible_bssids(), vec![alpha_id]);

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('f'))]);
    assert!(runtime.handler().vault().editing());
    step_events(
        &mut runtime,
        &tx,
        vec![key_event(Key::Char('b')), key_event(Key::Char('e')), key_event(Key::Enter)],
    );
    let vault = runtime.handler().vault();
    assert!(!vault.editing());
    assert_eq!(vault.filter_text(), "be");
    assert!(vault.visible_bssids().is_empty());

    step_events(&mut runtime, &tx, vec![key_event(Key::Esc)]);
    assert_eq!(runtime.current_screen(), "scanner");
    assert_eq!(runtime.mounted_screens(), &["scanner"]);
}

#[test]
fn vault_workspace_table_model_mount_input_state_unmount() {
    let mut app = TuiApp::ready_device("dev0");
    let alpha_id = Bssid::parse("00:00:00:00:00:01").expect("alpha bssid");
    let beta_id = Bssid::parse("00:00:00:00:00:02").expect("beta bssid");
    let alpha = capture(CaptureType::WpaPsk, alpha_id, "Alpha", "/caps/alpha", Some("secret"));
    let beta = capture(CaptureType::Wep, beta_id, "Beta", "/caps/beta", None);
    app.vault_mut().set_captures(vec![beta, alpha]);
    let (tx, mut runtime) = runtime_at(app, "scanner");
    step_events(&mut runtime, &tx, vec![key_event(Key::Char('v'))]);
    assert_eq!(runtime.current_screen(), "vault");

    let vault = runtime.handler().vault();
    assert_eq!(vault.workspace().table.ap_count(), 2);
    assert_eq!(vault.workspace().table.selected_bssid(), Some("00:00:00:00:00:01"));
    assert_eq!(vault.workspace().detail.bssid(), "00:00:00:00:00:01");

    step_events(&mut runtime, &tx, vec![key_event(Key::Down)]);
    let vault = runtime.handler().vault();
    assert_eq!(vault.workspace().table.selected_bssid(), Some("00:00:00:00:00:02"));
    assert_eq!(vault.workspace().detail.bssid(), "00:00:00:00:00:02");

    step_events(&mut runtime, &tx, vec![key_event(Key::Esc)]);
    assert_eq!(runtime.current_screen(), "scanner");
}
