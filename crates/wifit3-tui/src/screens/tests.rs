use super::tests_support::*;
use super::*;
use crate::app::TuiApp;
use crate::events::Key;
use crate::screen::Screen;
use crate::widgets::EncryptionFilter;
use wifit3_types::{Bssid, CaptureType};

#[test]
fn splash_selection_multi_select_and_busy_guard() {
    let app = TuiApp::with_devices(vec![
        DeviceRow::new("dev0", DeviceState::Ready),
        DeviceRow::new("dev1", DeviceState::NeedsSetup),
    ]);
    let (tx, mut runtime) = runtime_at(app, "splash");
    step_events(
        &mut runtime,
        &tx,
        vec![
            key_event(Key::Down),
            key_event(Key::Char(' ')),
            key_event(Key::Up),
            key_event(Key::Char('u')),
            key_event(Key::Down),
        ],
    );
    let splash = runtime.handler().splash();
    assert_eq!(splash.selected_index(), 0, "busy blocks selection movement");
    assert_eq!(splash.multi_selected(), &[1].into_iter().collect());
    assert!(splash.is_busy());
    assert!(splash.status().contains("uninstalling"));
    assert!(runtime.handler().last_error().is_none());

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('r'))]);
    let splash = runtime.handler().splash();
    assert!(!splash.is_busy());
    assert_eq!(splash.devices()[0].state, DeviceState::Ready);
    assert!(splash.status().contains("replugged"));
    let snapshot = runtime.handler().splash().snapshot();
    assert!(snapshot.lines.iter().any(|line| line.contains("* dev1")));
}

#[test]
fn splash_enter_starts_scanner_only_for_ready_device() {
    let app = TuiApp::with_devices(vec![DeviceRow::new("dev0", DeviceState::NeedsSetup)]);
    let (tx, mut runtime) = runtime_at(app, "splash");
    let backend = step_events(&mut runtime, &tx, vec![key_event(Key::Enter)]);
    assert_eq!(runtime.current_screen(), "splash");
    assert!(runtime.handler().splash().status().contains("setup required"));
    assert_eq!(backend.frames().last().expect("frame").screen, "splash");

    let app = TuiApp::ready_device("ready0");
    let (tx, mut runtime) = runtime_at(app, "splash");
    let backend = step_events(&mut runtime, &tx, vec![key_event(Key::Enter)]);
    assert_eq!(runtime.current_screen(), "scanner");
    assert_eq!(runtime.mounted_screens(), &["splash", "scanner"]);
    assert_eq!(backend.frames().last().expect("frame").screen, "scanner");
}

#[test]
fn scanner_sort_filter_power_and_hide_silenced() {
    let mut app = TuiApp::ready_device("dev0");
    let alpha = psk_ap("alpha", "00:00:00:00:00:01", 6, -40);
    let open = ap(Some("open"), "00:00:00:00:00:02", 11, -50, "OPEN");
    let zeta = psk_ap("zeta", "00:00:00:00:00:03", 1, -70);
    let zeta_bssid = zeta.bssid;
    app.scanner_mut().set_aps(vec![zeta, alpha, open]);
    app.scanner_mut().set_silenced(zeta_bssid, true);
    let (tx, mut runtime) = runtime_at(app, "scanner");

    step_events(&mut runtime, &tx, vec![]);
    let scanner = runtime.handler().scanner();
    let order: Vec<Bssid> = scanner.visible().iter().map(|ap| ap.bssid).collect();
    assert_eq!(
        order,
        vec![
            Bssid::parse("00:00:00:00:00:01").unwrap(),
            Bssid::parse("00:00:00:00:00:02").unwrap(),
            zeta_bssid
        ]
    );
    assert_eq!(scanner.selected_index(), 0);

    step_events(&mut runtime, &tx, vec![key_event(Key::Down)]);
    assert_eq!(runtime.handler().scanner().selected_index(), 1);

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('o'))]);
    let scanner = runtime.handler().scanner();
    assert!(!scanner.sort_reverse());
    assert_eq!(scanner.sort_column(), SortColumn::Signal);

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('s'))]);
    assert_eq!(runtime.handler().scanner().sort_column(), SortColumn::Beacons);

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('h'))]);
    let scanner = runtime.handler().scanner();
    assert!(scanner.filter().hide_silenced);
    assert_eq!(scanner.visible().len(), 2, "silenced zeta hidden");
    assert!(!scanner.visible().iter().any(|ap| ap.bssid == zeta_bssid));

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('h'))]);
    assert_eq!(runtime.handler().scanner().visible().len(), 3);

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('e'))]);
    let scanner = runtime.handler().scanner();
    assert_eq!(scanner.filter().encryption, EncryptionFilter::Open);
    let visible: Vec<Bssid> = scanner.visible().iter().map(|ap| ap.bssid).collect();
    assert_eq!(visible, vec![Bssid::parse("00:00:00:00:00:02").unwrap()]);

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('p'))]);
    assert_eq!(runtime.handler().scanner().filter().min_signal, Some(-90));
}

#[test]
fn scanner_channel_filter_and_nickname_text_search() {
    let mut app = TuiApp::ready_device("dev0");
    let alpha = psk_ap("alpha", "00:00:00:00:00:01", 6, -40);
    let beta = psk_ap("beta", "00:00:00:00:00:02", 11, -50);
    let alpha_bssid = alpha.bssid;
    app.scanner_mut().set_aps(vec![alpha, beta]);
    app.scanner_mut().set_channel_filter(Some([6u8].into_iter().collect()));
    let (tx, mut runtime) = runtime_at(app, "scanner");
    step_events(&mut runtime, &tx, vec![]);
    let scanner = runtime.handler().scanner();
    assert_eq!(scanner.visible().len(), 1);
    assert_eq!(scanner.selected_ap().expect("alpha").bssid, alpha_bssid);
    let snapshot = runtime.handler().scanner().snapshot();
    assert!(snapshot.lines.iter().any(|line| line.contains("alpha")));
    assert!(!snapshot.lines.iter().any(|line| line.contains("beta")));
}

#[test]
fn scanner_enter_opens_focus_with_selected_ap() {
    let mut app = TuiApp::ready_device("dev0");
    let alpha = psk_ap("alpha", "00:00:00:00:00:01", 6, -40);
    let alpha_bssid = alpha.bssid;
    app.scanner_mut().set_aps(vec![alpha]);
    app.set_device_channel(Some(6));
    let (tx, mut runtime) = runtime_at(app, "scanner");
    let backend = step_events(&mut runtime, &tx, vec![key_event(Key::Enter)]);
    assert_eq!(runtime.current_screen(), "focus");
    assert_eq!(runtime.mounted_screens(), &["scanner", "focus"]);
    let focus = runtime.handler().focus();
    assert_eq!(focus.target().expect("target").bssid, alpha_bssid);
    assert!(focus.status().contains("target"));
    assert_eq!(backend.frames().last().expect("frame").screen, "focus");
}

#[test]
fn focus_campaign_confirm_runs_and_cancel_clears() {
    let mut app = TuiApp::ready_device("dev0");
    let alpha = psk_ap("alpha", "00:00:00:00:00:01", 6, -40);
    app.scanner_mut().set_aps(vec![alpha]);
    app.set_device_channel(Some(6));
    let (tx, mut runtime) = runtime_at(app, "scanner");

    step_events(&mut runtime, &tx, vec![key_event(Key::Enter), key_event(Key::Char('p'))]);
    let focus = runtime.handler().focus();
    assert_eq!(focus.pending_campaign(), Some(Campaign::Pmkid));
    assert_eq!(runtime.modal_depth(), 1);
    assert!(focus.status().contains("confirm"));

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('y'))]);
    let focus = runtime.handler().focus();
    assert_eq!(focus.active_campaign(), Some(Campaign::Pmkid));
    assert_eq!(focus.pending_campaign(), None);
    assert_eq!(runtime.modal_depth(), 0);
    assert!(focus.status().contains("started"));
    assert_eq!(runtime.handler().last_error(), None);

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('p'))]);
    assert_eq!(runtime.handler().focus().active_campaign(), None);
    assert!(runtime.handler().focus().status().contains("stopped"));

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('p')), key_event(Key::Char('n'))]);
    let focus = runtime.handler().focus();
    assert_eq!(focus.active_campaign(), None);
    assert_eq!(focus.pending_campaign(), None);
    assert_eq!(runtime.modal_depth(), 0);
    assert!(focus.status().contains("cancelled"));
}

#[test]
fn focus_blocks_without_channel_or_when_silenced_and_goes_back() {
    let mut app = TuiApp::ready_device("dev0");
    let alpha = psk_ap("alpha", "00:00:00:00:00:01", 6, -40);
    let alpha_bssid = alpha.bssid;
    app.scanner_mut().set_aps(vec![alpha]);
    app.set_device_channel(Some(1));
    let (tx, mut runtime) = runtime_at(app, "scanner");

    step_events(&mut runtime, &tx, vec![key_event(Key::Enter), key_event(Key::Char('p'))]);
    let focus = runtime.handler().focus();
    assert_eq!(focus.blocked_reason(Campaign::Pmkid).as_deref(), Some("No device on channel 6"));
    assert_eq!(runtime.modal_depth(), 0);
    assert!(focus.status().contains("blocked"));

    step_events(&mut runtime, &tx, vec![key_event(Key::Char('s'))]);
    let focus = runtime.handler().focus();
    assert!(focus.is_silenced());
    assert_eq!(focus.blocked_reason(Campaign::WpsPin).as_deref(), Some("AP silenced"));
    assert!(runtime.handler().scanner().is_silenced(alpha_bssid));

    step_events(&mut runtime, &tx, vec![key_event(Key::Esc)]);
    assert_eq!(runtime.current_screen(), "scanner");
    assert_eq!(runtime.mounted_screens(), &["scanner"]);

    step_events(&mut runtime, &tx, vec![key_event(Key::Enter)]);
    assert_eq!(runtime.current_screen(), "focus");
    assert!(runtime.handler().focus().is_silenced(), "silence carries across re-entry");
}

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
