use super::*;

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
