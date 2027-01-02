use super::*;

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
