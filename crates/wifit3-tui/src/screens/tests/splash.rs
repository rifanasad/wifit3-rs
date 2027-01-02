use super::*;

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
