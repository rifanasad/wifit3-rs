use super::*;

#[test]
fn setup_error_orders_lines_and_dismisses_to_nothing() {
    let err = SetupError::new("Title", "Message")
        .with_action("Retry the install")
        .with_details("wdi: error 0xe0000203");
    assert_eq!(err.lines(), vec!["Title", "Message", "Retry the install", "wdi: error 0xe0000203"]);
    assert_eq!(err.dismiss(), None);
    let plain = SetupError::new("T", "M");
    assert_eq!(plain.lines(), vec!["T", "M"]);
}

#[test]
fn replug_happy_path_ends_replugged() {
    let mut r = Replug::new("RT5372");
    assert_eq!(r.phase, ReplugPhase::Unplug);
    assert!(!r.is_done());
    assert_eq!(r.unplug_done(), None);
    assert_eq!(r.phase, ReplugPhase::Replug);
    assert_eq!(r.replug_done(true), ReplugOutcome::Replugged);
    assert!(r.is_done());
}

#[test]
fn replug_timeout_and_skip_outcomes() {
    let mut gone = Replug::new("card");
    gone.unplug_done();
    assert_eq!(gone.replug_done(false), ReplugOutcome::Timeout);

    let mut skipped = Replug::new("card");
    assert_eq!(skipped.skip(), ReplugOutcome::Skip);
    assert!(skipped.is_done());

    let mut timed = Replug::new("card");
    assert_eq!(timed.timeout(), ReplugOutcome::Timeout);
}

#[test]
fn replug_transitions_are_ignored_once_done() {
    let mut r = Replug::new("card");
    r.skip();
    assert_eq!(r.unplug_done(), None, "a finished wait does not restart");
    assert_eq!(r.phase, ReplugPhase::Unplug, "phase is unchanged after done");
}

#[test]
fn confirm_install_short_name_and_question() {
    let with_chipset = ConfirmInstall::with_options(
        "RTL8188EU (some desc)",
        Some("RTL8188EU".into()),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    assert_eq!(with_chipset.short, "RTL8188EU");

    let head = ConfirmInstall::new("MT7921 AT (dual band)");
    assert_eq!(head.short, "MT7921 AT");

    let mut also = ConfirmInstall::with_options(
        "Card X",
        None,
        None,
        None,
        None,
        None,
        None,
        Some("(+ 119 cards)".into()),
    );
    assert_eq!(also.question(), "Install WinUSB for Card X (+ 119 cards)?");
    assert!(also.decide(true));
    assert!(!also.decide(false));
}

#[test]
fn confirm_install_short_caps_at_eighteen_chars() {
    let long = "A".repeat(30);
    let ci =
        ConfirmInstall::with_options(long.clone(), Some(long), None, None, None, None, None, None);
    assert_eq!(ci.short.chars().count(), 18);
}

#[test]
fn confirm_uninstall_body_and_radius_choices() {
    let win = ConfirmUninstall::new("RT5372", "win");
    assert!(win.body_text().contains("WinUSB driver"));
    assert_eq!(win.choices(), vec!["narrow"]);

    let linux = ConfirmUninstall::new("RT5372", "linux");
    assert!(linux.body_text().contains("udev and modprobe"));

    let shared =
        ConfirmUninstall::new("RT5372", "linux").with_siblings(vec!["RT3070".into()], true);
    assert_eq!(shared.choices(), vec!["narrow", "wide"]);
    assert!(shared.body_text().contains("also blocked by 1 other rule"));

    let blocked = ConfirmUninstall::new("RT5372", "linux")
        .with_siblings(vec!["RT3070".into(), "RT2800usb".into()], false);
    assert_eq!(blocked.choices(), vec!["wide"]);
    assert!(blocked.body_text().contains("Remove wifit3's 2 udev + modprobe rules"));

    let unknown_os = ConfirmUninstall::new("X", "macos");
    assert!(unknown_os.body_text().contains("WinUSB"), "unknown os_kind falls back to win");
}

#[test]
fn confirm_uninstall_decide_round_trips_the_choice() {
    let mut u = ConfirmUninstall::new("RT5372", "win");
    assert_eq!(u.decide(Some("narrow")), Some("narrow".to_string()));
    assert_eq!(u.decide(None), None);
}

#[test]
fn new_device_copy_and_decision() {
    let nd = NewDevice::new("RT5372 (MediaTek)");
    assert_eq!(nd.title(), "A new wireless device was detected");
    assert_eq!(nd.prompt(), "Do you want to bring up this device?");
    assert_eq!(nd.description, "RT5372 (MediaTek)");
    assert!(nd.decide(true));
    assert!(!nd.decide(false));
    assert!(!nd.decline());
}

#[test]
fn bringup_flow_open_status_progress_error_close() {
    let mut flow = BringupFlow::new();
    assert!(!flow.is_open());
    flow.open("Bringing up RT5372");
    assert!(flow.is_open());

    flow.status("Loading driver");
    assert_eq!(flow.progress().expect("open").status(), "Loading driver");

    flow.status_progress(0.5, "Halfway");
    let progress = flow.progress().expect("open");
    assert_eq!(progress.status(), "Halfway");
    assert_eq!(progress.progress(), 0.5);

    flow.close();
    assert!(!flow.is_open());
    flow.status("ignored once closed");

    flow.open("Bringing up");
    let err = flow.error("Setup failed", "The card could not be bound");
    assert!(!flow.is_open(), "error() tears the progress modal down first");
    assert_eq!(err.title, "Setup failed");
    assert_eq!(err.message, "The card could not be bound");
}
