use super::signals::truncate;
use super::*;

fn router() -> RouterEndpoint {
    RouterEndpoint::new(
        24,
        RouterUpdate {
            essid: "alpha".into(),
            bssid: "00:00:00:00:00:01".into(),
            channel: 6,
            power_dbm: -42,
            signal: Some(9.77),
            ..RouterUpdate::default()
        },
    )
}

#[test]
fn signal_bar_handles_warming_dead_live_and_fraction() {
    assert_eq!(render_signal_bar(None, 5), "█████");
    assert_eq!(render_signal_bar(Some(0.0), 5), "╳ ███");
    assert_eq!(render_signal_bar(Some(0.05), 1), "╳ ");
    assert_eq!(render_signal_bar(Some(9.77), 5), "█████");
    let partial = render_signal_bar(Some(4.0), 4);
    assert_eq!(partial.chars().count(), 4);
    assert!(partial.starts_with('█'));
    assert!(partial.chars().any(|ch| ch != '█'));
}

#[test]
fn card_endpoint_change_guards_and_art() {
    let mut card = CardEndpoint::new("no card", None, "");
    assert_eq!(card.chipset(), "no card");
    assert!(!card.bssid_display());
    assert!(!card.dynamic_display());
    assert!(card.update(""));
    assert!(!card.update(""));
    assert!(card.update("replaying"));
    assert!(!card.update("replaying"));
    assert!(card.update_bssid(Some("02:00:00:00:00:01")));
    assert!(!card.update_bssid(Some("02:00:00:00:00:01")));
    assert!(card.bssid_display());
    assert!(!card.set_art("focus-card.ans"));
    assert!(card.set_art("mt7921.ans"));
    card.flicker();
    assert_eq!(card.pulses(), 1);
    card.flicker();
    assert_eq!(card.pulses(), 2);
}

#[test]
fn router_identity_probe_and_essid_markup() {
    let ep = router();
    assert_eq!(ep.identity_label(), "channel 6");
    assert!(ep.essid_markup().contains("alpha"));
    assert_eq!(
        RouterEndpoint::new(
            24,
            RouterUpdate { essid: "‹hidden›".into(), ..RouterUpdate::default() }
        )
        .essid_markup(),
        "[dim italic]‹hidden›[/dim italic]"
    );
    assert_eq!(
        RouterEndpoint::new(24, RouterUpdate { essid: "a[b".into(), ..RouterUpdate::default() })
            .essid_markup(),
        "[black bold on cyan] a\\[b [/black bold on cyan]"
    );

    let wps = RouterUpdate {
        wps: true,
        identity_details: Some("details".into()),
        identity: "Device Model".into(),
        ..RouterUpdate::default()
    };
    let mut ep = RouterEndpoint::new(24, wps.clone());
    assert_eq!(ep.identity_label(), "Device Model");
    assert!(ep.probe_visible());
    assert_eq!(ep.probe_icon(), "🔍");
    assert_eq!(ep.probe_tooltip(), "Probe AP for WPS/WSC attributes");
    assert!(!ep.identity_button_disabled());
    assert!(ep.identity_known());
    assert_eq!(ep.press_identity(), Some(RouterAction::IdentityRequested("details".into())));
    assert_eq!(ep.press_probe(), Some(RouterAction::ProbeRequested));

    let m1 = RouterUpdate { has_m1: true, probing: true, ..wps };
    let res = ep.update(m1);
    assert!(res.static_changed);
    assert!(!ep.probe_visible());
    assert_eq!(ep.probe_icon(), "❌");
    assert!(!ep.probe_disabled());
    assert_eq!(ep.probe_tooltip(), "Cancel WPS/WSC probe");
    assert_eq!(ep.identity_label(), "Device Model");
    assert_eq!(ep.press_probe(), Some(RouterAction::ProbeCancelRequested));
}

#[test]
fn router_power_line_and_update_flags() {
    let ep = router();
    let line = ep.power_line();
    assert!(line.ends_with(" -42 dBm"));
    assert_eq!(line.chars().count(), 24);
    let mut ep = router();
    let first = ep.update(ep.state.clone());
    assert!(first.power_changed);
    let second = ep.update(ep.state.clone());
    assert!(!second.power_changed);
    assert!(!second.static_changed);
    assert_eq!(truncate("abcdefghijklmnopqrstuvwxyz", 20), "abcdefghijklmnopqrs…");
    assert_eq!(truncate("short", 20), "short");
}
