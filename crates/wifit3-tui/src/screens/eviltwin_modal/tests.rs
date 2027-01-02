use super::*;
use crate::screens::iface::FakeMacSupport;
use wifit3_types::Bssid;

fn ap(channel: u8, pmf_capable: bool, pmf_required: bool) -> AccessPoint {
    let mut ap = AccessPoint::new(Bssid::parse("00:00:00:00:00:01").expect("bssid"));
    ap.channel = channel.into();
    ap.pmf_capable = pmf_capable;
    ap.pmf_required = pmf_required;
    ap
}

fn iface(name: &str, channels: &[u8]) -> HostIface {
    HostIface {
        name: name.into(),
        chipset: Some(name.to_ascii_uppercase()),
        supported_channels: channels.to_vec(),
        fake_mac: FakeMacSupport::Spoofable,
        ..HostIface::default()
    }
}

#[test]
fn defaults_single_card_and_cycles() {
    let target = ap(6, false, false);
    let members = vec![iface("w0", &[1, 6])];
    let mut modal = EvilTwinModal::new(&target, &members);
    assert_eq!(modal.title(), "Evil Twin");
    assert!(!modal.robust_frames_blocked());
    assert_eq!(modal.modes(), [true, true, true]);
    assert_eq!(modal.cycle_index(), DEFAULT_CYCLE);
    assert_eq!(EvilTwinModal::cycle_choices()[DEFAULT_CYCLE], "30 seconds");
    assert_eq!(modal.form.channel, 6);
    assert_eq!(modal.form.bssid_text, "00:00:00:00:00:02");
    assert_eq!(modal.warning(), Some(SAME_IFACE_WARNING));
    assert_eq!(modal.warn_text(), Some(SAME_IFACE_WARNING));
    let input = modal.submit().expect("eviltwin input");
    assert_eq!(input.twin_iface.as_deref(), Some("w0"));
    assert_eq!(input.punt_iface.as_deref(), Some("w0"));
    assert_eq!(input.twin_channel, 6);
    assert_eq!(input.twin_bssid, "00:00:00:00:00:02");
    assert_eq!(input.punt_modes, vec![PuntMode::Deauth, PuntMode::Csa, PuntMode::Btm]);
    assert_eq!(input.csa_channel, None);
    assert_eq!(input.punt_period_sec, Some(30.0));
    assert!(!input.punt_once);
}

#[test]
fn pmf_blocks_deauth_and_btm_and_defaults_to_csa_only() {
    let target = ap(6, true, true);
    let members = vec![iface("w0", &[6]), iface("w1", &[6])];
    let mut modal = EvilTwinModal::new(&target, &members);
    assert!(modal.robust_frames_blocked());
    assert_eq!(modal.modes(), [false, true, false]);
    assert_eq!(modal.mode_tooltip(PuntMode::Deauth), Some(DEAUTH_TOOLTIP));
    assert_eq!(modal.mode_tooltip(PuntMode::Btm), Some(BTM_TOOLTIP));
    assert_eq!(modal.mode_tooltip(PuntMode::Csa), None);
    assert!(!modal.set_mode(PuntMode::Deauth, true));
    assert!(modal.set_mode(PuntMode::Csa, false));
    assert!(modal.set_mode(PuntMode::Csa, true));
    // Two different cards: no same-interface warning.
    assert_eq!(modal.form.selected_host_name(), Some("w0"));
    assert_eq!(modal.form.selected_punter_name(), Some("w1"));
    assert_eq!(modal.warning(), None);
    // Picking the same card for punter warns.
    assert!(modal.select_punter(0));
    assert_eq!(modal.warning(), Some(SAME_IFACE_WARNING));
    assert!(modal.bssid_plus_one());
    modal.set_cycle_index(1);
    let input = modal.submit().expect("input");
    assert_eq!(input.punt_modes, vec![PuntMode::Csa]);
    assert_eq!(input.punt_period_sec, Some(30.0));
    assert!(input.punt_once);
    modal.set_cycle_index(0);
    let input = modal.submit().expect("never");
    assert_eq!(input.punt_period_sec, None);
    assert!(!input.punt_once);
}

#[test]
fn channel_defaults_to_csa_decoy_when_available() {
    let target = ap(1, false, false);
    let members = vec![iface("w0", &[1, 6]), iface("w1", &[1, 6])];
    let modal = EvilTwinModal::new(&target, &members);
    assert_eq!(modal.form.channel, 6);
    assert_eq!(modal.form.channel_options(), vec![1, 6]);
    assert_eq!(modal.form.bssid_text, "00:00:00:00:00:01");
}

#[test]
fn invalid_bssid_and_collision_errors() {
    let target = ap(6, false, false);
    let members = vec![iface("w0", &[1, 6])];
    let mut modal = EvilTwinModal::new(&target, &members);
    modal.set_bssid_text("nope");
    assert_eq!(modal.submit().unwrap_err(), INVALID_BSSID);
    assert_eq!(modal.warn_text(), Some(INVALID_BSSID));
    // Switch to two cards to unlock channel and mirrored BSSID.
    let members = vec![iface("w0", &[1, 6]), iface("w1", &[1, 6])];
    let mut modal = EvilTwinModal::new(&target, &members);
    modal.set_bssid_text("00:00:00:00:00:01");
    assert!(modal.select_channel(6));
    assert_eq!(modal.submit().unwrap_err(), COLLISION_ERROR);
    assert_eq!(modal.warn_text(), Some(COLLISION_ERROR));
    assert!(modal.select_channel(1));
    assert!(modal.submit().is_ok());
    assert_eq!(modal.cancel(), None);
}
