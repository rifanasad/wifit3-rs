
use super::*;
use crate::screens::iface::FakeMacSupport;

fn iface(name: &str) -> HostIface {
    HostIface {
        name: name.into(),
        chipset: Some(name.to_ascii_uppercase()),
        supported_channels: vec![6],
        fake_mac: FakeMacSupport::Spoofable,
        ..HostIface::default()
    }
}

#[test]
fn defaults_fill_placeholders_and_trim_fallbacks() {
    let mut modal = PortalModal::new("00:00:00:00:00:01", 6, &[iface("w0")]);
    assert_eq!(modal.title(), "Portal");
    assert_eq!(modal.title_text(), "Sign in to Wi-Fi");
    assert_eq!(modal.message_text(), "Enter the Wi-Fi password to continue.");
    assert_eq!(modal.button_text(), "Connect");
    assert_eq!(modal.redirect_placeholder(), "optional, after verify");
    assert!(modal.portal_dir_placeholder().ends_with("/wifit3/portal"));
    modal.set_title_text("   ");
    modal.set_message_text(" Hi ");
    modal.set_button_text("");
    modal.set_redirect_text("  https://example.test/ok ");
    let input = modal.submit_with(|_| false).expect("portal input");
    assert_eq!(input.host_iface.as_deref(), Some("w0"));
    assert_eq!(input.title, "Sign in to Wi-Fi");
    assert_eq!(input.message, "Hi");
    assert_eq!(input.button_text, "Connect");
    assert_eq!(input.redirect_url, "https://example.test/ok");
    assert_eq!(input.portal_dir, "");
}

#[test]
fn redirect_control_characters_rejected() {
    let mut modal = PortalModal::new("00:00:00:00:00:01", 6, &[iface("w0")]);
    for bad in ["http://x\nnext", "a\rb", "a\0b"] {
        modal.set_redirect_text(bad);
        assert_eq!(modal.submit_with(|_| false).unwrap_err(), REDIRECT_CONTROL_ERROR);
        assert_eq!(modal.warn(), Some(REDIRECT_CONTROL_ERROR));
    }
}

#[test]
fn portal_dir_file_rejected_and_home_expanded() {
    let mut modal = PortalModal::new("00:00:00:00:00:01", 6, &[iface("w0")]);
    modal.set_home(Some("/home/tester"));
    modal.set_portal_dir_text("  ~/templates/portal  ");
    let mut seen = String::new();
    let input = modal
        .submit_with(|expanded| {
            seen = expanded.to_string();
            false
        })
        .expect("portal input");
    assert_eq!(seen, "/home/tester/templates/portal");
    assert_eq!(input.portal_dir, "~/templates/portal");

    let error =
        modal.submit_with(|expanded| expanded == "/home/tester/templates/portal").unwrap_err();
    assert_eq!(error, PORTAL_DIR_ERROR);
    assert_eq!(modal.warn(), Some(PORTAL_DIR_ERROR));
}

#[test]
fn invalid_bssid_wins_before_other_checks() {
    let mut modal = PortalModal::new("00:00:00:00:00:01", 6, &[iface("w0")]);
    modal.set_bssid_text("bad");
    modal.set_redirect_text("a\nb");
    assert_eq!(modal.submit_with(|_| true).unwrap_err(), INVALID_BSSID);
    modal.set_bssid_text("AA:BB:CC:DD:EE:FF");
    modal.set_redirect_text("");
    let input = modal.submit_with(|_| true).expect("ok");
    assert_eq!(input.host_bssid, "aa:bb:cc:dd:ee:ff");
    assert_eq!(modal.cancel(), None);
}

#[test]
fn config_overrides_blank_title_and_bssid_actions() {
    let config = PortalConfig {
        title: "Custom Title".into(),
        message: String::new(),
        button_text: "Go".into(),
        redirect_url: "https://x.test".into(),
        portal_dir: "portal".into(),
        default_portal_dir: "/default".into(),
    };
    let mut modal = PortalModal::with_config("00:00:00:00:00:01", 6, &[iface("w0")], &config);
    assert_eq!(modal.title_text(), "Custom Title");
    assert_eq!(modal.portal_dir_placeholder(), "/default");
    assert!(modal.bssid_same());
    assert!(modal.bssid_plus_one());
    assert_eq!(modal.form.bssid_text, "00:00:00:00:00:02");
    assert!(modal.bssid_random([9, 8, 7, 6, 5]));
    assert_eq!(modal.form.bssid_text, "02:09:08:07:06:05");
}
