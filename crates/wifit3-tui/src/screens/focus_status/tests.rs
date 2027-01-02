//! Composer tests: fake-auth values, WEP footer, EAP/SAE/PMF lines and the
//! dashboard footer composition (focus_model.py:148-219, 261-287).

use super::*;
use wifit3_types::Bssid;
use wifit3_types::dot11::{AKM_PSK, AKM_SAE, SaeCommitStatus, SaePwe};

fn ap() -> AccessPoint {
    AccessPoint::new(Bssid::parse("00:11:22:33:44:55").expect("bssid"))
}

fn label(t: u8) -> Option<String> {
    match t {
        13 => Some("EAP-TLS".to_string()),
        25 => Some("EAP-PEAP".to_string()),
        _ => None,
    }
}

#[test]
fn fakeauth_value_covers_off_idle_and_phases() {
    assert_eq!(fakeauth_value(FakeAuth::Off, 0.0, false), "Off");
    assert_eq!(fakeauth_value(FakeAuth::Idle, 0.0, false), "Idle");
    let associated = FakeAuthProgress {
        phase: FakeAuthPhase::Associated,
        next_reauth_at: Some(100.0),
        fail_reason: None,
    };
    assert_eq!(
        fakeauth_value(FakeAuth::Running(&associated), 90.0, false),
        "✓ Associated (re-auth in 10s)"
    );
    // compact drops the countdown; a past deadline clamps to 0s
    assert_eq!(fakeauth_value(FakeAuth::Running(&associated), 90.0, true), "✓ Associated");
    let past = FakeAuthProgress { next_reauth_at: Some(50.0), ..associated.clone() };
    assert_eq!(
        fakeauth_value(FakeAuth::Running(&past), 90.0, false),
        "✓ Associated (re-auth in 0s)"
    );
    let authing =
        FakeAuthProgress { phase: FakeAuthPhase::Authenticating, ..FakeAuthProgress::default() };
    assert_eq!(fakeauth_value(FakeAuth::Running(&authing), 0.0, false), "Associating…");
    let failed = FakeAuthProgress {
        phase: FakeAuthPhase::Failed,
        fail_reason: Some("timeout".to_string()),
        ..FakeAuthProgress::default()
    };
    assert_eq!(fakeauth_value(FakeAuth::Running(&failed), 0.0, false), "Failed: timeout");
    let bare = FakeAuthProgress { phase: FakeAuthPhase::Failed, ..FakeAuthProgress::default() };
    assert_eq!(fakeauth_value(FakeAuth::Running(&bare), 0.0, false), "Failed: unknown");
    let other = FakeAuthProgress { phase: FakeAuthPhase::Other, ..FakeAuthProgress::default() };
    assert_eq!(fakeauth_value(FakeAuth::Running(&other), 0.0, false), "Idle");
}

#[test]
fn wep_footer_groups_counts_and_tags_the_threshold() {
    assert_eq!(wep_status_lines(0, None), vec!["Usable IVs: 0/10k"]);
    assert_eq!(wep_status_lines(1234, None), vec!["Usable IVs: 1,234/10k"]);
    assert_eq!(wep_status_lines(12_345, None), vec!["Usable IVs: 12,345"]);
    let progress =
        FakeAuthProgress { phase: FakeAuthPhase::Authenticating, ..FakeAuthProgress::default() };
    assert_eq!(
        wep_status_lines(5, Some(FakeAuth::Running(&progress))),
        vec!["Fake-Auth: Associating…", "Usable IVs: 5/10k"]
    );
    assert_eq!(grouped(999), "999");
    assert_eq!(grouped(1_000_000), "1,000,000");
}

#[test]
fn eap_methods_exclude_framing_and_join_labels() {
    assert_eq!(eap_methods(&ap(), label), None);
    let mut point = ap();
    point.observed_eap_methods.insert(13);
    point.observed_eap_methods.insert(25);
    assert_eq!(eap_methods(&point, label).as_deref(), Some("EAP: EAP-TLS · EAP-PEAP"));
    // framing-only observations fall back to showing them
    let mut framing = ap();
    framing.observed_eap_methods.insert(1);
    framing.observed_eap_methods.insert(2);
    assert_eq!(eap_methods(&framing, |_| None).as_deref(), Some("EAP: type 1 · type 2"));
    // framing seen alongside a real method: only the method shows
    let mut mixed = ap();
    mixed.observed_eap_methods.insert(2);
    mixed.observed_eap_methods.insert(25);
    assert_eq!(eap_methods(&mixed, label).as_deref(), Some("EAP: EAP-PEAP"));
}

#[test]
fn sae_status_reports_pwe_and_seen_commits() {
    assert_eq!(sae_status(&ap()), None);
    let mut point = ap();
    point.akm_suites = vec![AKM_SAE];
    assert_eq!(sae_status(&point).as_deref(), Some("PWE: H&P"));
    point.sae_pwe = SaePwe::Both;
    point.observed_sae_methods.insert(SaeCommitStatus::HashToElement);
    point.observed_sae_methods.insert(SaeCommitStatus::HuntAndPeck);
    assert_eq!(sae_status(&point).as_deref(), Some("PWE: H&P+H2E (seen H&P/H2E)"));
}

#[test]
fn pmf_status_follows_the_posture() {
    let mut point = ap();
    assert_eq!(pmf_status(&point), "Disabled");
    point.pmf_capable = true;
    assert_eq!(pmf_status(&point), "Optional");
    point.pmf_required = true;
    assert_eq!(pmf_status(&point), "Required");
    point.pmf_capable = false;
    assert_eq!(pmf_status(&point), "Invalid");
}

#[test]
fn wep_key_hex_and_ascii_formats_printable_keys() {
    // 61 62 63 = "abc", all printable
    assert_eq!(wep_key_hex_and_ascii("616263"), "616263 = \"abc\"");
    assert_eq!(wep_key_hex_and_ascii("00ff10"), "00ff10");
    assert_eq!(wep_key_hex_and_ascii("zz"), "zz");
}

#[test]
fn status_under_dash_prefers_active_then_wep_then_full_footer() {
    let mut point = ap();
    // an active campaign's footer wins outright
    assert_eq!(status_under_dash(&point, Some(vec!["dash".to_string()]), 0, label), vec!["dash"]);
    // WEP targets get the IV footer only
    point.encryption = "WEP".to_string();
    assert_eq!(status_under_dash(&point, None, 7, label), vec!["Usable IVs: 7/10k"]);
    // RSN WPA2-PSK: encryption line + PMF/WPS/EAP parts + SAE line
    let mut rsn = ap();
    rsn.akms = vec!["PSK".to_string()];
    rsn.akm_suites = vec![AKM_PSK];
    rsn.rsn_valid = true;
    rsn.wps = true;
    rsn.wps_version = Some("2.0".to_string());
    rsn.observed_eap_methods.insert(13);
    let lines = status_under_dash(&rsn, None, 0, label);
    assert_eq!(lines[0], "Encryption: WPA2 (PSK)");
    assert_eq!(lines[1], "PMF: Disabled  ·  WPS: 2.0 🔓  ·  EAP: EAP-TLS");
    // SAE APs append the PWE line
    let mut sae_ap = ap();
    sae_ap.akm_suites = vec![AKM_SAE];
    sae_ap.wpa3 = true;
    let lines = status_under_dash(&sae_ap, None, 0, label);
    assert_eq!(lines.last().unwrap(), "PWE: H&P");
}
