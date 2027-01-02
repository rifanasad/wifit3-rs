//! Headline state-machine tests: enterprise/OWE first, recovered-credential
//! badges, silenced, and the listening/capturing/captured states
//! (focus_model.py:307-423).

use super::*;
use wifit3_types::Bssid;
use wifit3_types::dot11::{AKM_OWE, AKM_PSK, AKM_SAE, ENTERPRISE_AKM_SUITES};
use wifit3_types::{EapolHandshake, HandshakeMessage, MacAddress};

fn ap() -> AccessPoint {
    AccessPoint::new(Bssid::parse("00:11:22:33:44:55").expect("bssid"))
}

fn inputs() -> HeadlineInputs<'static> {
    HeadlineInputs { captures_dir: "captures", ..HeadlineInputs::default() }
}

fn frame(msg_num: u8) -> HandshakeMessage {
    HandshakeMessage {
        raw: vec![msg_num],
        msg_num,
        replay_hex: "0000000000000000".to_string(),
        nonce: vec![msg_num; 32],
        mic: vec![0x11; 16],
        eapol_payload: vec![0u8; 120],
        timestamp: 0.0,
        akm: None,
        akm_selection_rejected: false,
        mdid: Vec::new(),
        r0khid: Vec::new(),
        r1khid: Vec::new(),
    }
}

fn handshake(msgs: Vec<u8>, with_beacon: bool) -> EapolHandshake {
    let mut hs = EapolHandshake::new(
        Bssid::parse("00:11:22:33:44:55").expect("bssid"),
        MacAddress::parse("AA:BB:CC:DD:EE:FF").expect("mac"),
    );
    if with_beacon {
        // complete_instances() counts only beaconed, pairable captures.
        hs.beacon_frame = Some(b"beacon".to_vec());
    }
    for msg in msgs {
        hs.messages.push(frame(msg));
    }
    hs
}

#[test]
fn active_campaign_headlines_win() {
    let mut inputs = inputs();
    inputs.active_headlines = Some(vec!["campaign busy".to_string()]);
    assert_eq!(status_headlines(&ap(), &inputs), vec!["campaign busy"]);
}

#[test]
fn enterprise_and_owe_are_reported_before_credentials() {
    let mut enterprise = ap();
    enterprise.akm_suites = vec![ENTERPRISE_AKM_SUITES[0]];
    enterprise.rsn_valid = true;
    assert_eq!(
        status_headlines(&enterprise, &inputs()),
        vec!["● WPA2/Enterprise: not yet supported"]
    );
    let mut wpa3_ent = ap();
    wpa3_ent.akm_suites = vec![ENTERPRISE_AKM_SUITES[0]];
    wpa3_ent.wpa3 = true;
    wpa3_ent.transition_mode = true;
    assert_eq!(
        status_headlines(&wpa3_ent, &inputs()),
        vec!["● WPA3/Enterprise transition: not yet supported"]
    );
    let mut owe = ap();
    owe.akm_suites = vec![AKM_OWE];
    assert_eq!(
        status_headlines(&owe, &inputs()),
        vec!["● OWE (Enhanced Open): Diffie-Hellman key, nothing to crack"]
    );
}

#[test]
fn recovered_wep_and_psk_badges() {
    let mut wep = ap();
    wep.encryption = "WEP".to_string();
    wep.wep_key = Some(b"abc".to_vec());
    assert_eq!(
        status_headlines(&wep, &inputs()),
        vec!["✓ WEP key: 616263 = \"abc\"", "● Listening for WEP IVs"]
    );

    let mut inputs = inputs();
    inputs.known_psk = Some("pass".to_string());
    assert_eq!(
        status_headlines(&ap(), &inputs),
        vec!["✓ PSK: pass", "● Listening for handshake + PMKID"]
    );
    // the same PSK unverified against a matching vault key
    inputs.ap_state = ApStateView {
        status: PasswordStatus::NotVerified,
        status_key: Some(KeyView { capture_type: CaptureType::WpaPsk, value: "pass".to_string() }),
        crackable_sae_commits: 0,
    };
    assert_eq!(status_headlines(&ap(), &inputs)[0], "PSK: pass NOT VERIFIED");
    // no known PSK: the stale vault key's value with its status
    inputs.known_psk = None;
    inputs.ap_state = ApStateView {
        status: PasswordStatus::Stale,
        status_key: Some(KeyView { capture_type: CaptureType::WpaPsk, value: "old".to_string() }),
        crackable_sae_commits: 0,
    };
    assert_eq!(status_headlines(&ap(), &inputs)[0], "PSK: old STALE PASSWORD");
}

#[test]
fn silenced_and_wep_passive_states() {
    let mut silenced = inputs();
    silenced.silenced = true;
    assert_eq!(
        status_headlines(&ap(), &silenced),
        vec!["● Silenced", "campaigns off, handshakes ignored · press s to resume"]
    );

    let mut wep = ap();
    wep.encryption = "WEP".to_string();
    assert_eq!(status_headlines(&wep, &inputs()), vec!["● Listening for WEP IVs"]);
    wep.wep = Some(wifit3_types::models::WepStats { unique_ivs: 1234 });
    assert_eq!(
        status_headlines(&wep, &inputs()),
        vec!["● Listening for WEP IVs", "1,234 captured · press Replay to generate more"]
    );
}

#[test]
fn captured_partial_and_open_states() {
    // complete 4-way → captured headline with the captures dir
    let mut captured = ap();
    captured.encryption = "WPA2".to_string();
    captured
        .handshakes
        .insert(MacAddress::parse("AA:BB:CC:DD:EE:FF").expect("mac"), handshake(vec![1, 2], true));
    assert_eq!(
        status_headlines(&captured, &inputs()),
        vec!["✓ Captured handshake ×1", "saved to captures"]
    );

    // M1 only → capturing headline with the per-message breakdown
    let mut partial = ap();
    partial.encryption = "WPA2".to_string();
    partial
        .handshakes
        .insert(MacAddress::parse("AA:BB:CC:DD:EE:FF").expect("mac"), handshake(vec![1], false));
    assert_eq!(
        status_headlines(&partial, &inputs()),
        vec!["◌ Capturing handshake", "M1×1: deauth a client to force a re-handshake"]
    );

    // open network → nothing to capture
    let mut open = ap();
    open.encryption = "OPEN".to_string();
    assert_eq!(status_headlines(&open, &inputs()), vec!["● Open network: no handshake to capture"]);
}

#[test]
fn unsupported_akm_and_default_listening() {
    let mut sae = ap();
    sae.encryption = "WPA3".to_string();
    sae.akm_suites = vec![wifit3_types::dot11::AKM_SAE];
    assert_eq!(
        status_headlines(&sae, &inputs()),
        vec!["● Not yet supported: no crack path for this AKM"]
    );

    let mut legacy = ap();
    legacy.encryption = "WPA-TKIP".to_string();
    assert_eq!(
        status_headlines(&legacy, &inputs()),
        vec!["● Listening for handshake + PMKID", "passive: deauth a client to force a handshake"]
    );
}

struct ShapeCase {
    name: &'static str,
    ap: AccessPoint,
    expected: &'static [&'static str],
    /// 802.1X/OWE states are reported before credentials and silenced.
    guard_first: bool,
    /// Tail line paired with a known-PSK badge.
    psk_tail: &'static str,
}

fn shape_cases() -> Vec<ShapeCase> {
    let mut cases = Vec::new();

    let mut open = ap();
    open.encryption = "OPEN".to_string();
    cases.push(ShapeCase {
        name: "open",
        ap: open,
        expected: &["● Open network: no handshake to capture"],
        guard_first: false,
        psk_tail: "● Listening for handshake + PMKID",
    });

    let mut wep = ap();
    wep.encryption = "WEP".to_string();
    cases.push(ShapeCase {
        name: "wep",
        ap: wep,
        expected: &["● Listening for WEP IVs"],
        guard_first: false,
        psk_tail: "● Listening for handshake + PMKID",
    });

    let mut ent_wpa2 = ap();
    ent_wpa2.akm_suites = vec![ENTERPRISE_AKM_SUITES[0]];
    ent_wpa2.rsn_valid = true;
    cases.push(ShapeCase {
        name: "enterprise-wpa2",
        ap: ent_wpa2,
        expected: &["● WPA2/Enterprise: not yet supported"],
        guard_first: true,
        psk_tail: "",
    });

    let mut ent_wpa = ap();
    ent_wpa.akm_suites = vec![ENTERPRISE_AKM_SUITES[0]];
    cases.push(ShapeCase {
        name: "enterprise-wpa",
        ap: ent_wpa,
        expected: &["● WPA/Enterprise: not yet supported"],
        guard_first: true,
        psk_tail: "",
    });

    let mut ent_wpa3 = ap();
    ent_wpa3.akm_suites = vec![ENTERPRISE_AKM_SUITES[0]];
    ent_wpa3.wpa3 = true;
    cases.push(ShapeCase {
        name: "enterprise-wpa3",
        ap: ent_wpa3,
        expected: &["● WPA3/Enterprise: not yet supported"],
        guard_first: true,
        psk_tail: "",
    });

    let mut ent_wpa3_tr = ap();
    ent_wpa3_tr.akm_suites = vec![ENTERPRISE_AKM_SUITES[0]];
    ent_wpa3_tr.wpa3 = true;
    ent_wpa3_tr.transition_mode = true;
    cases.push(ShapeCase {
        name: "enterprise-wpa3-transition",
        ap: ent_wpa3_tr,
        expected: &["● WPA3/Enterprise transition: not yet supported"],
        guard_first: true,
        psk_tail: "",
    });

    let mut owe = ap();
    owe.akm_suites = vec![AKM_OWE];
    cases.push(ShapeCase {
        name: "owe",
        ap: owe,
        expected: &["● OWE (Enhanced Open): Diffie-Hellman key, nothing to crack"],
        guard_first: true,
        psk_tail: "",
    });

    let mut wpa3_sae = ap();
    wpa3_sae.wpa3 = true;
    wpa3_sae.akm_suites = vec![AKM_SAE];
    cases.push(ShapeCase {
        name: "wpa3-sae",
        ap: wpa3_sae,
        expected: &["● WPA3/SAE: passive capture not applicable"],
        guard_first: false,
        psk_tail: "● Not yet supported: no crack path for this AKM",
    });

    let mut unsupported = ap();
    unsupported.encryption = "WPA3".to_string();
    unsupported.akm_suites = vec![AKM_SAE];
    cases.push(ShapeCase {
        name: "unsupported-akm",
        ap: unsupported,
        expected: &["● Not yet supported: no crack path for this AKM"],
        guard_first: false,
        psk_tail: "● Not yet supported: no crack path for this AKM",
    });

    let mut captured = ap();
    captured.encryption = "WPA2".to_string();
    captured.akm_suites = vec![AKM_PSK];
    captured
        .handshakes
        .insert(MacAddress::parse("AA:BB:CC:DD:EE:FF").expect("mac"), handshake(vec![1, 2], true));
    cases.push(ShapeCase {
        name: "with-handshakes",
        ap: captured,
        expected: &["✓ Captured handshake ×1", "saved to captures"],
        guard_first: false,
        psk_tail: "● Listening for handshake + PMKID",
    });

    cases
}

fn assert_lines(actual: Vec<String>, expected: &[&str], context: &str) {
    let expected: Vec<String> = expected.iter().map(|line| (*line).to_string()).collect();
    assert_eq!(actual, expected, "{context}");
}

/// Headline determinism + precedence matrix over AP shapes
/// (baseline `focus_model.py:332-423`): active campaign first, then
/// enterprise/OWE, then recovered credentials, then silenced, then passive
/// capture states.
#[test]
fn headline_determinism_and_precedence_matrix() {
    for case in shape_cases() {
        let case_ap = &case.ap;
        let first = status_headlines(case_ap, &inputs());
        let second = status_headlines(case_ap, &inputs());
        assert_eq!(first, second, "{}: non-deterministic", case.name);
        assert_lines(first, case.expected, &format!("{}: default", case.name));

        // Active campaign headlines win outright, even an empty list.
        let mut active = inputs();
        active.active_headlines = Some(vec!["campaign busy".to_string()]);
        assert_eq!(
            status_headlines(case_ap, &active),
            vec!["campaign busy"],
            "{}: active override",
            case.name
        );
        active.active_headlines = Some(Vec::new());
        assert!(
            status_headlines(case_ap, &active).is_empty(),
            "{}: empty active override",
            case.name
        );

        // Silenced: enterprise/OWE still wins; otherwise the silenced lines show.
        let mut silenced = inputs();
        silenced.silenced = true;
        let silenced_lines = status_headlines(case_ap, &silenced);
        if case.guard_first {
            assert_lines(
                silenced_lines,
                case.expected,
                &format!("{}: guard before silenced", case.name),
            );
        } else {
            assert_lines(
                silenced_lines,
                &["● Silenced", "campaigns off, handshakes ignored · press s to resume"],
                &format!("{}: silenced", case.name),
            );
        }

        // Credentials: enterprise/OWE still wins; otherwise the PSK badge + tail.
        let mut cred = inputs();
        cred.known_psk = Some("pass".to_string());
        let cred_lines = status_headlines(case_ap, &cred);
        if case.guard_first {
            assert_lines(
                cred_lines,
                case.expected,
                &format!("{}: guard before credentials", case.name),
            );
        } else {
            assert_lines(
                cred_lines,
                &["✓ PSK: pass", case.psk_tail],
                &format!("{}: credentials", case.name),
            );
        }

        // Credentials outrank silenced.
        let mut cred_silenced = inputs();
        cred_silenced.known_psk = Some("pass".to_string());
        cred_silenced.silenced = true;
        assert_eq!(
            status_headlines(case_ap, &cred_silenced),
            status_headlines(case_ap, &cred),
            "{}: credentials must outrank silenced",
            case.name
        );
    }
}

/// Recovered WEP key badge outranks both a known PSK and the silenced state
/// (baseline `focus_model.py:319-329`, `360-380`).
#[test]
fn wep_badge_beats_psk_badge_and_silenced() {
    let mut wep = ap();
    wep.encryption = "WEP".to_string();
    wep.wep_key = Some(b"abc".to_vec());
    let mut inputs = inputs();
    inputs.known_psk = Some("pass".to_string());
    inputs.silenced = true;
    assert_eq!(
        status_headlines(&wep, &inputs),
        vec!["✓ WEP key: 616263 = \"abc\"", "● Listening for WEP IVs"]
    );
}
