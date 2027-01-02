//! Behaviour tests for the ENCRYPT-cell model: evidence rules, compact
//! formatting and the per-bucket cells/actionability (baseline
//! `encryption_format.py` semantics, plain text).

use wifit3_types::dot11::{
    AKM_PSK, AKM_PSK_SHA256, AKM_PSK_SHA384, AKM_SAE, ENTERPRISE_AKM_SUITES, SaeCommitStatus,
    SaePwe,
};
use wifit3_types::models::WepStats;
use wifit3_types::{AccessPoint, Bssid};

use super::*;

fn ap() -> AccessPoint {
    AccessPoint::new(Bssid::parse("00:11:22:33:44:55").expect("bssid"))
}

fn named(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

#[test]
fn psk_capture_supported_follows_evidence() {
    let mut a = ap();
    a.akm_suites = vec![AKM_PSK];
    assert_eq!(psk_capture_supported(&a), Some(true));
    let mut s = ap();
    s.akm_suites = vec![AKM_SAE];
    assert_eq!(psk_capture_supported(&s), Some(false));
    let mut v = ap();
    v.akms = named(&["VENDOR-X"]);
    assert_eq!(psk_capture_supported(&v), Some(false));
    let mut w = ap();
    w.encryption = "WPA".to_string();
    assert_eq!(psk_capture_supported(&w), Some(false));
    let mut wp = ap();
    wp.encryption = "WPA-TKIP".to_string();
    assert_eq!(psk_capture_supported(&wp), Some(false));
    let mut w3 = ap();
    w3.encryption = "WPA3-SAE".to_string();
    assert_eq!(psk_capture_supported(&w3), Some(false));
    let mut o = ap();
    o.encryption = "OWE".to_string();
    assert_eq!(psk_capture_supported(&o), Some(false));
    // WEP has no AKM evidence in this model → None
    assert_eq!(psk_capture_supported(&ap()), None);
}

#[test]
fn iv_counts_compact() {
    assert_eq!(format_iv_count(0), "0");
    assert_eq!(format_iv_count(999), "999");
    assert_eq!(format_iv_count(1000), "1k");
    assert_eq!(format_iv_count(1234), "1.2k");
    assert_eq!(format_iv_count(12_345), "12.3k");
    assert_eq!(format_iv_count(1_000_000), "1M");
    assert_eq!(format_iv_count(12_345_678), "12.3M");
}

#[test]
fn akms_collapse_to_tokens() {
    assert_eq!(simplified_akms(&named(&["PSK", "FT-PSK"])), "PSK/FT-PSK");
    assert_eq!(simplified_akms(&named(&["SAE-EXT-KEY", "PSK"])), "PSK/SAE");
    assert_eq!(simplified_akms(&named(&["OWE"])), "OWE");
    assert_eq!(simplified_akms(&named(&["VENDOR-X", "PSK"])), "PSK/VENDOR-X");
    assert_eq!(simplified_akms(&named(&["EAP-SUITE-B-192"])), "SUITE-B-192");
    assert_eq!(simplified_akms(&[]), "");
}

#[test]
fn sae_labels() {
    assert_eq!(sae_commit_status_label(SaeCommitStatus::HuntAndPeck), "H&P");
    assert_eq!(sae_commit_status_label(SaeCommitStatus::HashToElement), "H2E");
    assert_eq!(sae_commit_status_label(SaeCommitStatus::HashToElementPublicKey), "H2E+PK");
    assert_eq!(sae_pwe_label(SaePwe::HuntAndPeckOnly), "H&P");
    assert_eq!(sae_pwe_label(SaePwe::HashToElementOnly), "H2E");
    assert_eq!(sae_pwe_label(SaePwe::Both), "H&P+H2E");
}

#[test]
fn open_wep_and_unknown_cells() {
    // AccessPoint::new defaults to encryption "Unknown" → OPEN bucket
    let sum = EncryptionSummary::from_ap(&ap());
    assert_eq!(sum.kind, EncryptionType::Open);
    assert_eq!(sum.raw, "UNKNOWN");
    assert_eq!(sum.cell(false), "OPEN");
    assert_eq!(sum.actionability(), Actionability::Muted);

    let mut wep = ap();
    wep.encryption = "WEP".to_string();
    wep.wep = Some(WepStats { unique_ivs: 1234 });
    let sum = EncryptionSummary::from_ap(&wep);
    assert_eq!(sum.kind, EncryptionType::Wep);
    assert_eq!(sum.cell(false), "WEP·1.2k IVs");
    assert_eq!(sum.cell(true), "WEP");
    assert_eq!(sum.actionability(), Actionability::Attackable);

    let mut unk = ap();
    unk.encryption = "future-xyz".to_string();
    let sum = EncryptionSummary::from_ap(&unk);
    assert_eq!(sum.kind, EncryptionType::Unknown);
    assert_eq!(sum.raw, "FUTURE-XYZ");
    assert_eq!(sum.cell(false), "FUTURE-XYZ");
    assert_eq!(sum.actionability(), Actionability::Muted);
}

#[test]
fn rsn_cells_and_actionability() {
    // WPA2-PSK with a crackable suite: attackable; cipher only when detailed
    let mut wpa2 = ap();
    wpa2.akms = named(&["PSK"]);
    wpa2.akm_suites = vec![AKM_PSK];
    wpa2.pairwise_cipher = Some("CCMP".to_string());
    let sum = EncryptionSummary::from_ap(&wpa2);
    assert_eq!(sum.kind, EncryptionType::Wpa2);
    assert_eq!(sum.akms, "PSK");
    assert_eq!(sum.cell(false), "WPA2 (PSK)");
    assert_eq!(sum.cell(true), "WPA2 (PSK·CCMP)");
    assert_eq!(sum.actionability(), Actionability::Attackable);

    // WPA2-Enterprise: no passphrase attack yet
    let mut ent = ap();
    ent.akms = named(&["EAP"]);
    ent.akm_suites = vec![ENTERPRISE_AKM_SUITES[0]];
    let sum = EncryptionSummary::from_ap(&ent);
    assert_eq!(sum.kind, EncryptionType::Wpa2);
    assert!(sum.eap_only);
    assert_eq!(sum.cell(false), "WPA2 (EAP)");
    assert_eq!(sum.actionability(), Actionability::NoAttackYet);

    // Pure WPA3-SAE: out of scope
    let mut w3 = ap();
    w3.wpa3 = true;
    w3.akms = named(&["SAE"]);
    let sum = EncryptionSummary::from_ap(&w3);
    assert_eq!(sum.kind, EncryptionType::Wpa3);
    assert_eq!(sum.cell(false), "WPA3 (SAE)");
    assert_eq!(sum.actionability(), Actionability::OutOfScope);

    // 802.1X WPA3: no attack yet
    let mut w3e = ap();
    w3e.wpa3 = true;
    w3e.akms = named(&["EAP-SUITE-B-192"]);
    w3e.akm_suites = vec![ENTERPRISE_AKM_SUITES[0]];
    let sum = EncryptionSummary::from_ap(&w3e);
    assert!(sum.eap_only);
    assert_eq!(sum.actionability(), Actionability::NoAttackYet);

    // Transition with a crackable PSK on offer: attackable (green "2" tail)
    let mut tr = ap();
    tr.wpa3 = true;
    tr.transition_mode = true;
    tr.akms = named(&["PSK", "SAE"]);
    tr.akm_suites = vec![AKM_PSK, AKM_SAE];
    let sum = EncryptionSummary::from_ap(&tr);
    assert_eq!(sum.kind, EncryptionType::Wpa3Transition);
    assert_eq!(sum.cell(false), "WPA3→2 (PSK/SAE)");
    assert_eq!(sum.actionability(), Actionability::Attackable);

    // Enterprise transition (no PSK): no attack yet
    let mut tre = ap();
    tre.wpa3 = true;
    tre.transition_mode = true;
    tre.akms = named(&["EAP"]);
    tre.akm_suites = vec![ENTERPRISE_AKM_SUITES[0]];
    let sum = EncryptionSummary::from_ap(&tre);
    assert_eq!(sum.actionability(), Actionability::NoAttackYet);

    // OWE (Enhanced Open): no attack yet, no detail suffix
    let mut owe = ap();
    owe.akms = named(&["OWE"]);
    let sum = EncryptionSummary::from_ap(&owe);
    assert_eq!(sum.kind, EncryptionType::Owe);
    assert_eq!(sum.cell(false), "OWE");
    assert_eq!(sum.actionability(), Actionability::NoAttackYet);
}

#[test]
fn legacy_wpa1_cells() {
    let mut wpa1 = ap();
    wpa1.encryption = "WPA".to_string();
    let sum = EncryptionSummary::from_ap(&wpa1);
    assert_eq!(sum.kind, EncryptionType::Wpa1);
    assert_eq!(sum.cell(false), "WPA (PSK)");
    assert_eq!(sum.cell(true), "WPA (PSK·TKIP)");
    assert_eq!(sum.actionability(), Actionability::OutOfScope);

    let mut with_akm = ap();
    with_akm.encryption = "WPA-2".to_string();
    with_akm.akms = named(&["PSK"]);
    let sum = EncryptionSummary::from_ap(&with_akm);
    assert_eq!(sum.kind, EncryptionType::Wpa1);
    // AKMs present → the detail suffix replaces the fixed tail
    assert_eq!(sum.cell(false), "WPA (PSK)");
}

#[test]
fn format_encryption_matches_summary_cell() {
    let mut a = ap();
    a.encryption = "OPEN".to_string();
    assert_eq!(format_encryption(&a, false), "OPEN");
    assert_eq!(format_encryption(&a, false), EncryptionSummary::from_ap(&a).cell(false));
}

fn assert_bucket_consistency(sum: &EncryptionSummary) {
    match sum.kind {
        EncryptionType::Open => {
            assert_eq!(sum.actionability(), Actionability::Muted);
            assert_eq!(sum.cell(false), "OPEN");
            assert_eq!(sum.cell(true), "OPEN");
        }
        EncryptionType::Wep => {
            assert_eq!(sum.actionability(), Actionability::Attackable);
            assert_eq!(sum.cell(true), "WEP");
            assert!(sum.cell(false).starts_with("WEP·"));
            assert!(sum.cell(false).ends_with(" IVs"));
        }
        EncryptionType::Wpa2 => {
            let expected = if sum.psk_attackable {
                Actionability::Attackable
            } else {
                Actionability::NoAttackYet
            };
            assert_eq!(sum.actionability(), expected);
            assert!(sum.cell(false).starts_with("WPA2"));
        }
        EncryptionType::Wpa3 => {
            let expected =
                if sum.eap_only { Actionability::NoAttackYet } else { Actionability::OutOfScope };
            assert_eq!(sum.actionability(), expected);
            assert!(sum.cell(false).starts_with("WPA3"));
        }
        EncryptionType::Wpa3Transition => {
            let expected = if sum.psk_attackable {
                Actionability::Attackable
            } else if sum.eap_only {
                Actionability::NoAttackYet
            } else {
                Actionability::OutOfScope
            };
            assert_eq!(sum.actionability(), expected);
            assert!(sum.cell(false).starts_with("WPA3→2"));
        }
        EncryptionType::Owe => {
            assert_eq!(sum.actionability(), Actionability::NoAttackYet);
            assert_eq!(sum.cell(false), "OWE");
            assert_eq!(sum.cell(true), "OWE");
        }
        EncryptionType::Wpa1 => {
            assert_eq!(sum.actionability(), Actionability::OutOfScope);
            assert!(sum.cell(false).starts_with("WPA"));
        }
        EncryptionType::Unknown => {
            assert_eq!(sum.actionability(), Actionability::Muted);
            assert_eq!(sum.cell(false), sum.raw);
            assert_eq!(sum.cell(true), sum.raw);
            assert_eq!(sum.raw, sum.raw.to_ascii_uppercase());
        }
    }
}

/// ENCRYPT cell vs actionability rules across every bucket and evidence shape
/// (baseline `encryption_format.py:167-216`).
#[test]
fn cell_and_actionability_consistency_matrix() {
    let mut cases: Vec<(&str, AccessPoint, Actionability)> = Vec::new();

    cases.push(("open-default", ap(), Actionability::Muted));
    let mut open = ap();
    open.encryption = "OPEN".to_string();
    cases.push(("open-explicit", open, Actionability::Muted));
    let mut empty = ap();
    empty.encryption = String::new();
    cases.push(("open-empty", empty, Actionability::Muted));

    let mut wep = ap();
    wep.encryption = "WEP".to_string();
    cases.push(("wep-plain", wep, Actionability::Attackable));
    let mut wep_ivs = ap();
    wep_ivs.encryption = "wep".to_string();
    wep_ivs.wep = Some(WepStats { unique_ivs: 1234 });
    wep_ivs.pairwise_cipher = Some("CCMPX".to_string());
    cases.push(("wep-lower-ivs", wep_ivs, Actionability::Attackable));

    let mut wpa1 = ap();
    wpa1.encryption = "WPA".to_string();
    cases.push(("wpa1", wpa1, Actionability::OutOfScope));
    let mut wpa1_tkip = ap();
    wpa1_tkip.encryption = "WPA-TKIP".to_string();
    wpa1_tkip.akms = named(&["PSK"]);
    cases.push(("wpa1-tkip", wpa1_tkip, Actionability::OutOfScope));

    let mut wpa2_psk = ap();
    wpa2_psk.akms = named(&["PSK"]);
    wpa2_psk.akm_suites = vec![AKM_PSK];
    wpa2_psk.pairwise_cipher = Some("CCMPX".to_string());
    cases.push(("wpa2-psk", wpa2_psk, Actionability::Attackable));
    let mut wpa2_psk256 = ap();
    wpa2_psk256.akms = named(&["PSK-SHA256"]);
    wpa2_psk256.akm_suites = vec![AKM_PSK_SHA256];
    cases.push(("wpa2-psk256", wpa2_psk256, Actionability::Attackable));
    let mut wpa2_sha384 = ap();
    wpa2_sha384.akms = named(&["PSK-SHA384"]);
    wpa2_sha384.akm_suites = vec![AKM_PSK_SHA384];
    cases.push(("wpa2-sha384-only", wpa2_sha384, Actionability::NoAttackYet));
    let mut wpa2_ent = ap();
    wpa2_ent.akms = named(&["EAP"]);
    wpa2_ent.akm_suites = vec![ENTERPRISE_AKM_SUITES[0]];
    cases.push(("wpa2-enterprise", wpa2_ent, Actionability::NoAttackYet));
    let mut wpa2_vendor = ap();
    wpa2_vendor.akms = named(&["VENDOR-X"]);
    cases.push(("wpa2-vendor-akms", wpa2_vendor, Actionability::NoAttackYet));
    let mut wpa2_akms_only = ap();
    wpa2_akms_only.akms = named(&["PSK"]);
    cases.push(("wpa2-akms-only", wpa2_akms_only, Actionability::NoAttackYet));

    let mut wpa3_sae = ap();
    wpa3_sae.wpa3 = true;
    wpa3_sae.akms = named(&["SAE"]);
    wpa3_sae.akm_suites = vec![AKM_SAE];
    cases.push(("wpa3-sae", wpa3_sae, Actionability::OutOfScope));
    let mut wpa3_eap = ap();
    wpa3_eap.wpa3 = true;
    wpa3_eap.akms = named(&["EAP"]);
    wpa3_eap.akm_suites = vec![ENTERPRISE_AKM_SUITES[0]];
    cases.push(("wpa3-eap", wpa3_eap, Actionability::NoAttackYet));

    let mut tr_psk = ap();
    tr_psk.wpa3 = true;
    tr_psk.transition_mode = true;
    tr_psk.akms = named(&["PSK", "SAE"]);
    tr_psk.akm_suites = vec![AKM_PSK, AKM_SAE];
    cases.push(("wpa3-transition-psk", tr_psk, Actionability::Attackable));
    let mut tr_eap = ap();
    tr_eap.wpa3 = true;
    tr_eap.transition_mode = true;
    tr_eap.akms = named(&["EAP"]);
    tr_eap.akm_suites = vec![ENTERPRISE_AKM_SUITES[0]];
    cases.push(("wpa3-transition-eap", tr_eap, Actionability::NoAttackYet));
    let mut tr_sae = ap();
    tr_sae.wpa3 = true;
    tr_sae.transition_mode = true;
    tr_sae.akms = named(&["SAE"]);
    tr_sae.akm_suites = vec![AKM_SAE];
    cases.push(("wpa3-transition-sae", tr_sae, Actionability::OutOfScope));

    let mut owe = ap();
    owe.akms = named(&["OWE"]);
    cases.push(("owe", owe, Actionability::NoAttackYet));

    let mut unknown = ap();
    unknown.encryption = "future-xyz".to_string();
    cases.push(("unknown-raw", unknown, Actionability::Muted));
    let mut unknown_lower = ap();
    unknown_lower.encryption = "wibble".to_string();
    cases.push(("unknown-lower", unknown_lower, Actionability::Muted));

    for (name, point, expected) in &cases {
        let sum = EncryptionSummary::from_ap(point);
        assert_eq!(sum.actionability(), *expected, "{name}");
        assert_bucket_consistency(&sum);
        assert_eq!(format_encryption(point, false), sum.cell(false), "{name}");
        assert_eq!(format_encryption(point, true), sum.cell(true), "{name}");
    }

    // Raw-string fallback for Unknown shows the uppercased raw string in both modes.
    let mut raw = ap();
    raw.encryption = "future-xyz".to_string();
    let sum = EncryptionSummary::from_ap(&raw);
    assert_eq!(sum.kind, EncryptionType::Unknown);
    assert_eq!(sum.raw, "FUTURE-XYZ");
    assert_eq!(sum.cell(false), "FUTURE-XYZ");
    assert_eq!(sum.cell(true), "FUTURE-XYZ");

    // Detailed WPA2 keeps the cipher; scanner mode drops it.
    let mut detailed = ap();
    detailed.akms = named(&["PSK"]);
    detailed.akm_suites = vec![AKM_PSK];
    detailed.pairwise_cipher = Some("CCMPX".to_string());
    let sum = EncryptionSummary::from_ap(&detailed);
    assert_eq!(sum.cell(true), "WPA2 (PSK·CCMPX)");
    assert_eq!(sum.cell(false), "WPA2 (PSK)");
}

/// Compact IV count at the rounding/unit boundaries
/// (baseline `encryption_format.py:72-79`).
#[test]
fn format_iv_count_boundary_values() {
    let cases: [(u64, &str); 7] = [
        (0, "0"),
        (999, "999"),
        (1000, "1k"),
        (12_345, "12.3k"),
        (999_999, "1000k"),
        (1_000_000, "1M"),
        (12_345_678, "12.3M"),
    ];
    for (count, expected) in cases {
        assert_eq!(format_iv_count(count), expected, "count={count}");
    }
}

/// AKM token ordering, SAE family collapse, vendor fallback and duplication
/// (baseline `encryption_format.py:82-107`).
#[test]
fn simplified_akms_order_collapse_and_fallback() {
    let scrambled = named(&[
        "OWE",
        "FT-EAP-SHA384",
        "EAP-SUITE-B-192",
        "EAP",
        "FT-PSK-SHA384",
        "PSK-SHA384",
        "FT-SAE-EXT-KEY",
        "PSK-SHA256",
        "FT-SAE",
        "PSK",
        "FT-PSK",
        "EAP-SUITE-B",
        "EAP-SHA256",
        "FT-EAP",
        "FT-EAP-SUITE-B-192",
    ]);
    assert_eq!(
        simplified_akms(&scrambled),
        "PSK/PSK256/PSK384/FT-PSK/FT-PSK384/EAP/EAP256/FT-EAP/SUITE-B/SUITE-B-192/FT-SUITE-B-192/FT-EAP384/SAE/OWE"
    );

    // Every SAE variant collapses to one "SAE" token.
    assert_eq!(simplified_akms(&named(&["SAE-EXT-KEY", "FT-SAE", "SAE", "FT-SAE-EXT-KEY"])), "SAE");
    assert_eq!(simplified_akms(&named(&["FT-SAE", "PSK"])), "PSK/SAE");
    assert_eq!(simplified_akms(&named(&["SAE-EXT-KEY", "OWE"])), "SAE/OWE");

    // Unknown/vendor AKMs fall back to input order when nothing is recognized,
    // and trail known tokens otherwise.
    assert_eq!(simplified_akms(&named(&["VENDOR-B", "VENDOR-A"])), "VENDOR-B/VENDOR-A");
    assert_eq!(simplified_akms(&named(&["VENDOR-X", "PSK"])), "PSK/VENDOR-X");
    assert_eq!(simplified_akms(&named(&["VENDOR-X"])), "VENDOR-X");

    // Duplicates collapse once; empty input stays empty.
    assert_eq!(simplified_akms(&named(&["PSK", "PSK", "PSK"])), "PSK");
    assert_eq!(simplified_akms(&[]), "");
}
