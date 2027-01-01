//! Behaviour tests for the ENCRYPT-cell model: evidence rules, compact
//! formatting and the per-bucket cells/actionability (baseline
//! `encryption_format.py` semantics, plain text).

use wifit3_types::dot11::{AKM_PSK, AKM_SAE, ENTERPRISE_AKM_SUITES, SaeCommitStatus, SaePwe};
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
