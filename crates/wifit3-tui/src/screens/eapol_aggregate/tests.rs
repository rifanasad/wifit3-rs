//! Behaviour tests for the EAPOL aggregator: the baseline flush policy
//! (first crackable pair flushes, captured clients are suppressed, partials
//! settle) plus the `capture_log.py` display helpers.

use super::burst::{Burst, MsgAgg, dir_label, missing_message, msg_label};
use super::frame::{
    EapolFrameSeen, HandshakeCaptured, eapol_fields, saved_psk_badge, saved_psk_note, short_sta,
    tick_mark,
};
use super::{DEFAULT_SETTLE_S, EapolAggregator};

const MAC: &str = "aa:bb:cc:dd:ee:ff";

fn frame(mac: &str, msg: u8) -> EapolFrameSeen {
    EapolFrameSeen {
        client_mac: mac.to_string(),
        msg_num: msg,
        has_nonce: false,
        has_mic: false,
        eapol_complete: false,
        has_pmkid: None,
        replay_hex: String::new(),
    }
}

fn hs(mac: &str, label: &str) -> HandshakeCaptured {
    HandshakeCaptured {
        client_mac: mac.to_string(),
        messages_label: label.to_string(),
        authorized: false,
    }
}

#[test]
fn labels_ticks_and_directions() {
    assert_eq!(msg_label(1, 1), "M1");
    assert_eq!(msg_label(1, 20), "M1 ×20");
    assert_eq!(msg_label(0, 3), "EAPOL? ×3");
    assert_eq!(dir_label(1), "AP→Client");
    assert_eq!(dir_label(3), "AP→Client");
    assert_eq!(dir_label(2), "AP←Client");
    assert_eq!(dir_label(4), "AP←Client");
    assert_eq!(dir_label(9), "?");
    assert_eq!(tick_mark(true), "✓");
    assert_eq!(tick_mark(false), "✗");
}

#[test]
fn short_sta_trims_to_last_three_octets() {
    assert_eq!(short_sta("aa:bb:cc:dd:44:55:66"), "…44:55:66");
    assert_eq!(short_sta(""), "…");
    assert_eq!(short_sta("ab"), "…ab");
}

#[test]
fn eapol_fields_are_message_specific() {
    let mut m1 = frame(MAC, 1);
    m1.has_nonce = true;
    m1.has_pmkid = Some(true);
    assert_eq!(eapol_fields(&m1), ["ANonce✓", "PMKID✓"]);
    m1.has_pmkid = Some(false);
    assert_eq!(eapol_fields(&m1), ["ANonce✓", "PMKID✗"]);
    m1.has_pmkid = None;
    assert_eq!(eapol_fields(&m1), ["ANonce✓"]);

    let mut m2 = frame(MAC, 2);
    assert_eq!(eapol_fields(&m2), ["SNonce✗", "MIC✗", "EAPOL✗"]);
    m2.has_nonce = true;
    m2.has_mic = true;
    m2.eapol_complete = true;
    assert_eq!(eapol_fields(&m2), ["SNonce✓", "MIC✓", "EAPOL✓"]);

    let mut m3 = frame(MAC, 3);
    m3.has_nonce = true;
    assert_eq!(eapol_fields(&m3), ["ANonce✓", "MIC✗"]);

    let mut m4 = frame(MAC, 4);
    m4.has_nonce = true;
    m4.has_mic = true;
    m4.eapol_complete = true;
    assert_eq!(eapol_fields(&m4), ["SNonce✓", "MIC✓", "EAPOL✓"]);

    assert!(eapol_fields(&frame(MAC, 0)).is_empty());
}

#[test]
fn saved_psk_helpers() {
    assert_eq!(saved_psk_note(None), "");
    assert_eq!(saved_psk_note(Some(true)), " ✓ saved PSK matches");
    assert_eq!(saved_psk_note(Some(false)), " ✗ saved PSK doesn't match");
    assert_eq!(saved_psk_badge(None), None);
    assert_eq!(saved_psk_badge(Some(true)).as_deref(), Some("Saved PSK Still Works (see vault)"));
    assert_eq!(
        saved_psk_badge(Some(false)).as_deref(),
        Some("No Saved PSKs Work (password changed)")
    );
}

#[test]
fn representative_is_the_most_complete_frame() {
    let mut agg = MsgAgg::new(frame(MAC, 1));
    let strong = {
        let mut f = frame(MAC, 1);
        f.has_nonce = true;
        f.has_pmkid = Some(true);
        f
    };
    agg.merge(&frame(MAC, 1)); // score 0 does not replace
    agg.merge(&strong);
    assert_eq!(agg.count, 3);
    assert_eq!(agg.rep, strong);
    let twin = {
        let mut f = frame(MAC, 1);
        f.has_nonce = true;
        f.has_pmkid = Some(true);
        f
    };
    agg.merge(&twin); // equal score keeps the first representative
    assert_eq!(agg.rep, strong);
    assert_eq!(agg.count, 4);
}

#[test]
fn missing_message_verdicts() {
    let mut empty = Burst::default();
    assert_eq!(missing_message(&empty), "Missing M2");
    empty.add(&frame(MAC, 2), 1.0);
    assert_eq!(missing_message(&empty), "Missing M1");
    let mut both = Burst::default();
    both.add(&frame(MAC, 1), 1.0);
    both.add(&frame(MAC, 2), 1.0);
    assert_eq!(missing_message(&both), "No usable pair");
    let mut zero = Burst::default();
    zero.add(&frame(MAC, 0), 1.0);
    assert_eq!(missing_message(&zero), "Missing M2");
}

#[test]
fn first_crackable_pair_flushes_with_verdict_leaf() {
    let mut agg = EapolAggregator::new();
    let mut m1 = frame(MAC, 1);
    m1.has_nonce = true;
    m1.has_pmkid = Some(true);
    let mut m2 = frame(MAC, 2);
    m2.has_nonce = true;
    m2.has_mic = true;
    m2.eapol_complete = true;
    agg.on_eapol(&m1, 1.0);
    agg.on_eapol(&m2, 2.0);
    let lines = agg.on_handshake(&hs(MAC, "M1+M2"), None, None);
    assert_eq!(
        lines,
        vec![
            format!("4-Way Handshake · Client: {MAC}"),
            " ├─► M1 (AP→Client) ANonce✓ PMKID✓".to_string(),
            " ├─► M2 (AP←Client) SNonce✓ MIC✓ EAPOL✓".to_string(),
            " └─► ✓ Handshake captured (M1+M2)".to_string(),
        ]
    );
}

#[test]
fn captured_client_is_suppressed_then_reannounces() {
    let mut agg = EapolAggregator::new();
    agg.on_eapol(&frame(MAC, 1), 1.0);
    agg.on_handshake(&hs(MAC, "M1+M2"), None, None);
    // retransmissions after the capture are swallowed
    agg.on_eapol(&frame(MAC, 3), 2.0);
    agg.on_eapol(&frame(MAC, 4), 3.0);
    let again = agg.on_handshake(&hs(MAC, "M1+M2+M3+M4"), None, None);
    assert_eq!(again, vec![format!("✓ Handshake captured (M1+M2+M3+M4) (capture ×2) {MAC}")]);
    let third = agg.on_handshake(&hs(MAC, "M1+M2+M3+M4"), None, None);
    assert_eq!(third[0], format!("✓ Handshake captured (M1+M2+M3+M4) (capture ×3) {MAC}"));
}

#[test]
fn save_hint_closes_the_tree_and_badge_branches() {
    let mut agg = EapolAggregator::new();
    agg.on_eapol(&frame(MAC, 1), 1.0);
    agg.on_eapol(&frame(MAC, 2), 2.0);
    let badge = saved_psk_badge(Some(false)).unwrap();
    let lines =
        agg.on_handshake(&hs(MAC, "M1+M2"), Some("saved: captures/x-01.hashcat"), Some(&badge));
    assert_eq!(lines.last().unwrap(), " └─► saved: captures/x-01.hashcat");
    assert_eq!(lines[lines.len() - 2], format!(" ├─► {badge}"));
    assert!(lines.contains(&" ├─► ✓ Handshake captured (M1+M2)".to_string()));
}

#[test]
fn partial_burst_flushes_after_settle_quiet() {
    let mut agg = EapolAggregator::new();
    let mut m1 = frame(MAC, 1);
    m1.has_nonce = true;
    agg.on_eapol(&m1, 10.0);
    assert!(agg.tick(12.0, |_| None).is_empty()); // still quiet
    let flushed = agg.tick(13.0, |_| None); // 13 - 10 >= 3
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0][0], format!("Partial 4-Way Handshake · Client: {MAC}"));
    assert_eq!(flushed[0][1], " ├─► M1 (AP→Client) ANonce✓");
    assert_eq!(flushed[0].last().unwrap(), " └─► Not crackable: Missing M2");
    // flushed once: a second tick finds nothing
    assert!(agg.tick(99.0, |_| None).is_empty());
}

#[test]
fn uncrackable_reason_renames_header_and_closes_tree() {
    let mut agg = EapolAggregator::new();
    agg.on_eapol(&frame(MAC, 1), 1.0);
    agg.on_eapol(&frame(MAC, 2), 2.0);
    let flushed = agg.tick(5.0, |_| Some("SAE handshake".to_string()));
    assert_eq!(flushed[0][0], format!("4-Way Handshake · Client: {MAC}"));
    assert_eq!(flushed[0].last().unwrap(), " └─► Not crackable: SAE handshake");
}

#[test]
fn reset_drops_all_state() {
    let mut agg = EapolAggregator::new();
    agg.on_eapol(&frame(MAC, 1), 1.0);
    agg.on_handshake(&hs(MAC, "M1+M2"), None, None);
    agg.reset();
    // after reset the client is unknown again: new burst, instance counter restarts
    agg.on_eapol(&frame(MAC, 1), 2.0);
    let lines = agg.on_handshake(&hs(MAC, "M1+M2"), None, None);
    assert!(lines[0].starts_with("4-Way Handshake"));
    assert!(lines.last().unwrap().ends_with("(M1+M2)"));
    assert!(!lines.last().unwrap().contains("capture ×"));
}

#[test]
fn labels_pad_to_widest_and_repeats_show_counts() {
    let mut agg = EapolAggregator::new();
    for _ in 0..20 {
        let mut m1 = frame(MAC, 1);
        m1.has_nonce = true;
        agg.on_eapol(&m1, 1.0);
    }
    let mut m2 = frame(MAC, 2);
    m2.has_nonce = true;
    m2.has_mic = true;
    m2.eapol_complete = true;
    agg.on_eapol(&m2, 2.0);
    let lines = agg.on_handshake(&hs(MAC, "M1+M2"), None, None);
    assert_eq!(lines[1], " ├─► M1 ×20 (AP→Client) ANonce✓");
    // "M2" padded to the width of "M1 ×20" (6 chars): 4 pad + 1 separator space
    assert_eq!(lines[2], " ├─► M2     (AP←Client) SNonce✓ MIC✓ EAPOL✓");
}

#[test]
fn default_settle_is_three_seconds() {
    assert_eq!(DEFAULT_SETTLE_S, 3.0);
    let agg = EapolAggregator::new().with_settle(1.0);
    assert_eq!(agg.settle_s, 1.0);
}
