//! Behaviour tests for the EAPOL aggregator: the baseline flush policy
//! (first crackable pair flushes, captured clients are suppressed, partials
//! settle) plus the `capture_log.py` display helpers.

use std::collections::BTreeMap;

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

/// Tiny seeded xorshift64* so random frame streams replay identically.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

fn random_frame(rng: &mut Rng, mac: &str) -> EapolFrameSeen {
    EapolFrameSeen {
        client_mac: mac.to_string(),
        msg_num: rng.below(5) as u8,
        has_nonce: rng.below(2) == 1,
        has_mic: rng.below(2) == 1,
        eapol_complete: rng.below(2) == 1,
        has_pmkid: match rng.below(3) {
            0 => None,
            1 => Some(true),
            _ => Some(false),
        },
        replay_hex: String::new(),
    }
}

#[derive(Clone, Default)]
struct MirrorBurst {
    msgs: BTreeMap<u8, usize>,
    last_ts: f64,
}

/// Settle boundary (`eapol_aggregate.py:170-178`): a partial flushes only once
/// `now - last_ts >= settle_s`, and never before.
#[test]
fn settle_boundary_flushes_exactly_once() {
    let mut agg = EapolAggregator::new().with_settle(2.5);
    let mut m1 = frame(MAC, 1);
    m1.has_nonce = true;
    agg.on_eapol(&m1, 10.0);
    assert!(agg.tick(12.49, |_| None).is_empty());
    let flushed = agg.tick(12.5, |_| None);
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0][0], format!("Partial 4-Way Handshake · Client: {MAC}"));
    assert!(agg.tick(12.5, |_| None).is_empty());
    assert!(agg.tick(99.0, |_| None).is_empty());
}

/// Flush-policy invariants over random frame streams
/// (baseline `eapol_aggregate.py:143-180`): the first crackable pair flushes
/// immediately with a verdict leaf, captured clients suppress later frames and
/// re-announce with `(capture ×N)`, partial bursts flush exactly once after
/// `settle_s` and never before, and `reset()` clears all state.
#[test]
fn random_frame_streams_hold_flush_policy_invariants() {
    let clients = ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03"];
    let settle = 1.5;
    let mut agg = EapolAggregator::new().with_settle(settle);
    let mut rng = Rng::new(0x9E37_79B9_7F4A_7C15);
    let mut now = 100.0_f64;
    let mut mirror: BTreeMap<String, MirrorBurst> = BTreeMap::new();
    let mut expected_instances: BTreeMap<String, usize> = BTreeMap::new();
    let mut eapol_ops = 0usize;
    let mut handshake_ops = 0usize;
    let mut tick_ops = 0usize;
    let mut reset_ops = 0usize;
    let mut flush_total = 0usize;

    for step in 0..1500 {
        now += (rng.below(4) as f64) * 0.25;
        match rng.below(10) {
            0..=4 => {
                eapol_ops += 1;
                let mac = clients[rng.below(clients.len())].to_string();
                let ev = random_frame(&mut rng, &mac);
                let was_captured = agg.captured.contains(&mac);
                agg.on_eapol(&ev, now);
                if was_captured {
                    assert!(
                        !agg.bursts.contains_key(&mac),
                        "step {step}: captured client {mac} buffered a frame"
                    );
                    assert!(
                        !mirror.contains_key(&mac),
                        "step {step}: mirror unexpectedly holds captured client {mac}"
                    );
                } else {
                    let entry = mirror
                        .entry(mac.clone())
                        .or_insert_with(|| MirrorBurst { msgs: BTreeMap::new(), last_ts: now });
                    *entry.msgs.entry(ev.msg_num).or_insert(0) += 1;
                    entry.last_ts = now;
                    let burst = agg.bursts.get(&mac).expect("frame must be buffered");
                    assert_eq!(burst.last_ts, now, "step {step}");
                    assert_eq!(burst.msgs.len(), entry.msgs.len(), "step {step}");
                    for (msg, count) in &entry.msgs {
                        assert_eq!(
                            burst.msgs.get(msg).map(|agg| agg.count),
                            Some(*count),
                            "step {step}: msg {msg} count for {mac}"
                        );
                    }
                }
            }
            5..=6 => {
                handshake_ops += 1;
                let mac = clients[rng.below(clients.len())].to_string();
                let was_captured = agg.captured.contains(&mac);
                let prev_instances = *agg.instances.get(&mac).unwrap_or(&0);
                assert_eq!(
                    prev_instances,
                    *expected_instances.get(&mac).unwrap_or(&0),
                    "step {step}: instance counter drifted"
                );
                let expected_instance = prev_instances + 1;
                let save_hint =
                    if rng.below(2) == 0 { Some("saved: captures/x-01.hashcat") } else { None };
                let lines = agg.on_handshake(&hs(&mac, "M1+M2"), save_hint, None);
                let verdict = "✓ Handshake captured (M1+M2)";
                if was_captured {
                    assert_eq!(lines.len(), 1, "step {step}: re-announce must be one line");
                    assert_eq!(
                        lines[0],
                        format!(
                            "✓ Handshake captured (M1+M2) (capture ×{expected_instance}) {mac}"
                        ),
                        "step {step}"
                    );
                    assert!(!mirror.contains_key(&mac), "step {step}");
                } else {
                    assert_eq!(
                        lines[0],
                        format!("4-Way Handshake · Client: {mac}"),
                        "step {step}: first capture must flush a tree"
                    );
                    match save_hint {
                        Some(hint) => {
                            let expected_last = format!(" └─► {hint}");
                            assert_eq!(
                                lines.last(),
                                Some(&expected_last),
                                "step {step}: save hint must close the tree"
                            );
                            let verdict_line = format!(" ├─► {verdict}");
                            assert!(
                                lines.iter().any(|line| line == &verdict_line),
                                "step {step}: missing verdict leaf in {lines:?}"
                            );
                        }
                        None => {
                            let expected_last = format!(" └─► {verdict}");
                            assert_eq!(lines.last(), Some(&expected_last), "step {step}");
                        }
                    }
                    mirror.remove(&mac);
                    assert!(
                        !agg.bursts.contains_key(&mac),
                        "step {step}: capture must clear the buffer"
                    );
                }
                expected_instances.insert(mac.clone(), expected_instance);
                assert!(agg.captured.contains(&mac), "step {step}");
                assert_eq!(agg.instances.get(&mac), Some(&expected_instance), "step {step}");
                assert!(!agg.bursts.contains_key(&mac), "step {step}");
            }
            7..=8 => {
                tick_ops += 1;
                let out = agg.tick(now, |_| None);
                let expected_stale: Vec<String> = mirror
                    .iter()
                    .filter(|(_, burst)| now - burst.last_ts >= agg.settle_s)
                    .map(|(mac, _)| mac.clone())
                    .collect();
                assert_eq!(out.len(), expected_stale.len(), "step {step}");
                flush_total += out.len();
                for (lines, mac) in out.iter().zip(&expected_stale) {
                    assert_eq!(
                        lines[0],
                        format!("Partial 4-Way Handshake · Client: {mac}"),
                        "step {step}: flushed headers must stay in sorted-MAC order"
                    );
                    let burst = &mirror[mac];
                    let expected_reason = if !burst.msgs.keys().any(|msg| matches!(msg, 2 | 4)) {
                        "Missing M2"
                    } else if !burst.msgs.keys().any(|msg| matches!(msg, 1 | 3)) {
                        "Missing M1"
                    } else {
                        "No usable pair"
                    };
                    let expected_last = format!(" └─► Not crackable: {expected_reason}");
                    assert_eq!(lines.last(), Some(&expected_last), "step {step}");
                    assert_eq!(
                        lines.len(),
                        burst.msgs.len() + 2,
                        "step {step}: one body line per message plus header and verdict"
                    );
                    let mut seen_labels: Vec<String> = lines[1..lines.len() - 1]
                        .iter()
                        .map(|line| {
                            let body = line.strip_prefix(" ├─► ").expect("body branch");
                            body.split(" (").next().expect("label").trim_end().to_string()
                        })
                        .collect();
                    let mut expected_labels: Vec<String> =
                        burst.msgs.iter().map(|(msg, count)| msg_label(*msg, *count)).collect();
                    seen_labels.sort();
                    expected_labels.sort();
                    assert_eq!(seen_labels, expected_labels, "step {step}");
                    mirror.remove(mac);
                }
                for (mac, burst) in &mirror {
                    assert!(
                        now - burst.last_ts < agg.settle_s,
                        "step {step}: stale burst for {mac} was not flushed"
                    );
                    assert!(agg.bursts.contains_key(mac), "step {step}");
                }
                assert!(agg.tick(now, |_| None).is_empty(), "step {step}: double flush");
            }
            _ => {
                reset_ops += 1;
                agg.reset();
                mirror.clear();
                expected_instances.clear();
                assert!(agg.bursts.is_empty(), "step {step}");
                assert!(agg.captured.is_empty(), "step {step}");
                assert!(agg.instances.is_empty(), "step {step}");
                assert_eq!(agg.settle_s, settle, "step {step}: reset must keep settle_s");
                assert!(agg.tick(now, |_| None).is_empty(), "step {step}");
            }
        }

        // Global state-machine invariants after every step.
        assert_eq!(agg.captured.len(), agg.instances.len(), "step {step}");
        for mac in &agg.captured {
            assert!(agg.instances.get(mac).copied().unwrap_or(0) >= 1, "step {step}");
            assert!(!agg.bursts.contains_key(mac), "step {step}: captured client still buffered");
        }
        for (mac, instance) in &agg.instances {
            assert!(agg.captured.contains(mac), "step {step}");
            assert_eq!(expected_instances.get(mac), Some(instance), "step {step}");
        }
        assert_eq!(agg.bursts.len(), mirror.len(), "step {step}");
        for (mac, burst) in &mirror {
            let live = agg.bursts.get(mac).expect("mirror entry must be buffered");
            assert_eq!(live.msgs.len(), burst.msgs.len(), "step {step}");
            for (msg, count) in &burst.msgs {
                assert_eq!(live.msgs.get(msg).map(|agg| agg.count), Some(*count), "step {step}");
            }
        }
    }

    assert!(eapol_ops > 0, "stream never delivered EAPOL frames");
    assert!(handshake_ops > 0, "stream never delivered handshakes");
    assert!(tick_ops > 0, "stream never ticked");
    assert!(reset_ops > 0, "stream never reset");
    assert!(flush_total > 0, "stream never flushed a partial burst");
}
