//! Tree rendering for bursts and re-announcements (`eapol_aggregate.py`
//! `_render_tree`/`_render_reannounce`), as plain text with the baseline's
//! treelog glyphs (`├─►` steps, `└─►` terminal leaf). Rich markup is dropped;
//! colour lives in the theme role at render time (11.2 lane).

use super::burst::{Burst, dir_label, missing_message, msg_label};
use super::frame::{HandshakeCaptured, eapol_fields};

/// A burst (+ optional completion event + save note) as tree lines.
///
/// `save_hint` (the screen's short 'saved: captures/…' string) closes the tree
/// as its terminal leaf, so the save note lives *inside* the handshake tree
/// rather than as a stray left-aligned line below it.
pub fn render_tree(
    client_mac: &str,
    burst: &Burst,
    hs_ev: Option<&HandshakeCaptured>,
    instance: usize,
    save_hint: Option<&str>,
    uncrackable: Option<&str>,
    psk_badge: Option<&str>,
) -> Vec<String> {
    let name = if hs_ev.is_some() || uncrackable.is_some() {
        "4-Way Handshake"
    } else {
        "Partial 4-Way Handshake"
    };
    let header = format!("{name} · Client: {client_mac}");

    // M1..M4 first, unclassified (0) last.
    let mut nums: Vec<u8> = burst.msgs.keys().copied().collect();
    nums.sort_by_key(|m| (*m == 0, *m));
    let label_w =
        nums.iter().map(|m| msg_label(*m, burst.msgs[m].count).chars().count()).max().unwrap_or(0);
    let mut bodies: Vec<String> = Vec::new();
    for m in nums {
        let agg = &burst.msgs[&m];
        let label = msg_label(m, agg.count);
        let fields = eapol_fields(&agg.rep).join(" ");
        let line = format!("{label:<label_w$} ({}) {fields}", dir_label(m), label_w = label_w);
        bodies.push(line.trim_end().to_string());
    }

    let mut lines = vec![header];
    if let Some(hs) = hs_ev {
        let mut verdict = format!("✓ Handshake captured ({})", hs.messages_label);
        if instance > 1 {
            verdict.push_str(&format!(" (capture ×{instance})"));
        }
        for b in &bodies {
            lines.push(format!(" ├─► {b}"));
        }
        if let Some(hint) = save_hint {
            // Verdict branches too; the save note closes the tree.
            lines.push(format!(" ├─► {verdict}"));
            if let Some(badge) = psk_badge {
                lines.push(format!(" ├─► {badge}"));
            }
            lines.push(format!(" └─► {hint}"));
        } else {
            lines.push(format!(" └─► {verdict}"));
        }
    } else {
        // The AKM, or the capture, is the problem.
        let reason = uncrackable.unwrap_or_else(|| missing_message(burst));
        for b in &bodies {
            lines.push(format!(" ├─► {b}"));
        }
        lines.push(format!(" └─► Not crackable: {reason}"));
    }
    lines
}

/// A compact one-liner for a repeat capture on an already-announced client
/// (its per-frame detail was suppressed, so there's no tree to redraw).
pub fn render_reannounce(
    client_mac: &str,
    hs_ev: &HandshakeCaptured,
    instance: usize,
) -> Vec<String> {
    vec![format!(
        "✓ Handshake captured ({}) (capture ×{instance}) {client_mac}",
        hs_ev.messages_label
    )]
}
