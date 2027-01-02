//! Headless models mirrored from the baseline `wifit3.ui.focus_model` guard
//! chain and counting helpers (focus_model.py:49-83, 123-145, 290-294).

use std::collections::BTreeMap;

use wifit3_types::AccessPoint;

use super::campaign::{Campaign, pmf_required_or_invalid};
use super::iface::HostIface;

/// Result of the baseline `count_handshakes`
/// (`focus_model.py:133-145`): complete instances, partial handshakes and
/// per-message-number EAPOL-Key frame counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeCounts {
    /// Distinct complete 4-way handshake instances across the AP's handshakes.
    pub complete: usize,
    /// Handshakes that captured messages but no complete instance.
    pub partial: usize,
    /// Counts per message number (1-4) across all captured messages.
    pub msg_counts: BTreeMap<u8, usize>,
}

/// True when the AP's encryption is WEP (`is_wep`, focus_model.py:81-83).
pub fn is_wep(ap: &AccessPoint) -> bool {
    ap.encryption.eq_ignore_ascii_case("WEP")
}

/// True when some device in the radio pool is tuned to `channel`; false for an
/// empty pool (baseline `device_on_channel`, focus_model.py:49-56). Typed
/// difference: the baseline walks `array.members` of the runtime-side
/// `WlanArray` (asyncio/hopping state, Phases 4–6 territory); the TUI
/// consumes the `HostIface` pool view directly, so "no array" is "no members".
pub fn device_on_channel(members: &[HostIface], channel: u8) -> bool {
    members.iter().any(|member| member.current_channel == Some(channel))
}

/// True when a campaign OTHER than `exclude` owns the radio
/// (`other_long_running_tx`, focus_model.py:75-79).
pub fn other_long_running_tx(active: Option<&Campaign>, exclude: &str) -> bool {
    match active {
        Some(campaign) => campaign.id() != exclude,
        None => false,
    }
}

/// `count_handshakes`: complete/partial counts plus per-message-number counts
/// (`focus_model.py:133-145`). The input shape is `ap.handshakes`
/// (`BTreeMap<MacAddress, EapolHandshake>`); the Rust
/// `EapolHandshake` exposes the baseline's `complete_instances`,
/// `is_complete`, `total_messages` and `messages`
/// (wifit3-types `models/handshake.rs`).
pub fn count_handshakes(ap: &AccessPoint) -> HandshakeCounts {
    let mut complete = 0usize;
    let mut partial = 0usize;
    let mut msg_counts: BTreeMap<u8, usize> = BTreeMap::new();
    for hs in ap.handshakes.values() {
        complete += hs.complete_instances();
        if !hs.is_complete() && hs.total_messages() > 0 {
            partial += 1;
        }
        for message in &hs.messages {
            if message.msg_num != 0 {
                *msg_counts.entry(message.msg_num).or_insert(0) += 1;
            }
        }
    }
    HandshakeCounts { complete, partial, msg_counts }
}

/// Deauth campaign blocked predicate: no device on the AP's channel, radio TX
/// busy (another campaign active), or PMF required/invalid
/// (`deauth_blocked`, focus_model.py:290-294).
pub fn deauth_blocked(
    ap: &AccessPoint,
    device_channel: Option<u8>,
    active: Option<&Campaign>,
) -> bool {
    if device_channel != Some(ap.channel.get()) {
        return true;
    }
    other_long_running_tx(active, "") || pmf_required_or_invalid(ap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifit3_types::{Bssid, EapolHandshake, HandshakeMessage, MacAddress};

    fn frame(msg_num: u8, replay: u64) -> HandshakeMessage {
        let mut replay_bytes = [0u8; 8];
        replay_bytes.copy_from_slice(&replay.to_be_bytes());
        HandshakeMessage {
            raw: vec![msg_num, (replay & 0xff) as u8],
            msg_num,
            replay_hex: replay_bytes.iter().map(|b| format!("{b:02x}")).collect(),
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

    fn handshake_with(msgs: Vec<HandshakeMessage>, with_beacon: bool) -> EapolHandshake {
        let bssid = Bssid::parse("00:11:22:33:44:55").expect("bssid");
        let client = MacAddress::parse("AA:BB:CC:DD:EE:FF").expect("mac");
        let mut hs = EapolHandshake::new(bssid, client);
        if with_beacon {
            hs.beacon_frame = Some(b"beacon".to_vec());
        }
        for message in msgs {
            hs.messages.push(message);
        }
        hs
    }

    fn ap_with_channel(channel: u8, encryption: &str) -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse("00:11:22:33:44:55").expect("bssid"));
        ap.channel = channel.into();
        ap.encryption = encryption.to_string();
        ap
    }

    fn mac(value: &str) -> MacAddress {
        MacAddress::parse(value).expect("mac")
    }

    #[test]
    fn is_wep_matches_case_insensitively() {
        assert!(is_wep(&ap_with_channel(6, "WEP")));
        assert!(is_wep(&ap_with_channel(6, "wep")));
        assert!(!is_wep(&ap_with_channel(6, "WPA2")));
        assert!(!is_wep(&ap_with_channel(6, "Unknown")));
    }

    #[test]
    fn device_on_channel_matches_pool_membership() {
        let on_six = HostIface { current_channel: Some(6), ..HostIface::default() };
        let on_one = HostIface { current_channel: Some(1), ..HostIface::default() };
        let untuned = HostIface::default();
        // an empty pool reads as "no array" → false (baseline focus_model.py:49-56)
        assert!(!device_on_channel(&[], 6));
        assert!(device_on_channel(&[untuned.clone(), on_six.clone()], 6));
        assert!(!device_on_channel(&[untuned, on_one], 6));
    }

    #[test]
    fn other_long_running_tx_exclude_semantics() {
        assert!(!other_long_running_tx(None, ""));
        assert!(other_long_running_tx(Some(&Campaign::Wep), ""));
        assert!(!other_long_running_tx(Some(&Campaign::Wep), "wep"));
        assert!(other_long_running_tx(Some(&Campaign::Pmkid), "wep"));
    }

    #[test]
    fn count_handshakes_counts_complete_partial_and_msg_numbers() {
        let mut ap = ap_with_channel(6, "WPA2");
        let complete = handshake_with(vec![frame(1, 1), frame(2, 2)], true);
        assert!(complete.is_complete());
        assert_eq!(complete.complete_instances(), 1);
        let partial = handshake_with(vec![frame(1, 3)], false);
        let unclassified = handshake_with(vec![frame(0, 4)], false);
        ap.handshakes.insert(mac("AA:BB:CC:DD:EE:FF"), complete);
        ap.handshakes.insert(mac("11:22:33:44:55:66"), partial);
        ap.handshakes.insert(mac("22:33:44:55:66:77"), unclassified);
        let counts = count_handshakes(&ap);
        assert_eq!(counts.complete, 1);
        assert_eq!(counts.partial, 2);
        assert_eq!(counts.msg_counts.get(&1), Some(&2));
        assert_eq!(counts.msg_counts.get(&2), Some(&1));
        assert!(!counts.msg_counts.contains_key(&0));
    }

    #[test]
    fn deauth_blocked_branches() {
        let ap = ap_with_channel(6, "WPA2");
        assert!(deauth_blocked(&ap, None, None));
        assert!(!deauth_blocked(&ap, Some(6), None));
        assert!(deauth_blocked(&ap, Some(6), Some(&Campaign::Wep)));
        let mut ap_required = ap_with_channel(6, "WPA2");
        ap_required.pmf_capable = true;
        ap_required.pmf_required = true;
        assert!(deauth_blocked(&ap_required, Some(6), None));
        let mut ap_optional = ap_with_channel(6, "WPA2");
        ap_optional.pmf_capable = true;
        assert!(!deauth_blocked(&ap_optional, Some(6), None));
    }

    /// `other_long_running_tx` is true only for an active campaign whose id is
    /// not the excluded one (baseline `focus_model.py:76-79`).
    #[test]
    fn other_long_running_tx_matrix_over_campaigns() {
        assert!(!other_long_running_tx(None, ""));
        for &active in &Campaign::ALL {
            assert!(!other_long_running_tx(Some(&active), active.id()));
            for &other in &Campaign::ALL {
                assert_eq!(
                    other_long_running_tx(Some(&active), other.id()),
                    active != other,
                    "active={} exclude={}",
                    active.id(),
                    other.id()
                );
            }
        }
    }

    /// `device_on_channel` is an exact membership test over the pool
    /// (baseline `focus_model.py:49-56`); empty/untuned pools read false.
    #[test]
    fn device_on_channel_is_exhaustively_consistent() {
        assert!(!device_on_channel(&[], 1));
        let channels = [None, Some(1), Some(6)];
        for first in channels {
            for second in channels {
                let members = [
                    HostIface { current_channel: first, ..HostIface::default() },
                    HostIface { current_channel: second, ..HostIface::default() },
                ];
                for target in [1u8, 6, 11] {
                    let expected = first == Some(target) || second == Some(target);
                    assert_eq!(device_on_channel(&members, target), expected);
                }
            }
        }
    }

    /// `deauth_blocked` is the OR of channel mismatch, any active campaign, and
    /// PMF required/invalid (baseline `focus_model.py:290-294`).
    #[test]
    fn deauth_blocked_or_matrix() {
        for (capable, required) in [(false, false), (true, false), (true, true), (false, true)] {
            for device_match in [false, true] {
                for active in [None, Some(Campaign::Wep)] {
                    let mut ap = ap_with_channel(6, "WPA2");
                    ap.pmf_capable = capable;
                    ap.pmf_required = required;
                    let device_channel = if device_match { Some(6) } else { Some(11) };
                    let expected = !device_match || active.is_some() || required;
                    assert_eq!(
                        deauth_blocked(&ap, device_channel, active.as_ref()),
                        expected,
                        "capable={capable} required={required} device_match={device_match} active={}",
                        active.is_some()
                    );
                }
            }
        }
    }

    /// `count_handshakes` is additive across independent client handshakes
    /// (baseline `focus_model.py:133-145`).
    #[test]
    fn count_handshakes_is_additive_across_subsets() {
        let templates = [
            handshake_with(vec![frame(1, 1), frame(2, 2)], true),
            handshake_with(vec![frame(1, 3)], false),
            handshake_with(vec![frame(0, 4), frame(3, 5), frame(3, 6)], false),
        ];
        struct Contribution {
            complete: usize,
            partial: usize,
            counts: &'static [(u8, usize)],
        }
        let contributions = [
            Contribution { complete: 1, partial: 0, counts: &[(1, 1), (2, 1)] },
            Contribution { complete: 0, partial: 1, counts: &[(1, 1)] },
            Contribution { complete: 0, partial: 1, counts: &[(3, 2)] },
        ];
        for mask in 0u8..8 {
            let mut ap = ap_with_channel(6, "WPA2");
            let mut expected = HandshakeCounts {
                complete: 0,
                partial: 0,
                msg_counts: std::collections::BTreeMap::new(),
            };
            for (i, template) in templates.iter().enumerate() {
                if mask & (1 << i) != 0 {
                    ap.handshakes
                        .insert(mac(&format!("AA:BB:CC:DD:EE:{:02X}", i + 1)), template.clone());
                    let contribution = &contributions[i];
                    expected.complete += contribution.complete;
                    expected.partial += contribution.partial;
                    for (msg, n) in contribution.counts {
                        *expected.msg_counts.entry(*msg).or_insert(0) += *n;
                    }
                }
            }
            assert_eq!(count_handshakes(&ap), expected, "mask={mask}");
        }
    }
}
