//! Focus eligibility rendering and plain-text snapshot helpers.

use wifit3_types::AccessPoint;

use crate::screen::ScreenSnapshot;
use crate::widgets::is_dfs_channel;

use super::campaign::Campaign;
use super::focus::FocusScreen;

/// Baseline `DFS_SILENT_S`: a DFS-channel AP is blocked once it has been
/// silent this long (`focus_model.py:65`).
const DFS_SILENT_S: f64 = 60.0;

pub(super) fn visible_campaigns(target: Option<&AccessPoint>) -> Vec<Campaign> {
    let Some(ap) = target else {
        return Vec::new();
    };
    Campaign::ALL.into_iter().filter(|campaign| campaign.visible(ap)).collect()
}

pub(super) fn blocked_reason(
    target: Option<&AccessPoint>,
    silenced: bool,
    active: Option<Campaign>,
    device_channel: Option<u8>,
    campaign: Campaign,
    now: f64,
) -> Option<String> {
    let Some(ap) = target else {
        return Some("No target selected".to_string());
    };
    if silenced {
        return Some("AP silenced".to_string());
    }
    if is_dfs_channel(ap.channel.get()) && now - ap.last_seen > DFS_SILENT_S {
        return Some("DFS channel, AP silent >60s".to_string());
    }
    if let Some(active) = active {
        if active != campaign {
            return Some(format!("Blocked ({} is active)", active.id()));
        }
    }
    let channel = ap.channel.get();
    if device_channel != Some(channel) {
        return Some(format!("No device on channel {channel}"));
    }
    if !campaign.visible(ap) {
        return Some("Not available for this target".to_string());
    }
    campaign.ineligible_reason(ap).map(str::to_owned)
}

pub(super) fn snapshot(focus: &FocusScreen) -> ScreenSnapshot {
    let mut snapshot = ScreenSnapshot::new("focus", "Focus");
    let target = match focus.target() {
        Some(ap) => format!(
            "{} {} ch{} sig{}",
            ap.bssid,
            ap.ssid.as_deref().unwrap_or("<hidden>"),
            ap.channel.get(),
            ap.signal()
        ),
        None => "<none>".to_string(),
    };
    snapshot = snapshot.with_line(format!(
        "target={target} silenced={} active={:?} pending={:?} status={}",
        focus.is_silenced(),
        focus.active_campaign(),
        focus.pending_campaign(),
        focus.status()
    ));
    for campaign in focus.visible_campaigns() {
        let state = if focus.active_campaign() == Some(campaign) {
            "running".to_string()
        } else if focus.pending_campaign() == Some(campaign) {
            "confirm".to_string()
        } else if let Some(reason) = focus.blocked_reason(campaign) {
            format!("blocked: {reason}")
        } else {
            "ready".to_string()
        };
        snapshot =
            snapshot.with_line(format!("{} [{}] {}", campaign.hotkey(), campaign.label(), state));
    }
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifit3_types::Bssid;

    fn ap_at(channel: u8, last_seen: f64) -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse("00:11:22:33:44:55").expect("bssid"));
        ap.channel = channel.into();
        ap.last_seen = last_seen;
        ap
    }

    const NOW: f64 = 1_000_000.0;

    #[test]
    fn dfs_silent_guard_triggers_after_60s_on_dfs_channel() {
        let ap = ap_at(52, NOW - 61.0);
        let reason = blocked_reason(Some(&ap), false, None, None, Campaign::Wep, NOW);
        assert_eq!(reason.as_deref(), Some("DFS channel, AP silent >60s"));
    }

    #[test]
    fn dfs_silence_boundary_is_strictly_over_60s() {
        let ap = ap_at(52, NOW - 60.0);
        let reason = blocked_reason(Some(&ap), false, None, None, Campaign::Wep, NOW);
        assert_eq!(reason.as_deref(), Some("No device on channel 52"));
    }

    #[test]
    fn silenced_beats_dfs_silent() {
        let ap = ap_at(52, NOW - 61.0);
        let reason = blocked_reason(Some(&ap), true, None, None, Campaign::Wep, NOW);
        assert_eq!(reason.as_deref(), Some("AP silenced"));
    }

    #[test]
    fn dfs_silent_beats_active_and_device_guards() {
        let ap = ap_at(52, NOW - 61.0);
        let reason =
            blocked_reason(Some(&ap), false, Some(Campaign::WpsPin), None, Campaign::Wep, NOW);
        assert_eq!(reason.as_deref(), Some("DFS channel, AP silent >60s"));
    }

    #[test]
    fn non_dfs_channel_is_not_silence_gated() {
        let ap = ap_at(6, NOW - 1000.0);
        let reason = blocked_reason(Some(&ap), false, None, None, Campaign::Wep, NOW);
        assert_eq!(reason.as_deref(), Some("No device on channel 6"));
    }

    #[test]
    fn active_campaign_blocks_other_campaigns() {
        let ap = ap_at(6, NOW);
        let reason =
            blocked_reason(Some(&ap), false, Some(Campaign::Wep), Some(6), Campaign::Pmkid, NOW);
        assert_eq!(reason.as_deref(), Some("Blocked (wep is active)"));
    }

    #[test]
    fn no_target_selected() {
        let reason = blocked_reason(None, false, None, None, Campaign::Wep, NOW);
        assert_eq!(reason.as_deref(), Some("No target selected"));
    }

    /// Guard order is first-match-wins across
    /// (silenced, dfs-silent>60s, active-other, device-mismatch, ineligible)
    /// (baseline `focus_model.py:58-73`).
    #[test]
    fn blocked_reason_guard_order_exhaustive_matrix() {
        for silenced in [false, true] {
            for dfs_silent in [false, true] {
                for active_other in [false, true] {
                    for channel_mismatch in [false, true] {
                        for hidden in [false, true] {
                            let channel = if dfs_silent { 52 } else { 6 };
                            let mut ap = ap_at(channel, if dfs_silent { NOW - 61.0 } else { NOW });
                            ap.encryption = "WEP".to_string();
                            if !hidden {
                                ap = ap.with_ssid(Some("net"));
                            }
                            let device =
                                if channel_mismatch { Some(channel + 1) } else { Some(channel) };
                            let active = active_other.then_some(Campaign::WpsPin);
                            let reason = blocked_reason(
                                Some(&ap),
                                silenced,
                                active,
                                device,
                                Campaign::Wep,
                                NOW,
                            );
                            let expected = if silenced {
                                Some("AP silenced".to_string())
                            } else if dfs_silent {
                                Some("DFS channel, AP silent >60s".to_string())
                            } else if active_other {
                                Some("Blocked (wps-pin is active)".to_string())
                            } else if channel_mismatch {
                                Some(format!("No device on channel {channel}"))
                            } else if hidden {
                                Some("hidden SSID: can't associate".to_string())
                            } else {
                                None
                            };
                            assert_eq!(
                                reason, expected,
                                "silenced={silenced} dfs={dfs_silent} active={active_other} mismatch={channel_mismatch} hidden={hidden}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// The DFS-silence gate is strictly `> 60s` and is skipped on non-DFS
    /// channels (baseline `focus_model.py:65-66`).
    #[test]
    fn dfs_silence_gate_boundary_with_matching_device() {
        let mut recent = ap_at(52, NOW - 60.0).with_ssid(Some("net"));
        recent.encryption = "WEP".to_string();
        assert_eq!(blocked_reason(Some(&recent), false, None, Some(52), Campaign::Wep, NOW), None);

        let mut stale = ap_at(52, NOW - 60.5).with_ssid(Some("net"));
        stale.encryption = "WEP".to_string();
        assert_eq!(
            blocked_reason(Some(&stale), false, None, Some(52), Campaign::Wep, NOW).as_deref(),
            Some("DFS channel, AP silent >60s")
        );

        let mut old_2g = ap_at(6, NOW - 10_000.0).with_ssid(Some("net"));
        old_2g.encryption = "WEP".to_string();
        assert_eq!(blocked_reason(Some(&old_2g), false, None, Some(6), Campaign::Wep, NOW), None);
    }

    /// Visibility is checked after the channel/active guards and before
    /// per-campaign eligibility; the target-missing guard wins over all.
    #[test]
    fn visibility_gate_precedes_ineligibility_and_follows_earlier_guards() {
        let mut hidden_wps = ap_at(6, NOW);
        hidden_wps.encryption = "WPA2".to_string();
        hidden_wps.wps = true;
        assert_eq!(
            blocked_reason(Some(&hidden_wps), false, None, Some(6), Campaign::WpsPin, NOW)
                .as_deref(),
            Some("hidden SSID: can't associate")
        );

        let mut wps_off = hidden_wps.clone();
        wps_off.wps = false;
        assert_eq!(
            blocked_reason(Some(&wps_off), false, None, Some(6), Campaign::WpsPin, NOW).as_deref(),
            Some("Not available for this target")
        );
        assert_eq!(
            blocked_reason(
                Some(&wps_off),
                false,
                Some(Campaign::Wep),
                Some(6),
                Campaign::WpsPin,
                NOW
            )
            .as_deref(),
            Some("Blocked (wep is active)")
        );
        assert_eq!(
            blocked_reason(Some(&wps_off), false, None, None, Campaign::WpsPin, NOW).as_deref(),
            Some("No device on channel 6")
        );

        assert_eq!(
            blocked_reason(None, true, Some(Campaign::WpsPin), None, Campaign::Wep, NOW).as_deref(),
            Some("No target selected")
        );
    }
}
