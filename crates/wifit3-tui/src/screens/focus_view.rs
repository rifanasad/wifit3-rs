//! Focus eligibility rendering and plain-text snapshot helpers.

use wifit3_types::AccessPoint;

use crate::screen::ScreenSnapshot;

use super::campaign::Campaign;
use super::focus::FocusScreen;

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
) -> Option<String> {
    let Some(ap) = target else {
        return Some("No target selected".to_string());
    };
    if silenced {
        return Some("AP silenced".to_string());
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
