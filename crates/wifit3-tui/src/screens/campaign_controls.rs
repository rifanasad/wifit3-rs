//! Starter, stopper and maintainer of the currently-active Focus campaign.
//!
//! Mirrors `focus_v2/campaign_controls.py`: only one campaign owns the radio at
//! a time, `request_stop` keeps the handle so `reap` can still report its
//! result, and `stop` forgets it immediately (leaving the screen). Campaign
//! execution itself is a seam: the callers `reap(done)` after their campaign
//! reports completion.

use super::campaign::Campaign;
use super::campaign_inputs::{
    CampaignInput, DecloakInput, EnterpriseInput, EvilTwinInput, PortalInput, WpsSettings,
};

#[derive(Debug, Clone, Default)]
pub struct CampaignControls {
    current: Option<Campaign>,
    last_input: Option<CampaignInput>,
    stop_requested: bool,
    /// Models the global `Campaign.active is not None` guard owned by another
    /// campaign instance (e.g. a campaign started outside this controller).
    other_active: bool,
}

impl CampaignControls {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn current(&self) -> Option<Campaign> {
        self.current
    }

    pub fn stop_requested(&self) -> bool {
        self.stop_requested
    }

    pub fn last_input(&self) -> Option<&CampaignInput> {
        self.last_input.as_ref()
    }

    pub fn set_other_active(&mut self, active: bool) {
        self.other_active = active;
    }

    /// Whether `input` is the shape `campaign`'s constructor consumes.
    fn input_matches(campaign: Campaign, input: &CampaignInput) -> bool {
        match campaign {
            Campaign::WpsPin => matches!(input, CampaignInput::Wps(_)),
            Campaign::EvilTwin => matches!(input, CampaignInput::EvilTwin(_)),
            Campaign::Enterprise => matches!(input, CampaignInput::Enterprise(_)),
            Campaign::Portal => matches!(input, CampaignInput::Portal(_)),
            Campaign::Decloak => matches!(input, CampaignInput::Decloak(_)),
            Campaign::Wep | Campaign::Deauth | Campaign::Pmkid | Campaign::WpsPbc => {
                matches!(input, CampaignInput::None)
            }
        }
    }

    /// Construct and run one campaign; `None` when another campaign owns the
    /// radio or the input does not match the campaign's constructor shape.
    pub fn start(&mut self, campaign: Campaign, input: CampaignInput) -> Option<Campaign> {
        if self.other_active || self.current.is_some() {
            return None;
        }
        if !Self::input_matches(campaign, &input) {
            return None;
        }
        self.current = Some(campaign);
        self.last_input = Some(input);
        self.stop_requested = false;
        Some(campaign)
    }

    pub fn start_wps(&mut self, settings: WpsSettings) -> Option<Campaign> {
        self.start(Campaign::WpsPin, CampaignInput::Wps(settings))
    }

    pub fn start_eviltwin(&mut self, input: EvilTwinInput) -> Option<Campaign> {
        self.start(Campaign::EvilTwin, CampaignInput::EvilTwin(input))
    }

    pub fn start_enterprise(&mut self, input: EnterpriseInput) -> Option<Campaign> {
        self.start(Campaign::Enterprise, CampaignInput::Enterprise(input))
    }

    pub fn start_portal(&mut self, input: PortalInput) -> Option<Campaign> {
        self.start(Campaign::Portal, CampaignInput::Portal(input))
    }

    pub fn start_decloak(&mut self, input: DecloakInput) -> Option<Campaign> {
        self.start(Campaign::Decloak, CampaignInput::Decloak(input))
    }

    /// Ask the running campaign to stop; keep it so `reap` still reports it.
    pub fn request_stop(&mut self) {
        if self.current.is_some() {
            self.stop_requested = true;
        }
    }

    /// Stop and forget immediately (leaving the screen); nothing is reaped.
    pub fn stop(&mut self) {
        if self.current.is_some() {
            self.stop_requested = true;
            self.current = None;
        }
    }

    /// The just-finished campaign (cleared), or `None` while still running.
    /// `done` mirrors the campaign's own `done` flag.
    pub fn reap(&mut self, done: bool) -> Option<Campaign> {
        let campaign = self.current?;
        if done {
            self.current = None;
            Some(campaign)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screens::campaign_inputs::PuntMode;

    fn evil_input() -> EvilTwinInput {
        EvilTwinInput {
            twin_iface: Some("wlan0".into()),
            punt_iface: Some("wlan1".into()),
            twin_channel: 6,
            twin_bssid: "00:00:00:00:00:02".into(),
            punt_modes: vec![PuntMode::Csa],
            csa_channel: None,
            punt_period_sec: Some(30.0),
            punt_once: false,
        }
    }

    #[test]
    fn start_sets_current_and_rejects_second_campaign() {
        let mut controls = CampaignControls::new();
        assert_eq!(controls.current(), None);
        assert_eq!(controls.start(Campaign::Pmkid, CampaignInput::None), Some(Campaign::Pmkid));
        assert_eq!(controls.current(), Some(Campaign::Pmkid));
        assert_eq!(controls.start(Campaign::Deauth, CampaignInput::None), None);
        assert_eq!(controls.current(), Some(Campaign::Pmkid));
    }

    #[test]
    fn start_none_when_global_active_flag_is_set() {
        let mut controls = CampaignControls::new();
        controls.set_other_active(true);
        assert_eq!(controls.start(Campaign::Pmkid, CampaignInput::None), None);
        controls.set_other_active(false);
        assert_eq!(controls.start(Campaign::Pmkid, CampaignInput::None), Some(Campaign::Pmkid));
    }

    #[test]
    fn constructor_input_shapes_are_enforced() {
        let mut controls = CampaignControls::new();
        assert_eq!(controls.start_wps(WpsSettings::default()), Some(Campaign::WpsPin));
        assert!(matches!(controls.last_input(), Some(CampaignInput::Wps(_))));
        controls.stop();

        let mut controls = CampaignControls::new();
        assert_eq!(controls.start(Campaign::EvilTwin, CampaignInput::None), None);
        assert_eq!(controls.start_eviltwin(evil_input()), Some(Campaign::EvilTwin));
    }

    #[test]
    fn request_stop_keeps_handle_until_reaped_done() {
        let mut controls = CampaignControls::new();
        controls.start(Campaign::Pmkid, CampaignInput::None);
        controls.request_stop();
        assert!(controls.stop_requested());
        assert_eq!(controls.current(), Some(Campaign::Pmkid));
        assert_eq!(controls.reap(false), None);
        assert_eq!(controls.reap(true), Some(Campaign::Pmkid));
        assert_eq!(controls.current(), None);
    }

    #[test]
    fn stop_forgets_campaign_immediately() {
        let mut controls = CampaignControls::new();
        controls.start(Campaign::Deauth, CampaignInput::None);
        controls.stop();
        assert_eq!(controls.current(), None);
        assert_eq!(controls.reap(true), None);
    }
}
