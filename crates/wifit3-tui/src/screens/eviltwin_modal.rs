//! Evil Twin launch modal: twin/punter interfaces, BSSID, channel, punt
//! methods and cycle.
//!
//! Mirrors `focus_v2/eviltwin_modal.py`: hosts sorted by fake-MAC rank, punter
//! defaults to the first other card, CSA-only when PMF blocks robust frames,
//! same-BSSID-on-same-channel collision check, and the same-interface warning.

use wifit3_types::{AccessPoint, PmfPosture};

use super::campaign_inputs::{EvilTwinInput, PuntMode, default_punt_modes};
use super::host_form::HostForm;
use super::iface::{HostIface, valid_bssid};

pub const TITLE: &str = "Evil Twin";
pub const INVALID_BSSID: &str = "Invalid BSSID";
pub const COLLISION_ERROR: &str = "Same BSSID on the same channel collides; change one";
pub const SAME_IFACE_WARNING: &str = "EvilTwin works best with 2 different interfaces";
pub const DEAUTH_TOOLTIP: &str = "Can't send deauths: PMF required or invalid";
pub const BTM_TOOLTIP: &str = "Can't send BTMs: PMF required or invalid";
const CYCLES: [(&str, Option<f64>, bool); 8] = [
    ("Never", None, false),
    ("Once", Some(30.0), true),
    ("5 seconds", Some(5.0), false),
    ("10 seconds", Some(10.0), false),
    ("20 seconds", Some(20.0), false),
    ("30 seconds", Some(30.0), false),
    ("45 seconds", Some(45.0), false),
    ("60 seconds", Some(60.0), false),
];
pub const DEFAULT_CYCLE: usize = 5;

fn robust_blocked(ap: &AccessPoint) -> bool {
    matches!(ap.pmf_posture(), PmfPosture::Required | PmfPosture::Invalid)
}

#[derive(Debug, Clone, PartialEq)]
pub struct EvilTwinModal {
    pub form: HostForm,
    robust_blocked: bool,
    modes: [bool; 3],
    cycle_index: usize,
    warn: Option<String>,
}

impl EvilTwinModal {
    pub fn new(ap: &AccessPoint, members: &[HostIface]) -> Self {
        let blocked = robust_blocked(ap);
        let defaults = default_punt_modes(ap);
        let modes = [
            defaults.contains(&PuntMode::Deauth),
            defaults.contains(&PuntMode::Csa),
            defaults.contains(&PuntMode::Btm),
        ];
        Self {
            form: HostForm::new(&ap.bssid.to_string(), ap.channel.get(), members, true),
            robust_blocked: blocked,
            modes,
            cycle_index: DEFAULT_CYCLE,
            warn: None,
        }
    }

    pub fn title(&self) -> &'static str {
        TITLE
    }

    pub fn robust_frames_blocked(&self) -> bool {
        self.robust_blocked
    }

    pub fn cycle_choices() -> Vec<&'static str> {
        CYCLES.iter().map(|(label, _, _)| *label).collect()
    }

    pub fn cycle_index(&self) -> usize {
        self.cycle_index
    }

    pub fn set_cycle_index(&mut self, index: usize) -> bool {
        if index >= CYCLES.len() {
            return false;
        }
        self.cycle_index = index;
        true
    }

    pub fn modes(&self) -> [bool; 3] {
        self.modes
    }

    /// Toggle one punt method (deauth, csa, btm). Robust-frame methods are
    /// disabled under PMF and cannot be enabled.
    pub fn set_mode(&mut self, mode: PuntMode, enabled: bool) -> bool {
        let index = match mode {
            PuntMode::Deauth => 0,
            PuntMode::Csa => 1,
            PuntMode::Btm => 2,
        };
        if self.robust_blocked && matches!(mode, PuntMode::Deauth | PuntMode::Btm) {
            return false;
        }
        self.modes[index] = enabled;
        true
    }

    pub fn mode_tooltip(&self, mode: PuntMode) -> Option<&'static str> {
        if !self.robust_blocked {
            return None;
        }
        match mode {
            PuntMode::Deauth => Some(DEAUTH_TOOLTIP),
            PuntMode::Btm => Some(BTM_TOOLTIP),
            PuntMode::Csa => None,
        }
    }

    pub fn select_host(&mut self, index: usize) -> bool {
        self.warn = None;
        self.form.select_host(index)
    }

    pub fn select_punter(&mut self, index: usize) -> bool {
        self.warn = None;
        self.form.select_punter(index)
    }

    pub fn select_channel(&mut self, channel: u8) -> bool {
        self.form.select_channel(channel)
    }

    pub fn bssid_same(&mut self) -> bool {
        self.form.bssid_same()
    }

    pub fn bssid_plus_one(&mut self) -> bool {
        self.form.bssid_plus_one()
    }

    pub fn bssid_random(&mut self, bytes: [u8; 5]) -> bool {
        self.form.bssid_random(bytes)
    }

    pub fn set_bssid_text(&mut self, text: &str) {
        self.form.bssid_text = text.to_string();
    }

    /// Dynamic same-interface warning (lower precedence than a start error).
    pub fn warning(&self) -> Option<&'static str> {
        self.form.same_host_and_punter().then_some(SAME_IFACE_WARNING)
    }

    /// The warning line: validation error first, else the dynamic warning.
    pub fn warn_text(&self) -> Option<&str> {
        match &self.warn {
            Some(error) => Some(error.as_str()),
            None => self.warning(),
        }
    }

    fn fail(&mut self, message: &str) -> Result<EvilTwinInput, String> {
        self.warn = Some(message.to_string());
        Err(message.to_string())
    }

    /// Start: validate BSSID + collision and emit the typed choice.
    pub fn submit(&mut self) -> Result<EvilTwinInput, String> {
        let Some(twin_bssid) = valid_bssid(&self.form.bssid_text) else {
            return self.fail(INVALID_BSSID);
        };
        if twin_bssid == self.form.target_bssid && self.form.channel == self.form.target_channel {
            return self.fail(COLLISION_ERROR);
        }
        let (_, period, once) = CYCLES[self.cycle_index];
        let mut modes = Vec::new();
        for (index, mode) in
            [PuntMode::Deauth, PuntMode::Csa, PuntMode::Btm].into_iter().enumerate()
        {
            if self.modes[index] {
                modes.push(mode);
            }
        }
        self.warn = None;
        Ok(EvilTwinInput {
            twin_iface: self.form.selected_host_name().map(str::to_string),
            punt_iface: self.form.selected_punter_name().map(str::to_string),
            twin_channel: self.form.channel,
            twin_bssid,
            punt_modes: modes,
            csa_channel: None,
            punt_period_sec: period,
            punt_once: once,
        })
    }

    /// Cancel dismisses with no input.
    pub fn cancel(self) -> Option<EvilTwinInput> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screens::iface::FakeMacSupport;
    use wifit3_types::Bssid;

    fn ap(channel: u8, pmf_capable: bool, pmf_required: bool) -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse("00:00:00:00:00:01").expect("bssid"));
        ap.channel = channel.into();
        ap.pmf_capable = pmf_capable;
        ap.pmf_required = pmf_required;
        ap
    }

    fn iface(name: &str, channels: &[u8]) -> HostIface {
        HostIface {
            name: name.into(),
            chipset: Some(name.to_ascii_uppercase()),
            supported_channels: channels.to_vec(),
            fake_mac: FakeMacSupport::Spoofable,
            ..HostIface::default()
        }
    }

    #[test]
    fn defaults_single_card_and_cycles() {
        let target = ap(6, false, false);
        let members = vec![iface("w0", &[1, 6])];
        let mut modal = EvilTwinModal::new(&target, &members);
        assert_eq!(modal.title(), "Evil Twin");
        assert!(!modal.robust_frames_blocked());
        assert_eq!(modal.modes(), [true, true, true]);
        assert_eq!(modal.cycle_index(), DEFAULT_CYCLE);
        assert_eq!(EvilTwinModal::cycle_choices()[DEFAULT_CYCLE], "30 seconds");
        assert_eq!(modal.form.channel, 6);
        assert_eq!(modal.form.bssid_text, "00:00:00:00:00:02");
        assert_eq!(modal.warning(), Some(SAME_IFACE_WARNING));
        assert_eq!(modal.warn_text(), Some(SAME_IFACE_WARNING));
        let input = modal.submit().expect("eviltwin input");
        assert_eq!(input.twin_iface.as_deref(), Some("w0"));
        assert_eq!(input.punt_iface.as_deref(), Some("w0"));
        assert_eq!(input.twin_channel, 6);
        assert_eq!(input.twin_bssid, "00:00:00:00:00:02");
        assert_eq!(input.punt_modes, vec![PuntMode::Deauth, PuntMode::Csa, PuntMode::Btm]);
        assert_eq!(input.csa_channel, None);
        assert_eq!(input.punt_period_sec, Some(30.0));
        assert!(!input.punt_once);
    }

    #[test]
    fn pmf_blocks_deauth_and_btm_and_defaults_to_csa_only() {
        let target = ap(6, true, true);
        let members = vec![iface("w0", &[6]), iface("w1", &[6])];
        let mut modal = EvilTwinModal::new(&target, &members);
        assert!(modal.robust_frames_blocked());
        assert_eq!(modal.modes(), [false, true, false]);
        assert_eq!(modal.mode_tooltip(PuntMode::Deauth), Some(DEAUTH_TOOLTIP));
        assert_eq!(modal.mode_tooltip(PuntMode::Btm), Some(BTM_TOOLTIP));
        assert_eq!(modal.mode_tooltip(PuntMode::Csa), None);
        assert!(!modal.set_mode(PuntMode::Deauth, true));
        assert!(modal.set_mode(PuntMode::Csa, false));
        assert!(modal.set_mode(PuntMode::Csa, true));
        // Two different cards: no same-interface warning.
        assert_eq!(modal.form.selected_host_name(), Some("w0"));
        assert_eq!(modal.form.selected_punter_name(), Some("w1"));
        assert_eq!(modal.warning(), None);
        // Picking the same card for punter warns.
        assert!(modal.select_punter(0));
        assert_eq!(modal.warning(), Some(SAME_IFACE_WARNING));
        assert!(modal.bssid_plus_one());
        modal.set_cycle_index(1);
        let input = modal.submit().expect("input");
        assert_eq!(input.punt_modes, vec![PuntMode::Csa]);
        assert_eq!(input.punt_period_sec, Some(30.0));
        assert!(input.punt_once);
        modal.set_cycle_index(0);
        let input = modal.submit().expect("never");
        assert_eq!(input.punt_period_sec, None);
        assert!(!input.punt_once);
    }

    #[test]
    fn channel_defaults_to_csa_decoy_when_available() {
        let target = ap(1, false, false);
        let members = vec![iface("w0", &[1, 6]), iface("w1", &[1, 6])];
        let modal = EvilTwinModal::new(&target, &members);
        assert_eq!(modal.form.channel, 6);
        assert_eq!(modal.form.channel_options(), vec![1, 6]);
        assert_eq!(modal.form.bssid_text, "00:00:00:00:00:01");
    }

    #[test]
    fn invalid_bssid_and_collision_errors() {
        let target = ap(6, false, false);
        let members = vec![iface("w0", &[1, 6])];
        let mut modal = EvilTwinModal::new(&target, &members);
        modal.set_bssid_text("nope");
        assert_eq!(modal.submit().unwrap_err(), INVALID_BSSID);
        assert_eq!(modal.warn_text(), Some(INVALID_BSSID));
        // Switch to two cards to unlock channel and mirrored BSSID.
        let members = vec![iface("w0", &[1, 6]), iface("w1", &[1, 6])];
        let mut modal = EvilTwinModal::new(&target, &members);
        modal.set_bssid_text("00:00:00:00:00:01");
        assert!(modal.select_channel(6));
        assert_eq!(modal.submit().unwrap_err(), COLLISION_ERROR);
        assert_eq!(modal.warn_text(), Some(COLLISION_ERROR));
        assert!(modal.select_channel(1));
        assert!(modal.submit().is_ok());
        assert_eq!(modal.cancel(), None);
    }
}
