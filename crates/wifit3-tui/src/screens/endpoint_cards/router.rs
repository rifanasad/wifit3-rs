//! The router endpoint column: the router state update, the typed action
//! clicks and the change-detection around the power line and static fields.

use super::signals::{escape_markup, render_signal_bar, truncate};

#[derive(Debug, Clone, PartialEq)]
pub struct RouterUpdate {
    pub essid: String,
    pub bssid: String,
    pub channel: u8,
    pub power_dbm: i32,
    pub signal: Option<f64>,
    pub wps: bool,
    pub has_m1: bool,
    pub probing: bool,
    pub probe_disabled: bool,
    pub identity: String,
    pub identity_details: Option<String>,
}

impl Default for RouterUpdate {
    fn default() -> Self {
        Self {
            essid: String::new(),
            bssid: String::new(),
            channel: 0,
            power_dbm: -100,
            signal: None,
            wps: false,
            has_m1: false,
            probing: false,
            probe_disabled: false,
            identity: String::new(),
            identity_details: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouterAction {
    IdentityRequested(String),
    ProbeRequested,
    ProbeCancelRequested,
}

type StaticKey = (String, String, u8, bool, bool, bool, bool, String, Option<String>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RouterUpdateResult {
    pub power_changed: bool,
    pub static_changed: bool,
}

#[derive(Debug, Clone)]
pub struct RouterEndpoint {
    pub state: RouterUpdate,
    art_width: usize,
    last_power: Option<String>,
    last_static: Option<StaticKey>,
    pulses: u32,
}

impl RouterEndpoint {
    pub fn new(art_width: usize, state: RouterUpdate) -> Self {
        Self { state, art_width, last_power: None, last_static: None, pulses: 0 }
    }

    pub fn pulses(&self) -> u32 {
        self.pulses
    }

    pub fn flicker(&mut self) {
        self.pulses += 1;
    }

    pub fn power_line(&self) -> String {
        let dbm = format!("{} dBm", self.state.power_dbm);
        let bar_width = self.art_width.saturating_sub(dbm.chars().count()).saturating_sub(1).max(4);
        format!("{} {}", render_signal_bar(self.state.signal, bar_width), dbm)
    }

    fn static_key(&self) -> (String, String, u8, bool, bool, bool, bool, String, Option<String>) {
        let s = &self.state;
        (
            s.essid.clone(),
            s.bssid.clone(),
            s.channel,
            s.wps,
            s.has_m1,
            s.probing,
            s.probe_disabled,
            s.identity.clone(),
            s.identity_details.clone(),
        )
    }

    pub fn update(&mut self, next: RouterUpdate) -> RouterUpdateResult {
        self.state = next;
        let power = self.power_line();
        let power_changed = self.last_power.as_deref() != Some(power.as_str());
        if power_changed {
            self.last_power = Some(power);
        }
        let key = self.static_key();
        let static_changed = self.last_static.as_ref() != Some(&key);
        if static_changed {
            self.last_static = Some(key);
        }
        RouterUpdateResult { power_changed, static_changed }
    }

    pub fn essid_markup(&self) -> String {
        if self.state.essid == "‹hidden›" {
            return "[dim italic]‹hidden›[/dim italic]".to_string();
        }
        format!("[black bold on cyan] {} [/black bold on cyan]", escape_markup(&self.state.essid))
    }

    pub fn probe_visible(&self) -> bool {
        self.state.wps && !self.state.has_m1
    }

    pub fn probe_icon(&self) -> &'static str {
        if self.state.probing { "❌" } else { "🔍" }
    }

    pub fn probe_tooltip(&self) -> &'static str {
        if self.state.probing { "Cancel WPS/WSC probe" } else { "Probe AP for WPS/WSC attributes" }
    }

    pub fn probe_disabled(&self) -> bool {
        if self.state.probing { false } else { self.state.probe_disabled }
    }

    pub fn identity_button_disabled(&self) -> bool {
        self.state.identity_details.is_none() || !self.state.wps
    }

    pub fn identity_known(&self) -> bool {
        self.state.identity_details.is_some() && self.state.wps
    }

    pub fn identity_label(&self) -> String {
        let s = &self.state;
        if !s.wps {
            return format!("channel {}", s.channel);
        }
        if s.has_m1 {
            let text = if s.identity.is_empty() {
                format!("channel {}", s.channel)
            } else {
                s.identity.clone()
            };
            truncate(&text, 20)
        } else {
            let text = if s.identity.is_empty() {
                format!("ch {}", s.channel)
            } else {
                s.identity.clone()
            };
            truncate(&text, 16)
        }
    }

    /// Button clicks: identity only when details + WPS are present; probe
    /// toggles between cancel-while-probing and request-probe.
    pub fn press_identity(&self) -> Option<RouterAction> {
        if self.identity_known() {
            self.state.identity_details.clone().map(RouterAction::IdentityRequested)
        } else {
            None
        }
    }

    pub fn press_probe(&self) -> Option<RouterAction> {
        if self.state.probing {
            Some(RouterAction::ProbeCancelRequested)
        } else if self.probe_visible() {
            Some(RouterAction::ProbeRequested)
        } else {
            None
        }
    }
}
