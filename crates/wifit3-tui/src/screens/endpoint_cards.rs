//! Focus endpoint columns: the card column and the router column.
//!
//! Mirrors `focus_v2/card_endpoint.py`, `router_endpoint.py` and
//! `signal_bar.py`. Rendering styles are stripped: the signal bar returns its
//! block glyphs, the ESSID returns the same Rich markup string as a plain
//! payload, and action clicks return typed [`RouterAction`] values instead of
//! posting Textual messages.

use std::collections::BTreeMap;

use super::iface::round_ties_even;

pub const FULL_SCALE_RATE: f64 = 9.77;
const EIGHTHS: [char; 9] = [' ', '▏', '▎', '▍', '▌', '▋', '▊', '▉', '█'];

/// Plain-text reception bar for `rate` beacons/s. `None` warms up (full
/// track), `<= 0.05` is dead (`╳ ` plus the remaining blocks).
pub fn render_signal_bar(rate: Option<f64>, width: usize) -> String {
    let width = width.max(1);
    match rate {
        None => "█".repeat(width),
        Some(rate) if rate <= 0.05 => {
            format!("╳ {}", "█".repeat(width.saturating_sub(2)))
        }
        Some(rate) => {
            let filled = rate.min(FULL_SCALE_RATE) / FULL_SCALE_RATE * width as f64;
            let mut full = filled.trunc() as i64;
            let mut eighths = round_ties_even((filled - full as f64) * 8.0);
            if eighths == 8 {
                full += 1;
                eighths = 0;
            }
            let mut out = String::new();
            for index in 0..width as i64 {
                if index < full {
                    out.push('█');
                } else if index == full && eighths > 0 {
                    out.push(EIGHTHS[eighths.clamp(0, 8) as usize]);
                } else {
                    out.push('█');
                }
            }
            out
        }
    }
}

pub fn truncate(text: &str, max_len: usize) -> String {
    if text.chars().count() <= max_len {
        return text.to_string();
    }
    let keep: String = text.chars().take(max_len.saturating_sub(1)).collect();
    format!("{keep}…")
}

fn escape_markup(text: &str) -> String {
    text.replace('[', "\\[")
}

#[derive(Debug, Clone)]
pub struct CardEndpoint {
    chipset: String,
    bssid: Option<String>,
    dynamic: String,
    last_dynamic: Option<String>,
    last: BTreeMap<&'static str, String>,
    art: String,
    pulses: u32,
}

impl CardEndpoint {
    pub fn new(chipset: &str, bssid: Option<&str>, dynamic: &str) -> Self {
        Self {
            chipset: chipset.to_string(),
            bssid: bssid.map(str::to_string),
            dynamic: dynamic.to_string(),
            last_dynamic: None,
            last: BTreeMap::new(),
            art: "focus-card.ans".to_string(),
            pulses: 0,
        }
    }

    pub fn chipset(&self) -> &str {
        &self.chipset
    }

    pub fn bssid(&self) -> Option<&str> {
        self.bssid.as_deref()
    }

    pub fn bssid_display(&self) -> bool {
        self.bssid.as_deref().is_some_and(|bssid| !bssid.is_empty())
    }

    pub fn dynamic(&self) -> &str {
        &self.dynamic
    }

    pub fn dynamic_display(&self) -> bool {
        !self.dynamic.is_empty()
    }

    pub fn art(&self) -> &str {
        &self.art
    }

    pub fn pulses(&self) -> u32 {
        self.pulses
    }

    /// Refresh the live "what the card is doing" line; no-op when unchanged.
    pub fn update(&mut self, dynamic: &str) -> bool {
        if self.last_dynamic.as_deref() == Some(dynamic) {
            return false;
        }
        self.last_dynamic = Some(dynamic.to_string());
        self.dynamic = dynamic.to_string();
        true
    }

    /// Re-apply the card's own BSSID line (shown for a single card only).
    pub fn update_bssid(&mut self, bssid: Option<&str>) -> bool {
        let value = bssid.unwrap_or("");
        if self.last.get("#card-bssid").map(String::as_str) == Some(value) {
            return false;
        }
        self.last.insert("#card-bssid", value.to_string());
        self.bssid = bssid.map(str::to_string);
        true
    }

    /// Point the card art at `name`; no-op when unchanged.
    pub fn set_art(&mut self, name: &str) -> bool {
        if self.art == name {
            return false;
        }
        self.art = name.to_string();
        true
    }

    pub fn flicker(&mut self) {
        self.pulses += 1;
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    fn router() -> RouterEndpoint {
        RouterEndpoint::new(
            24,
            RouterUpdate {
                essid: "alpha".into(),
                bssid: "00:00:00:00:00:01".into(),
                channel: 6,
                power_dbm: -42,
                signal: Some(9.77),
                ..RouterUpdate::default()
            },
        )
    }

    #[test]
    fn signal_bar_handles_warming_dead_live_and_fraction() {
        assert_eq!(render_signal_bar(None, 5), "█████");
        assert_eq!(render_signal_bar(Some(0.0), 5), "╳ ███");
        assert_eq!(render_signal_bar(Some(0.05), 1), "╳ ");
        assert_eq!(render_signal_bar(Some(9.77), 5), "█████");
        let partial = render_signal_bar(Some(4.0), 4);
        assert_eq!(partial.chars().count(), 4);
        assert!(partial.starts_with('█'));
        assert!(partial.chars().any(|ch| ch != '█'));
    }

    #[test]
    fn card_endpoint_change_guards_and_art() {
        let mut card = CardEndpoint::new("no card", None, "");
        assert_eq!(card.chipset(), "no card");
        assert!(!card.bssid_display());
        assert!(!card.dynamic_display());
        assert!(card.update(""));
        assert!(!card.update(""));
        assert!(card.update("replaying"));
        assert!(!card.update("replaying"));
        assert!(card.update_bssid(Some("02:00:00:00:00:01")));
        assert!(!card.update_bssid(Some("02:00:00:00:00:01")));
        assert!(card.bssid_display());
        assert!(!card.set_art("focus-card.ans"));
        assert!(card.set_art("mt7921.ans"));
        card.flicker();
        assert_eq!(card.pulses(), 1);
        card.flicker();
        assert_eq!(card.pulses(), 2);
    }

    #[test]
    fn router_identity_probe_and_essid_markup() {
        let ep = router();
        assert_eq!(ep.identity_label(), "channel 6");
        assert!(ep.essid_markup().contains("alpha"));
        assert_eq!(
            RouterEndpoint::new(
                24,
                RouterUpdate { essid: "‹hidden›".into(), ..RouterUpdate::default() }
            )
            .essid_markup(),
            "[dim italic]‹hidden›[/dim italic]"
        );
        assert_eq!(
            RouterEndpoint::new(
                24,
                RouterUpdate { essid: "a[b".into(), ..RouterUpdate::default() }
            )
            .essid_markup(),
            "[black bold on cyan] a\\[b [/black bold on cyan]"
        );

        let wps = RouterUpdate {
            wps: true,
            identity_details: Some("details".into()),
            identity: "Device Model".into(),
            ..RouterUpdate::default()
        };
        let mut ep = RouterEndpoint::new(24, wps.clone());
        assert_eq!(ep.identity_label(), "Device Model");
        assert!(ep.probe_visible());
        assert_eq!(ep.probe_icon(), "🔍");
        assert_eq!(ep.probe_tooltip(), "Probe AP for WPS/WSC attributes");
        assert!(!ep.identity_button_disabled());
        assert!(ep.identity_known());
        assert_eq!(ep.press_identity(), Some(RouterAction::IdentityRequested("details".into())));
        assert_eq!(ep.press_probe(), Some(RouterAction::ProbeRequested));

        let m1 = RouterUpdate { has_m1: true, probing: true, ..wps };
        let res = ep.update(m1);
        assert!(res.static_changed);
        assert!(!ep.probe_visible());
        assert_eq!(ep.probe_icon(), "❌");
        assert!(!ep.probe_disabled());
        assert_eq!(ep.probe_tooltip(), "Cancel WPS/WSC probe");
        assert_eq!(ep.identity_label(), "Device Model");
        assert_eq!(ep.press_probe(), Some(RouterAction::ProbeCancelRequested));
    }

    #[test]
    fn router_power_line_and_update_flags() {
        let ep = router();
        let line = ep.power_line();
        assert!(line.ends_with(" -42 dBm"));
        assert_eq!(line.chars().count(), 24);
        let mut ep = router();
        let first = ep.update(ep.state.clone());
        assert!(first.power_changed);
        let second = ep.update(ep.state.clone());
        assert!(!second.power_changed);
        assert!(!second.static_changed);
        assert_eq!(truncate("abcdefghijklmnopqrstuvwxyz", 20), "abcdefghijklmnopqrs…");
        assert_eq!(truncate("short", 20), "short");
    }
}
