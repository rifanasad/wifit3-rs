//! WPS PIN launch modal: relentless toggle and pacing knobs.
//!
//! Mirrors `focus_v2/wps_modal.py`. The modal picks no interface or channel
//! (the WPS campaign elects its own radio); it only produces
//! [`WpsSettings`]. Warning text is stored without Rich markup (typed diff).

use wifit3_types::AccessPoint;

use super::campaign_inputs::WpsSettings;

pub const TITLE: &str = "WPS PIN";
pub const PARSE_ERROR: &str = "Delay and Max lock wait must be numbers >= 0";

fn python_float_str(value: f64) -> String {
    if value.is_finite() && value.fract() == 0.0 {
        format!("{value:.1}")
    } else {
        format!("{value}")
    }
}

/// Parse the two numeric knobs, falling back to `0` / `360` when empty.
/// `None` when either is not a non-negative number.
pub fn parse_settings(delay_text: &str, wait_text: &str) -> Option<(f64, f64)> {
    let delay_raw = delay_text.trim();
    let wait_raw = wait_text.trim();
    let delay = if delay_raw.is_empty() { "0" } else { delay_raw };
    let wait = if wait_raw.is_empty() { "360" } else { wait_raw };
    let delay: f64 = delay.parse().ok()?;
    let wait: f64 = wait.parse().ok()?;
    if delay < 0.0 || wait < 0.0 {
        return None;
    }
    Some((delay, wait))
}

#[derive(Debug, Clone, PartialEq)]
pub struct WpsPinModal {
    relentless: bool,
    delay_text: String,
    wait_text: String,
    warn: Option<String>,
}

impl WpsPinModal {
    pub fn new(defaults: &WpsSettings) -> Self {
        Self {
            relentless: defaults.relentless,
            delay_text: python_float_str(defaults.attempt_delay),
            wait_text: python_float_str(defaults.max_lock_wait),
            warn: None,
        }
    }

    pub fn title(&self) -> &'static str {
        TITLE
    }

    pub fn relentless(&self) -> bool {
        self.relentless
    }

    pub fn delay_text(&self) -> &str {
        &self.delay_text
    }

    pub fn wait_text(&self) -> &str {
        &self.wait_text
    }

    pub fn warn(&self) -> Option<&str> {
        self.warn.as_deref()
    }

    pub fn warn_display(&self) -> bool {
        self.warn.as_deref().is_some_and(|text| !text.is_empty())
    }

    pub fn set_relentless(&mut self, value: bool) {
        self.relentless = value;
    }

    pub fn toggle_relentless(&mut self) {
        self.relentless = !self.relentless;
    }

    pub fn set_delay_text(&mut self, text: &str) {
        self.delay_text = text.to_string();
    }

    pub fn set_wait_text(&mut self, text: &str) {
        self.wait_text = text.to_string();
    }

    /// Start: validate and return the settings, or set the warning and fail.
    pub fn submit(&mut self) -> Result<WpsSettings, String> {
        let Some((delay, wait)) = parse_settings(&self.delay_text, &self.wait_text) else {
            self.warn = Some(PARSE_ERROR.to_string());
            return Err(PARSE_ERROR.to_string());
        };
        self.warn = None;
        Ok(WpsSettings { relentless: self.relentless, attempt_delay: delay, max_lock_wait: wait })
    }

    /// Cancel dismisses with no input.
    pub fn cancel(self) -> Option<WpsSettings> {
        None
    }
}

/// Why a PBC window on `ap` won't be acted on; empty when it will
/// (`WifiteApp.pbc_ignore_reasons`, app.py:339-351). Typed differences: the
/// silenced flag, the vault's current-PSK status and the PBC toggle are
/// injected (the baseline reads `Config`, the vault and app state directly),
/// and the "(press w)" hint loses its bold markup.
pub fn pbc_ignore_reasons(
    ap: &AccessPoint,
    silenced: bool,
    psk_current: bool,
    pbc_enabled: bool,
) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    if silenced {
        reasons.push("AP silenced");
    }
    if ap.is_hidden() {
        reasons.push("hidden SSID");
    }
    if psk_current {
        reasons.push("PSK already current");
    }
    if !pbc_enabled {
        reasons.push("PBC disabled (press w)");
    }
    reasons
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifit3_types::Bssid;

    #[test]
    fn defaults_render_like_python_str_and_toggle() {
        let mut modal = WpsPinModal::new(&WpsSettings::default());
        assert_eq!(modal.title(), "WPS PIN");
        assert!(!modal.relentless());
        assert_eq!(modal.delay_text(), "0.0");
        assert_eq!(modal.wait_text(), "360.0");
        assert!(!modal.warn_display());
        modal.toggle_relentless();
        assert!(modal.relentless());
        let settings = modal.submit().expect("settings");
        assert!(settings.relentless);
        assert_eq!(settings.attempt_delay, 0.0);
        assert_eq!(settings.max_lock_wait, 360.0);
        assert!(!modal.warn_display());
    }

    #[test]
    fn empty_fields_fall_back_and_custom_values_parse() {
        assert_eq!(parse_settings("", ""), Some((0.0, 360.0)));
        let mut modal = WpsPinModal::new(&WpsSettings::default());
        modal.set_delay_text(" 2.5 ");
        modal.set_wait_text("");
        let settings = modal.submit().expect("settings");
        assert_eq!(settings.attempt_delay, 2.5);
        assert_eq!(settings.max_lock_wait, 360.0);
    }

    #[test]
    fn invalid_numbers_report_exact_error() {
        let mut modal = WpsPinModal::new(&WpsSettings::default());
        modal.set_delay_text("abc");
        assert_eq!(modal.submit().unwrap_err(), PARSE_ERROR);
        assert_eq!(modal.warn(), Some("Delay and Max lock wait must be numbers >= 0"));
        assert!(modal.warn_display());

        modal.set_delay_text("1");
        modal.set_wait_text("-1");
        assert!(modal.submit().is_err());
        assert_eq!(modal.warn(), Some(PARSE_ERROR));
    }

    #[test]
    fn cancel_dismisses_without_input() {
        let modal = WpsPinModal::new(&WpsSettings::default());
        assert_eq!(modal.cancel(), None);
    }

    #[test]
    fn pbc_reasons_empty_when_actionable() {
        let ap = AccessPoint::new(Bssid::parse("00:11:22:33:44:55").expect("bssid"))
            .with_ssid(Some("cafe"));
        assert!(pbc_ignore_reasons(&ap, false, false, true).is_empty());
    }

    #[test]
    fn pbc_reasons_follow_baseline_order() {
        // a default AccessPoint has no ssid_bytes → hidden
        let hidden = AccessPoint::new(Bssid::parse("00:11:22:33:44:55").expect("bssid"));
        assert_eq!(
            pbc_ignore_reasons(&hidden, true, true, false),
            ["AP silenced", "hidden SSID", "PSK already current", "PBC disabled (press w)"]
        );
        let visible = AccessPoint::new(Bssid::parse("00:11:22:33:44:55").expect("bssid"))
            .with_ssid(Some("cafe"));
        assert_eq!(pbc_ignore_reasons(&visible, false, true, true), ["PSK already current"]);
    }
}
