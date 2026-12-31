//! Portal launch modal: rogue twin + captive-portal text/template choices.
//!
//! Mirrors `focus_v2/portal_modal.py`. Filesystem checks (`os.path.exists` /
//! `os.path.isdir`) and `~` expansion are injected through a closure/trait so
//! the modal stays headless; the default entry point uses the real filesystem.

use super::campaign_inputs::{
    DEFAULT_PORTAL_BUTTON_TEXT, DEFAULT_PORTAL_MESSAGE, DEFAULT_PORTAL_TITLE, PortalInput,
};
use super::host_form::HostForm;
use super::iface::HostIface;

pub const TITLE: &str = "Portal";
pub const INVALID_BSSID: &str = "Invalid BSSID";
pub const REDIRECT_CONTROL_ERROR: &str = "Redirect URL cannot contain control characters";
pub const PORTAL_DIR_ERROR: &str = "Template directory is not a directory";
pub const REDIRECT_PLACEHOLDER: &str = "optional, after verify";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalConfig {
    pub title: String,
    pub message: String,
    pub button_text: String,
    pub redirect_url: String,
    pub portal_dir: String,
    pub default_portal_dir: String,
}

impl Default for PortalConfig {
    fn default() -> Self {
        Self {
            title: DEFAULT_PORTAL_TITLE.to_string(),
            message: DEFAULT_PORTAL_MESSAGE.to_string(),
            button_text: DEFAULT_PORTAL_BUTTON_TEXT.to_string(),
            redirect_url: String::new(),
            portal_dir: String::new(),
            default_portal_dir: default_portal_dir(),
        }
    }
}

/// Platform default template directory: `$XDG_CONFIG_HOME/wifit3/portal` or
/// `$HOME/.config/wifit3/portal` (baseline: platformdirs user_config_dir).
pub fn default_portal_dir() -> String {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return format!("{xdg}/wifit3/portal");
        }
    }
    match std::env::var("HOME") {
        Ok(home) if !home.is_empty() => format!("{home}/.config/wifit3/portal"),
        _ => "wifit3/portal".to_string(),
    }
}

/// `os.path.expanduser` for the current user's home.
pub fn expand_home(path: &str, home: Option<&str>) -> String {
    let Some(home) = home.filter(|home| !home.is_empty()) else {
        return path.to_string();
    };
    if path == "~" {
        return home.to_string();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return format!("{home}/{rest}");
    }
    path.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalModal {
    pub form: HostForm,
    title_text: String,
    message_text: String,
    button_text: String,
    redirect_text: String,
    portal_dir_text: String,
    default_portal_dir: String,
    home: Option<String>,
    warn: Option<String>,
}

impl PortalModal {
    pub fn new(target_bssid: &str, target_channel: u8, members: &[HostIface]) -> Self {
        Self::with_config(target_bssid, target_channel, members, &PortalConfig::default())
    }

    pub fn with_config(
        target_bssid: &str,
        target_channel: u8,
        members: &[HostIface],
        config: &PortalConfig,
    ) -> Self {
        let title = if config.title.is_empty() {
            DEFAULT_PORTAL_TITLE.to_string()
        } else {
            config.title.clone()
        };
        let message = if config.message.is_empty() {
            DEFAULT_PORTAL_MESSAGE.to_string()
        } else {
            config.message.clone()
        };
        let button = if config.button_text.is_empty() {
            DEFAULT_PORTAL_BUTTON_TEXT.to_string()
        } else {
            config.button_text.clone()
        };
        Self {
            form: HostForm::new(target_bssid, target_channel, members, false),
            title_text: title,
            message_text: message,
            button_text: button,
            redirect_text: config.redirect_url.clone(),
            portal_dir_text: config.portal_dir.clone(),
            default_portal_dir: config.default_portal_dir.clone(),
            home: std::env::var("HOME").ok(),
            warn: None,
        }
    }

    pub fn title(&self) -> &'static str {
        TITLE
    }

    pub fn title_text(&self) -> &str {
        &self.title_text
    }

    pub fn message_text(&self) -> &str {
        &self.message_text
    }

    pub fn button_text(&self) -> &str {
        &self.button_text
    }

    pub fn redirect_text(&self) -> &str {
        &self.redirect_text
    }

    pub fn portal_dir_text(&self) -> &str {
        &self.portal_dir_text
    }

    pub fn portal_dir_placeholder(&self) -> &str {
        &self.default_portal_dir
    }

    pub fn redirect_placeholder(&self) -> &'static str {
        REDIRECT_PLACEHOLDER
    }

    pub fn warn(&self) -> Option<&str> {
        self.warn.as_deref()
    }

    pub fn set_title_text(&mut self, text: &str) {
        self.title_text = text.to_string();
    }

    pub fn set_message_text(&mut self, text: &str) {
        self.message_text = text.to_string();
    }

    pub fn set_button_text(&mut self, text: &str) {
        self.button_text = text.to_string();
    }

    pub fn set_redirect_text(&mut self, text: &str) {
        self.redirect_text = text.to_string();
    }

    pub fn set_portal_dir_text(&mut self, text: &str) {
        self.portal_dir_text = text.to_string();
    }

    pub fn set_home(&mut self, home: Option<&str>) {
        self.home = home.map(str::to_string);
    }

    pub fn select_host(&mut self, index: usize) -> bool {
        self.form.select_host(index)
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

    /// Validate with an injected `is_existing_non_dir(expanded_path)` probe.
    pub fn submit_with(
        &mut self,
        mut is_existing_non_dir: impl FnMut(&str) -> bool,
    ) -> Result<PortalInput, String> {
        let Some(bssid) = self.form.validated_bssid() else {
            return self.fail(INVALID_BSSID);
        };
        let redirect = self.redirect_text.trim().to_string();
        if redirect.chars().any(|ch| matches!(ch, '\r' | '\n' | '\0')) {
            return self.fail(REDIRECT_CONTROL_ERROR);
        }
        let portal_dir = self.portal_dir_text.trim().to_string();
        if !portal_dir.is_empty() {
            let expanded = expand_home(&portal_dir, self.home.as_deref());
            if is_existing_non_dir(&expanded) {
                return self.fail(PORTAL_DIR_ERROR);
            }
        }
        let title = self.title_text.trim();
        let message = self.message_text.trim();
        let button = self.button_text.trim();
        self.warn = None;
        Ok(PortalInput {
            host_iface: self.form.selected_host_name().map(str::to_string),
            host_channel: self.form.channel,
            host_bssid: bssid,
            title: if title.is_empty() {
                DEFAULT_PORTAL_TITLE.to_string()
            } else {
                title.to_string()
            },
            message: if message.is_empty() {
                DEFAULT_PORTAL_MESSAGE.to_string()
            } else {
                message.to_string()
            },
            button_text: if button.is_empty() {
                DEFAULT_PORTAL_BUTTON_TEXT.to_string()
            } else {
                button.to_string()
            },
            redirect_url: redirect,
            portal_dir,
        })
    }

    fn fail(&mut self, message: &str) -> Result<PortalInput, String> {
        self.warn = Some(message.to_string());
        Err(message.to_string())
    }

    /// Validate against the real filesystem.
    pub fn submit(&mut self) -> Result<PortalInput, String> {
        let home = self.home.clone();
        self.submit_with(|expanded| {
            let _ = &home;
            std::fs::metadata(expanded).map(|meta| !meta.is_dir()).unwrap_or(false)
        })
    }

    /// Cancel dismisses with no input.
    pub fn cancel(self) -> Option<PortalInput> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screens::iface::FakeMacSupport;

    fn iface(name: &str) -> HostIface {
        HostIface {
            name: name.into(),
            chipset: Some(name.to_ascii_uppercase()),
            supported_channels: vec![6],
            fake_mac: FakeMacSupport::Spoofable,
            ..HostIface::default()
        }
    }

    #[test]
    fn defaults_fill_placeholders_and_trim_fallbacks() {
        let mut modal = PortalModal::new("00:00:00:00:00:01", 6, &[iface("w0")]);
        assert_eq!(modal.title(), "Portal");
        assert_eq!(modal.title_text(), "Sign in to Wi-Fi");
        assert_eq!(modal.message_text(), "Enter the Wi-Fi password to continue.");
        assert_eq!(modal.button_text(), "Connect");
        assert_eq!(modal.redirect_placeholder(), "optional, after verify");
        assert!(modal.portal_dir_placeholder().ends_with("/wifit3/portal"));
        modal.set_title_text("   ");
        modal.set_message_text(" Hi ");
        modal.set_button_text("");
        modal.set_redirect_text("  https://example.test/ok ");
        let input = modal.submit_with(|_| false).expect("portal input");
        assert_eq!(input.host_iface.as_deref(), Some("w0"));
        assert_eq!(input.title, "Sign in to Wi-Fi");
        assert_eq!(input.message, "Hi");
        assert_eq!(input.button_text, "Connect");
        assert_eq!(input.redirect_url, "https://example.test/ok");
        assert_eq!(input.portal_dir, "");
    }

    #[test]
    fn redirect_control_characters_rejected() {
        let mut modal = PortalModal::new("00:00:00:00:00:01", 6, &[iface("w0")]);
        for bad in ["http://x\nnext", "a\rb", "a\0b"] {
            modal.set_redirect_text(bad);
            assert_eq!(modal.submit_with(|_| false).unwrap_err(), REDIRECT_CONTROL_ERROR);
            assert_eq!(modal.warn(), Some(REDIRECT_CONTROL_ERROR));
        }
    }

    #[test]
    fn portal_dir_file_rejected_and_home_expanded() {
        let mut modal = PortalModal::new("00:00:00:00:00:01", 6, &[iface("w0")]);
        modal.set_home(Some("/home/tester"));
        modal.set_portal_dir_text("  ~/templates/portal  ");
        let mut seen = String::new();
        let input = modal
            .submit_with(|expanded| {
                seen = expanded.to_string();
                false
            })
            .expect("portal input");
        assert_eq!(seen, "/home/tester/templates/portal");
        assert_eq!(input.portal_dir, "~/templates/portal");

        let error =
            modal.submit_with(|expanded| expanded == "/home/tester/templates/portal").unwrap_err();
        assert_eq!(error, PORTAL_DIR_ERROR);
        assert_eq!(modal.warn(), Some(PORTAL_DIR_ERROR));
    }

    #[test]
    fn invalid_bssid_wins_before_other_checks() {
        let mut modal = PortalModal::new("00:00:00:00:00:01", 6, &[iface("w0")]);
        modal.set_bssid_text("bad");
        modal.set_redirect_text("a\nb");
        assert_eq!(modal.submit_with(|_| true).unwrap_err(), INVALID_BSSID);
        modal.set_bssid_text("AA:BB:CC:DD:EE:FF");
        modal.set_redirect_text("");
        let input = modal.submit_with(|_| true).expect("ok");
        assert_eq!(input.host_bssid, "aa:bb:cc:dd:ee:ff");
        assert_eq!(modal.cancel(), None);
    }

    #[test]
    fn config_overrides_blank_title_and_bssid_actions() {
        let config = PortalConfig {
            title: "Custom Title".into(),
            message: String::new(),
            button_text: "Go".into(),
            redirect_url: "https://x.test".into(),
            portal_dir: "portal".into(),
            default_portal_dir: "/default".into(),
        };
        let mut modal = PortalModal::with_config("00:00:00:00:00:01", 6, &[iface("w0")], &config);
        assert_eq!(modal.title_text(), "Custom Title");
        assert_eq!(modal.portal_dir_placeholder(), "/default");
        assert!(modal.bssid_same());
        assert!(modal.bssid_plus_one());
        assert_eq!(modal.form.bssid_text, "00:00:00:00:00:02");
        assert!(modal.bssid_random([9, 8, 7, 6, 5]));
        assert_eq!(modal.form.bssid_text, "02:09:08:07:06:05");
    }
}
