//! Portal launch configuration and platform path helpers.
//!
//! `PortalConfig` carries the editable launch fields; `default_portal_dir`
//! mirrors the baseline platformdirs user_config_dir lookup and `expand_home`
//! is `os.path.expanduser` for the injected home directory.

use crate::screens::campaign_inputs::{
    DEFAULT_PORTAL_BUTTON_TEXT, DEFAULT_PORTAL_MESSAGE, DEFAULT_PORTAL_TITLE,
};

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
