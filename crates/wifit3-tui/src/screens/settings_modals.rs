//! Headless Preferences and Nickname modals (`ui/pref.py`, `modals/nickname.py`).
//!
//! The modal edits a [`Config`] copy; Save persists through the injected
//! [`ConfigStore`], Cancel restores the theme and sort delay exactly like the
//! baseline. Notifications are returned as plain structs.

use wifit3_types::ToolName;

use super::path_picker::PathInput;
use super::settings_config::{Config, ConfigStore};

mod baris1;
mod baris2;
mod baris3;

pub use baris1::*;
pub use baris2::*;
pub use baris3::*;

#[cfg(test)]
#[path = "settings_modals_tests.rs"]
mod tests;
