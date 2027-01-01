//! Local headless `Config`: defaults, nicknames and persistence seams.
//!
//! Mirrors `persist/config.py`. `wifit3-tui` cannot import `wifit3-storage`, so
//! the config file model lives here; [`ConfigStore`] is the persistence seam
//! ([`FileConfigStore`] uses `std::fs`, [`MemoryConfigStore`] serves tests).
//! TOML parsing/formatting lives in `config_toml.rs`.

use std::collections::BTreeMap;
use std::fmt;

use wifit3_types::ToolName;

use super::config_toml;

mod baris1;
mod baris2;

pub use baris1::*;
pub use baris2::*;

#[cfg(test)]
#[path = "settings_config_tests.rs"]
mod tests;
