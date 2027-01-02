//! Headless Vault table: AP grouping, tabs, filtering, badges and row text.
//!
//! Mirrors `ui/screens/vault/table.py`. Rich markup is replaced by plain text
//! plus the semantic [`VaultBadges`] flags; filtering folds case only (baseline
//! also normalizes width and accents) — documented typed differences.

use std::collections::{BTreeMap, BTreeSet};

use wifit3_types::{Bssid, PersistedCapture, displayable_ssid};

use super::table_rows::{
    ApGroup, HIDDEN_SSID, VaultBadges, VaultTableRow, capture_name, has_psk, has_wep_key,
    has_wps_pin, tab_matches,
};
use super::vault_data::{VaultTab, matches_filter};

pub const VAULT_TITLE_PREFIX: &str = "VAULT";

#[derive(Debug, Clone, Default)]
pub struct TableComponents {
    aps: BTreeMap<String, ApGroup>,
    current_tab: VaultTab,
    filter_text: String,
    nicknames: BTreeMap<String, String>,
    stale: BTreeSet<String>,
    selected: Option<String>,
    selected_index: usize,
}

impl TableComponents {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn title(&self) -> String {
        format!("{VAULT_TITLE_PREFIX} ({} APs)", self.aps.len())
    }

    pub fn ap_count(&self) -> usize {
        self.aps.len()
    }
}

mod capture;
mod filter;
mod rows;
mod selection;

#[allow(unused_imports)]
pub use capture::*;
#[allow(unused_imports)]
pub use filter::*;
#[allow(unused_imports)]
pub use rows::*;
#[allow(unused_imports)]
pub use selection::*;

#[cfg(test)]
#[path = "table_components_tests.rs"]
mod tests;
