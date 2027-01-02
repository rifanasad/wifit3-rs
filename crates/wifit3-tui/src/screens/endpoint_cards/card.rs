//! The card endpoint column: chipset, the card's own BSSID (single-card only),
//! the live "what the card is doing" line and the card art/pulse state.

use std::collections::BTreeMap;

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
