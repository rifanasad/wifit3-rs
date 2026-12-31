//! TX-device picker: the card-name slot turned into a flat dropdown to pin
//! which card performs injection.
//!
//! Mirrors `focus_v2/tx_picker.py`. Row building is pure so the
//! disabled/warn/current rules are unit-tested without a terminal. The overlay
//! renders plain prompts; selection returns the chosen interface.

use super::iface::{HostIface, band_label, display_name, fake_mac_rank};

pub const NAME_MAX: usize = 16;

/// Baseline `_trim_name`: trim to 16 characters, rstrip, add ellipsis.
pub fn trim_name(name: &str) -> String {
    if name.chars().count() <= NAME_MAX {
        return name.to_string();
    }
    let head: String = name.chars().take(NAME_MAX).collect();
    format!("{}…", head.trim_end())
}

fn prompt(iface: &HostIface, disabled: bool, warn: bool, current: bool) -> String {
    let mut text = String::new();
    if warn {
        text.push_str("! ");
    }
    text.push_str(&display_name(iface));
    if current {
        text.push_str("  ✓");
    } else if disabled {
        let band = band_label(&iface.supported_channels);
        if !band.is_empty() {
            text.push_str(&format!("  ({band})"));
        }
    }
    text
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxDeviceRow {
    pub iface: HostIface,
    pub prompt: String,
    pub disabled: bool,
    pub current: bool,
}

/// Dropdown rows for `members` against a target `channel` (`None` = no target).
/// A card is disabled when it cannot tune to `channel`, warned when a
/// reachable peer is more MAC-capable, and marked current when it is the
/// elected TX card.
pub fn build_rows(
    members: &[HostIface],
    channel: Option<u8>,
    current: Option<&str>,
) -> Vec<TxDeviceRow> {
    let reachable: Vec<&HostIface> = members
        .iter()
        .filter(|iface| channel.is_none_or(|ch| iface.supported_channels.contains(&ch)))
        .collect();
    let best = reachable.iter().map(|iface| fake_mac_rank(iface)).min();
    members
        .iter()
        .map(|iface| {
            let disabled = channel.is_some_and(|ch| !iface.supported_channels.contains(&ch));
            let warn = !disabled && best.is_some_and(|best| fake_mac_rank(iface) > best);
            let current_row = current == Some(iface.name.as_str());
            TxDeviceRow {
                iface: iface.clone(),
                prompt: prompt(iface, disabled, warn, current_row),
                disabled,
                current: current_row,
            }
        })
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct TxDevicePicker {
    text: String,
    members: Vec<HostIface>,
    channel: Option<u8>,
    current: Option<HostIface>,
    can_open: bool,
    open: bool,
    rows: Vec<TxDeviceRow>,
    highlighted: Option<usize>,
    selected: Option<String>,
}

impl TxDevicePicker {
    pub fn new(initial: &str) -> Self {
        Self { text: initial.to_string(), ..Self::default() }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn can_open(&self) -> bool {
        self.can_open
    }

    pub fn rows(&self) -> &[TxDeviceRow] {
        &self.rows
    }

    pub fn highlighted(&self) -> Option<usize> {
        self.highlighted
    }

    pub fn selected(&self) -> Option<&str> {
        self.selected.as_deref()
    }

    /// Refresh the trigger from the live pool + elected TX card. `locked`
    /// disables the dropdown during a campaign. Returns whether the trigger
    /// text changed.
    pub fn sync(
        &mut self,
        members: &[HostIface],
        channel: Option<u8>,
        current: Option<&HostIface>,
        locked: bool,
    ) -> bool {
        self.members = members.to_vec();
        self.channel = channel;
        self.current = current.cloned();
        self.can_open = self.members.len() > 1 && !locked;
        let name = match &self.current {
            Some(iface) => display_name(iface),
            None => "no card".to_string(),
        };
        let text = if self.can_open { format!("{} ▼", trim_name(&name)) } else { name };
        let changed = text != self.text;
        if changed {
            self.text = text;
        }
        if !self.can_open && self.open {
            self.close();
        }
        changed
    }

    /// Open the dropdown (click / Enter / Space); a no-op while locked, with
    /// a single card, or already open.
    pub fn open(&mut self) -> bool {
        if !self.can_open || self.open {
            return false;
        }
        let current_name = self.current.as_ref().map(|iface| iface.name.as_str());
        self.rows = build_rows(&self.members, self.channel, current_name);
        self.open = true;
        self.highlighted = self.rows.iter().position(|row| row.current && !row.disabled);
        true
    }

    pub fn close(&mut self) -> bool {
        if !self.open {
            return false;
        }
        self.open = false;
        true
    }

    pub fn highlight(&mut self, index: usize) {
        if index < self.rows.len() {
            self.highlighted = Some(index);
        }
    }

    /// Pick `index`: closes the overlay and returns the iface only when the
    /// row exists and is not disabled.
    pub fn select(&mut self, index: usize) -> Option<HostIface> {
        let row = self.rows.get(index).cloned();
        self.close();
        match row {
            Some(row) if !row.disabled => {
                self.selected = Some(row.iface.name.clone());
                Some(row.iface)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screens::iface::FakeMacSupport;

    fn iface(name: &str, channels: &[u8], fake_mac: FakeMacSupport) -> HostIface {
        HostIface {
            name: name.into(),
            chipset: Some(format!("chip-{name}")),
            supported_channels: channels.to_vec(),
            fake_mac,
            ..HostIface::default()
        }
    }

    #[test]
    fn trim_name_matches_baseline() {
        assert_eq!(trim_name("short"), "short");
        assert_eq!(trim_name("0123456789abcdef"), "0123456789abcdef");
        assert_eq!(trim_name("0123456789abcdefX"), "0123456789abcdef…");
        assert_eq!(trim_name("0123456789abcde   X"), "0123456789abcde…");
    }

    #[test]
    fn build_rows_disabled_warn_and_current() {
        let members = vec![
            iface("w0", &[6], FakeMacSupport::Spoofable),
            iface("w1", &[6], FakeMacSupport::FixedMac),
            iface("w2", &[36], FakeMacSupport::Spoofable),
        ];
        let rows = build_rows(&members, Some(6), Some("w1"));
        assert_eq!(rows[0].prompt, "chip-w0");
        assert_eq!(rows[1].prompt, "! chip-w1  ✓");
        assert!(rows[1].current);
        assert!(rows[2].disabled);
        assert_eq!(rows[2].prompt, "chip-w2  (5 GHz)");
        assert!(!rows[0].disabled);

        let rows = build_rows(&members, None, None);
        assert!(rows.iter().all(|row| !row.disabled));
        assert_eq!(rows[1].prompt, "! chip-w1");
        assert_eq!(rows[2].prompt, "chip-w2");
        assert_eq!(rows[0].prompt, "chip-w0");
    }

    #[test]
    fn picker_sync_open_highlight_select_closes() {
        let members = vec![
            iface("w0", &[6], FakeMacSupport::FixedMac),
            iface("w1", &[6], FakeMacSupport::Spoofable),
        ];
        let current = iface("w1", &[6], FakeMacSupport::Spoofable);
        let mut picker = TxDevicePicker::new("initial");
        assert!(picker.sync(&members, Some(6), Some(&current), false));
        assert_eq!(picker.text(), "chip-w1 ▼");
        assert!(picker.can_open());
        assert!(picker.open());
        assert!(!picker.open());
        assert_eq!(picker.highlighted(), Some(1));
        assert_eq!(picker.rows().len(), 2);
        let chosen = picker.select(0).expect("selected");
        assert_eq!(chosen.name, "w0");
        assert_eq!(picker.selected(), Some("w0"));
        assert!(!picker.is_open());

        // Disabled selection yields nothing but still closes.
        picker.open();
        let mut picker2 = TxDevicePicker::new("");
        let _ = picker2.sync(&members, Some(36), None, false);
        picker2.open();
        assert!(picker2.rows().iter().all(|row| row.disabled));
        assert!(picker2.select(0).is_none());
        assert!(!picker2.is_open());
    }

    #[test]
    fn single_card_and_lock_prevent_opening_and_close_overlay() {
        let single = vec![iface("w0", &[6], FakeMacSupport::Spoofable)];
        let mut picker = TxDevicePicker::new("");
        assert!(picker.sync(&single, Some(6), None, false));
        assert!(!picker.can_open());
        assert_eq!(picker.text(), "no card");
        assert!(!picker.open());

        let members = vec![
            iface("w0", &[6], FakeMacSupport::Spoofable),
            iface("w1", &[6], FakeMacSupport::FixedMac),
        ];
        let current = iface("w0", &[6], FakeMacSupport::Spoofable);
        let mut picker = TxDevicePicker::new("");
        picker.sync(&members, Some(6), Some(&current), false);
        assert!(picker.open());
        assert!(picker.sync(&members, Some(6), Some(&current), true));
        assert!(!picker.can_open());
        assert!(!picker.is_open());
        assert_eq!(picker.text(), "chip-w0");
    }
}
