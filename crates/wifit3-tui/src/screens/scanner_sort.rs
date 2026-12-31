//! Scanner sort columns, comparators, power presets and row cursor stepping.

use std::cmp::Ordering;

use wifit3_types::AccessPoint;

use crate::widgets::EncryptionType;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortColumn {
    Ssid,
    Channel,
    #[default]
    Signal,
    Beacons,
    Clients,
    Encryption,
    Wps,
    Chipset,
    Identity,
}

impl SortColumn {
    pub const ALL: [Self; 9] = [
        Self::Ssid,
        Self::Channel,
        Self::Signal,
        Self::Beacons,
        Self::Clients,
        Self::Encryption,
        Self::Wps,
        Self::Chipset,
        Self::Identity,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Ssid => "ssid",
            Self::Channel => "channel",
            Self::Signal => "signal",
            Self::Beacons => "beacons",
            Self::Clients => "clients",
            Self::Encryption => "encryption",
            Self::Wps => "wps",
            Self::Chipset => "chipset",
            Self::Identity => "identity",
        }
    }

    pub fn next(self) -> Self {
        let index = Self::ALL.iter().position(|item| *item == self).unwrap_or(0);
        Self::ALL[(index + 1) % Self::ALL.len()]
    }
}

fn wps_rank(ap: &AccessPoint) -> u8 {
    if !ap.wps {
        0
    } else if ap.wps_locked {
        1
    } else {
        2
    }
}

pub(super) fn compare(a: &AccessPoint, b: &AccessPoint, column: SortColumn) -> Ordering {
    match column {
        SortColumn::Ssid => a
            .ssid
            .as_deref()
            .unwrap_or("")
            .to_lowercase()
            .cmp(&b.ssid.as_deref().unwrap_or("").to_lowercase())
            .then_with(|| b.signal().cmp(&a.signal()))
            .then_with(|| a.bssid.cmp(&b.bssid)),
        SortColumn::Channel => a
            .channel
            .get()
            .cmp(&b.channel.get())
            .then_with(|| b.signal().cmp(&a.signal()))
            .then_with(|| a.bssid.cmp(&b.bssid)),
        SortColumn::Signal => a.signal().cmp(&b.signal()).then_with(|| a.bssid.cmp(&b.bssid)),
        SortColumn::Beacons => a
            .beacons
            .cmp(&b.beacons)
            .then_with(|| b.signal().cmp(&a.signal()))
            .then_with(|| a.bssid.cmp(&b.bssid)),
        SortColumn::Clients => {
            a.handshakes.len().cmp(&b.handshakes.len()).then_with(|| a.bssid.cmp(&b.bssid))
        }
        SortColumn::Encryption => EncryptionType::from_ap(a)
            .label()
            .cmp(EncryptionType::from_ap(b).label())
            .then_with(|| b.signal().cmp(&a.signal()))
            .then_with(|| a.bssid.cmp(&b.bssid)),
        SortColumn::Wps => wps_rank(a)
            .cmp(&wps_rank(b))
            .then_with(|| b.signal().cmp(&a.signal()))
            .then_with(|| a.bssid.cmp(&b.bssid)),
        SortColumn::Chipset => a
            .chipset
            .as_deref()
            .unwrap_or("")
            .to_lowercase()
            .cmp(&b.chipset.as_deref().unwrap_or("").to_lowercase())
            .then_with(|| b.signal().cmp(&a.signal()))
            .then_with(|| a.bssid.cmp(&b.bssid)),
        SortColumn::Identity => a
            .identity
            .summary()
            .to_lowercase()
            .cmp(&b.identity.summary().to_lowercase())
            .then_with(|| b.signal().cmp(&a.signal()))
            .then_with(|| a.bssid.cmp(&b.bssid)),
    }
}

/// Next power-floor preset in the scanner's cycle.
pub(super) fn next_power(current: Option<i32>) -> Option<i32> {
    const POWER_STEPS: [Option<i32>; 4] = [None, Some(-90), Some(-80), Some(-70)];
    let index = POWER_STEPS.iter().position(|step| *step == current).unwrap_or(0);
    POWER_STEPS[(index + 1) % POWER_STEPS.len()]
}

/// Move the row cursor for a selection action, clamping to `len` rows.
pub(super) fn move_selected(selected: usize, len: usize, action: &str) -> usize {
    if len == 0 {
        return 0;
    }
    let selected = selected.min(len - 1);
    match action {
        "scanner:prev" => selected.saturating_sub(1),
        "scanner:next" => (selected + 1).min(len - 1),
        "scanner:top" => 0,
        "scanner:bottom" => len - 1,
        _ => selected,
    }
}
