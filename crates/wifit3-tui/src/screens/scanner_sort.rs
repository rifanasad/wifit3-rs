//! Scanner sort columns, comparators, power presets and row cursor stepping.
//!
//! The comparators mirror the baseline `ap_table.py:147-208` sort keys: the
//! direction is baked into each key and the whole ordering is then flipped by
//! the table's `sort_reverse` (baseline: `sorted(key=sort_key(row, reverse),
//! reverse=reverse)`, `ap_table.py:398-413`). The combination keeps blank
//! cells at the bottom in both directions and the stronger signal on top of
//! every tie.

use std::cmp::Ordering;

use wifit3_types::AccessPoint;

#[cfg(test)]
mod tests;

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

/// WPS lock rank: no WPS sinks, locked before open (`ap_table.py:188-189`).
fn wps_rank(ap: &AccessPoint) -> u8 {
    if !ap.wps {
        0
    } else if ap.wps_locked {
        1
    } else {
        2
    }
}

/// WPS version rank: 2.0 > 1.0 > anything else (`ap_table.py:190-195`).
fn wps_version_rank(ap: &AccessPoint) -> u8 {
    match ap.wps_version.as_deref() {
        Some("2.0") => 2,
        Some("1.0") => 1,
        _ => 0,
    }
}

/// Proxy for the baseline's associated-clients count: the AccessPoint carries
/// the handshake map but no station count yet (typed difference — the row
/// model lane feeds the real count in; `ap_table.py:167-169`, `176-178`).
fn clients_count(ap: &AccessPoint) -> i64 {
    i64::try_from(ap.handshakes.len()).unwrap_or(i64::MAX)
}

/// Direction-aware clients tie-break for the signal column
/// (`ap_table.py:167-169`): more clients on top whichever way the column sorts.
fn signal_clients_tiebreak(ap: &AccessPoint, reverse: bool) -> i64 {
    let clients = clients_count(ap);
    if reverse { clients } else { -clients }
}

/// Tie-break that keeps the stronger AP on top whichever way the column sorts
/// (`ap_table.py:147-149`).
fn secondary_signal(ap: &AccessPoint, reverse: bool) -> i32 {
    if reverse { ap.signal() } else { -ap.signal() }
}

/// Leading sort field that keeps blank cells at the bottom in both directions
/// (`ap_table.py:152-154`); the caller's final flip inverts it back.
fn sink_empty(empty: bool, reverse: bool) -> u8 {
    u8::from(empty != reverse)
}

/// Sort two APs by `column`, baking in the baseline's direction semantics.
/// `reverse` is the table's `sort_reverse` (descending = strongest on top by
/// default). The baseline's uniform `(1 if reverse else 0)` leading tuple
/// element (`ap_table.py:164` etc.) is identical across rows and therefore a
/// no-op; it is omitted here.
pub(super) fn compare(
    a: &AccessPoint,
    b: &AccessPoint,
    column: SortColumn,
    reverse: bool,
) -> Ordering {
    let order = match column {
        SortColumn::Ssid => {
            let (na, nb) = (a.ssid.as_deref().unwrap_or(""), b.ssid.as_deref().unwrap_or(""));
            sink_empty(na.is_empty(), reverse)
                .cmp(&sink_empty(nb.is_empty(), reverse))
                .then_with(|| na.to_lowercase().cmp(&nb.to_lowercase()))
                .then_with(|| secondary_signal(a, reverse).cmp(&secondary_signal(b, reverse)))
                .then_with(|| a.bssid.cmp(&b.bssid))
        }
        SortColumn::Channel => a
            .channel
            .get()
            .cmp(&b.channel.get())
            .then_with(|| secondary_signal(a, reverse).cmp(&secondary_signal(b, reverse)))
            .then_with(|| a.bssid.cmp(&b.bssid)),
        SortColumn::Signal => a
            .signal()
            .cmp(&b.signal())
            .then_with(|| {
                signal_clients_tiebreak(a, reverse).cmp(&signal_clients_tiebreak(b, reverse))
            })
            .then_with(|| a.bssid.cmp(&b.bssid)),
        SortColumn::Beacons => a
            .beacons
            .cmp(&b.beacons)
            .then_with(|| secondary_signal(a, reverse).cmp(&secondary_signal(b, reverse)))
            .then_with(|| a.bssid.cmp(&b.bssid)),
        SortColumn::Clients => sink_empty(clients_count(a) == 0, reverse)
            .cmp(&sink_empty(clients_count(b) == 0, reverse))
            .then_with(|| clients_count(a).cmp(&clients_count(b)))
            .then_with(|| secondary_signal(a, reverse).cmp(&secondary_signal(b, reverse)))
            .then_with(|| a.bssid.cmp(&b.bssid)),
        SortColumn::Encryption => {
            // The baseline sorts the raw (uppercased) encryption string and
            // sinks empty/UNKNOWN (`ap_table.py:181-185`), not the bucket label.
            let raw_a = a.encryption.to_ascii_uppercase();
            let raw_b = b.encryption.to_ascii_uppercase();
            let empty_a = raw_a.is_empty() || raw_a == "UNKNOWN";
            let empty_b = raw_b.is_empty() || raw_b == "UNKNOWN";
            sink_empty(empty_a, reverse)
                .cmp(&sink_empty(empty_b, reverse))
                .then_with(|| raw_a.to_lowercase().cmp(&raw_b.to_lowercase()))
                .then_with(|| secondary_signal(a, reverse).cmp(&secondary_signal(b, reverse)))
                .then_with(|| a.bssid.cmp(&b.bssid))
        }
        SortColumn::Wps => {
            let (rank_a, rank_b) = (wps_rank(a), wps_rank(b));
            sink_empty(rank_a == 0, reverse)
                .cmp(&sink_empty(rank_b == 0, reverse))
                .then_with(|| rank_a.cmp(&rank_b))
                .then_with(|| wps_version_rank(a).cmp(&wps_version_rank(b)))
                .then_with(|| secondary_signal(a, reverse).cmp(&secondary_signal(b, reverse)))
                .then_with(|| a.bssid.cmp(&b.bssid))
        }
        SortColumn::Chipset => {
            let (ca, cb) = (a.chipset.as_deref().unwrap_or(""), b.chipset.as_deref().unwrap_or(""));
            sink_empty(ca.is_empty(), reverse)
                .cmp(&sink_empty(cb.is_empty(), reverse))
                .then_with(|| ca.to_lowercase().cmp(&cb.to_lowercase()))
                .then_with(|| secondary_signal(a, reverse).cmp(&secondary_signal(b, reverse)))
                .then_with(|| a.bssid.cmp(&b.bssid))
        }
        SortColumn::Identity => {
            let (ia, ib) = (a.identity.summary(), b.identity.summary());
            sink_empty(ia.is_empty(), reverse)
                .cmp(&sink_empty(ib.is_empty(), reverse))
                .then_with(|| ia.to_lowercase().cmp(&ib.to_lowercase()))
                .then_with(|| secondary_signal(a, reverse).cmp(&secondary_signal(b, reverse)))
                .then_with(|| a.bssid.cmp(&b.bssid))
        }
    };
    if reverse { order.reverse() } else { order }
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
