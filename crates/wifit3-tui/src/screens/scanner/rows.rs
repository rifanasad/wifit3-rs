//! The scanner row model: one AP as plain comparable values (port of
//! `ap_table.py` `APRow`, lines 40-64) plus the column registry (lines
//! 210-252) whose per-column field lists drive cell invalidation.
//!
//! Typed differences: `encryption` stays an [`EncryptionSummary`] (already
//! ported); the render-only cell caps (SSID_CELL_MAX & co.) and the badge
//! glyphs belong to the 11.2 render lane; fields the AccessPoint does not
//! carry (clients count, capture badges, nickname/guessid, silenced,
//! beacon_flash) arrive through [`RowExtras`] from the screen lane.

use wifit3_types::{AccessPoint, Bssid};

use super::super::encryption_format::EncryptionSummary;
use super::is_stale;

#[cfg(test)]
mod tests;

/// One scanner row as plain comparable values; the table supplies the colour
/// (`ap_table.py:40-64`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct APRow {
    pub bssid: Bssid,
    pub ssid: Option<String>,
    pub nickname: Option<String>,
    pub guessid: Option<String>,
    pub channel: u8,
    pub signal: i32,
    pub beacons: u64,
    pub clients: usize,
    pub encryption: Option<EncryptionSummary>,
    pub wps: bool,
    pub wps_version: Option<String>,
    pub wps_locked: bool,
    pub chipset: String,
    pub identity: String,
    pub is_stale: bool,
    pub beacon_flash: bool,
    pub silenced: bool,
    pub has_handshake: bool,
    pub has_pmkid: bool,
    pub has_wep_key: bool,
    pub has_wps_psk: bool,
}

/// Inputs the screen/watcher lane supplies that the AccessPoint does not
/// carry (typed difference: the baseline APRow takes these as plain fields
/// fed by the scanner screen).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RowExtras {
    pub nickname: Option<String>,
    pub guessid: Option<String>,
    pub clients: usize,
    pub beacon_flash: bool,
    pub silenced: bool,
    pub has_handshake: bool,
    pub has_pmkid: bool,
    pub has_wep_key: bool,
    pub has_wps_psk: bool,
}

impl APRow {
    /// Build the row from an AccessPoint + screen-side extras; `is_stale`
    /// reuses the scanner's age rule with an injected clock
    /// (`ap_table.py:40-64`, `is_stale` fed by the scanner refresh).
    pub fn from_ap(ap: &AccessPoint, extras: &RowExtras, now: f64) -> Self {
        Self {
            bssid: ap.bssid,
            ssid: ap.ssid.clone(),
            nickname: extras.nickname.clone(),
            guessid: extras.guessid.clone(),
            channel: ap.channel.get(),
            signal: ap.signal(),
            beacons: ap.beacons,
            clients: extras.clients,
            encryption: Some(EncryptionSummary::from_ap(ap)),
            wps: ap.wps,
            wps_version: ap.wps_version.clone(),
            wps_locked: ap.wps_locked,
            chipset: ap.chipset.clone().unwrap_or_default(),
            identity: ap.identity.summary(),
            is_stale: is_stale(ap, now),
            beacon_flash: extras.beacon_flash,
            silenced: extras.silenced,
            has_handshake: extras.has_handshake,
            has_pmkid: extras.has_pmkid,
            has_wep_key: extras.has_wep_key,
            has_wps_psk: extras.has_wps_psk,
        }
    }
}

/// One table column (baseline `COLUMNS`, `ap_table.py:210-252`): `ALL` is the
/// on-screen order; the fields a cell reads decide when it must be rebuilt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Column {
    Ssid,
    Channel,
    Signal,
    Beacons,
    Clients,
    Encryption,
    Wps,
    Chipset,
    Identity,
}

impl Column {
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
            Self::Ssid => "SSID",
            Self::Channel => "CH",
            Self::Signal => "POWER",
            Self::Beacons => "🥓",
            Self::Clients => "💻",
            Self::Encryption => "ENCRYPT",
            Self::Wps => "WPS",
            Self::Chipset => "CHIPSET",
            Self::Identity => "VENDOR/ID",
        }
    }

    /// `true` when any field this column's cell reads moved between two rows
    /// (baseline `_invalidate_changed_cells`, `ap_table.py:463-470`; the field
    /// lists are the COLUMNS `fields` tuples, `ap_table.py:224-245`).
    pub fn fields_changed(self, old: &APRow, new: &APRow) -> bool {
        let stale = old.is_stale != new.is_stale;
        match self {
            Self::Ssid => {
                old.ssid != new.ssid
                    || old.nickname != new.nickname
                    || old.guessid != new.guessid
                    || old.silenced != new.silenced
                    || old.has_handshake != new.has_handshake
                    || old.has_pmkid != new.has_pmkid
                    || old.has_wep_key != new.has_wep_key
                    || old.has_wps_psk != new.has_wps_psk
                    || stale
            }
            Self::Channel => old.channel != new.channel || stale,
            Self::Signal => old.signal != new.signal || stale,
            Self::Beacons => {
                old.beacons != new.beacons || old.beacon_flash != new.beacon_flash || stale
            }
            Self::Clients => old.clients != new.clients || stale,
            Self::Encryption => old.encryption != new.encryption || stale,
            Self::Wps => {
                old.wps != new.wps
                    || old.wps_version != new.wps_version
                    || old.wps_locked != new.wps_locked
                    || stale
            }
            Self::Chipset => old.chipset != new.chipset || stale,
            Self::Identity => old.identity != new.identity || stale,
        }
    }
}
