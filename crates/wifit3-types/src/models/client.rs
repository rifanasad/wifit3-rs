//! Wireless-client scan model, mirrored from `wifit3.models.client`.

use std::collections::{BTreeMap, VecDeque};

use crate::models::identity::ClientIdentity;
use crate::newtypes::{Bssid, MacAddress};

/// A wireless client (e.g. a phone or laptop).
#[derive(Debug, Clone)]
pub struct ClientStation {
    pub mac: MacAddress,
    /// AP of the latest (Re)Association Request or data frame.
    pub bssid: Option<Bssid>,
    pub packets: u64,
    /// AKM from the latest association request; cleared when that association ends.
    pub akm_selected: Option<u8>,
    /// Smoothed RSSI per receiving card (card name -> dBm).
    pub signal_by_card: BTreeMap<String, i32>,
    pub signal_history: BTreeMap<String, VecDeque<i32>>,
    /// Cached OUI fingerprint; filled once by the fingerprint layer.
    pub fingerprint: Option<ClientIdentity>,
}

/// Baseline class name.
pub type Client = ClientStation;

impl ClientStation {
    pub fn new(mac: MacAddress) -> Self {
        Self {
            mac,
            bssid: None,
            packets: 0,
            akm_selected: None,
            signal_by_card: BTreeMap::new(),
            signal_history: BTreeMap::new(),
            fingerprint: None,
        }
    }

    /// Strongest smoothed RSSI across cards; -100 when no card has reported yet.
    pub fn signal(&self) -> i32 {
        self.signal_by_card.values().copied().max().unwrap_or(-100)
    }

    pub fn fingerprint(&self) -> Option<&ClientIdentity> {
        self.fingerprint.as_ref()
    }

    pub fn set_fingerprint(&mut self, fingerprint: Option<ClientIdentity>) {
        self.fingerprint = fingerprint;
    }
}
