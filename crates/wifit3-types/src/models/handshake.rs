//! WPA/WPA2 handshake capture models, mirrored from `wifit3.models.handshake`.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Result, Wifit3Error};
use crate::models::handshake_crack::{
    CrackablePair, crackable_pairs, pair_indices, pair_message_indices,
};
use crate::newtypes::{Bssid, MacAddress};

pub const MAX_MESSAGES: usize = 256;
pub const RETAINED_MESSAGES: usize = 192;
pub const MAX_COMPLETE_INSTANCES: usize = 32;

/// Decoupled view of a parsed EAPOL-Key packet (implemented by `wifit3-protocol`).
pub trait EapolPacketView {
    fn raw_bytes(&self) -> &[u8];
    fn msg_num(&self) -> u8;
    fn replay_counter(&self) -> Option<&[u8]>;
    fn nonce_bytes(&self) -> &[u8];
    fn mic_bytes(&self) -> &[u8];
    fn payload_bytes(&self) -> &[u8];
    fn akm_selection_rejected_flag(&self) -> bool;
    fn mdid_bytes(&self) -> &[u8];
    fn r0khid_bytes(&self) -> &[u8];
    fn r1khid_bytes(&self) -> &[u8];
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// One EAPOL-Key frame classified by its role in the 4-way handshake.
#[derive(Debug, Clone, PartialEq)]
pub struct HandshakeMessage {
    pub raw: Vec<u8>,
    pub msg_num: u8,
    pub replay_hex: String,
    pub nonce: Vec<u8>,
    pub mic: Vec<u8>,
    pub eapol_payload: Vec<u8>,
    pub timestamp: f64,
    pub akm: Option<u8>,
    pub akm_selection_rejected: bool,
    pub mdid: Vec<u8>,
    pub r0khid: Vec<u8>,
    pub r1khid: Vec<u8>,
}

impl HandshakeMessage {
    pub fn from_packet<P: EapolPacketView>(
        packet: &P,
        akm: Option<u8>,
        timestamp: f64,
    ) -> Result<Self> {
        let replay = packet
            .replay_counter()
            .ok_or_else(|| Wifit3Error::Message("EAPOL frame has no replay counter".to_string()))?;
        Ok(Self {
            raw: packet.raw_bytes().to_vec(),
            msg_num: packet.msg_num(),
            replay_hex: hex_encode(replay),
            nonce: packet.nonce_bytes().to_vec(),
            mic: packet.mic_bytes().to_vec(),
            eapol_payload: packet.payload_bytes().to_vec(),
            timestamp,
            akm,
            akm_selection_rejected: packet.akm_selection_rejected_flag(),
            mdid: packet.mdid_bytes().to_vec(),
            r0khid: packet.r0khid_bytes().to_vec(),
            r1khid: packet.r1khid_bytes().to_vec(),
        })
    }
}

/// Captured handshake (or PMKID) for one `(BSSID, client_mac)` pair.
#[derive(Debug, Clone)]
pub struct EapolHandshake {
    pub bssid: Bssid,
    pub client_mac: MacAddress,
    pub beacon_frame: Option<Vec<u8>>,
    pub messages: Vec<HandshakeMessage>,
    pub pmkid: Option<Vec<u8>>,
    pub pmkid_akm: Option<u8>,
    pub pmkid_key_descriptor_version: Option<u8>,
    pub akm_offered: Vec<u8>,
    pub vendor_akm_offered: bool,
    pub rsn_ie_seen: bool,
}

pub type Handshake = EapolHandshake;

impl EapolHandshake {
    pub const MAX_MESSAGES: usize = MAX_MESSAGES;
    pub const RETAINED_MESSAGES: usize = RETAINED_MESSAGES;
    pub const MAX_COMPLETE_INSTANCES: usize = MAX_COMPLETE_INSTANCES;

    pub fn new(bssid: Bssid, client_mac: MacAddress) -> Self {
        Self {
            bssid,
            client_mac,
            beacon_frame: None,
            messages: Vec::new(),
            pmkid: None,
            pmkid_akm: None,
            pmkid_key_descriptor_version: None,
            akm_offered: Vec::new(),
            vendor_akm_offered: false,
            rsn_ie_seen: false,
        }
    }

    pub fn with_beacon(bssid: Bssid, client_mac: MacAddress, beacon_frame: Vec<u8>) -> Self {
        let mut handshake = Self::new(bssid, client_mac);
        handshake.beacon_frame = Some(beacon_frame);
        handshake
    }

    pub fn crackable_pairs(&self) -> Vec<CrackablePair> {
        crackable_pairs(self)
    }

    fn ordered_pair(pair: &CrackablePair) -> (HandshakeMessage, HandshakeMessage) {
        if pair.anonce_frame.msg_num <= pair.mic_frame.msg_num {
            (pair.anonce_frame.clone(), pair.mic_frame.clone())
        } else {
            (pair.mic_frame.clone(), pair.anonce_frame.clone())
        }
    }

    /// Highest-confidence crackable `(lower-msg, higher-msg)` pair, or `None`.
    pub fn find_valid_pair(&self) -> Option<(HandshakeMessage, HandshakeMessage)> {
        let pairs = self.crackable_pairs();
        pairs.first().map(Self::ordered_pair)
    }

    /// Crackable instances keyed by ANonce; gated on a non-empty beacon frame.
    pub fn valid_pairs_by_instance(&self) -> BTreeMap<Vec<u8>, CrackablePair> {
        if self.beacon_frame.as_ref().is_none_or(|frame| frame.is_empty()) {
            return BTreeMap::new();
        }
        let mut out = BTreeMap::new();
        for pair in self.crackable_pairs() {
            out.insert(pair.anonce_frame.nonce.clone(), pair);
        }
        out
    }

    pub fn complete_instances(&self) -> usize {
        self.valid_pairs_by_instance().len()
    }

    pub fn is_complete(&self) -> bool {
        self.beacon_frame.as_ref().is_some_and(|frame| !frame.is_empty())
            && !self.crackable_pairs().is_empty()
    }

    /// Message numbers (1-4) seen, ignoring unclassified frames.
    pub fn captured_messages(&self) -> BTreeSet<u8> {
        self.messages.iter().map(|f| f.msg_num).filter(|n| *n != 0).collect()
    }

    pub fn total_messages(&self) -> usize {
        self.messages.len()
    }

    pub fn has_message(&self, raw: &[u8]) -> bool {
        self.messages.iter().any(|message| message.raw == raw)
    }

    pub fn add_message(&mut self, message: HandshakeMessage) -> bool {
        if self.has_message(&message.raw) {
            return false;
        }
        self.messages.push(message);
        if self.messages.len() > Self::MAX_MESSAGES {
            self.prune_messages();
        }
        true
    }

    pub(crate) fn prune_messages(&mut self) {
        let mut keep = BTreeSet::new();
        let mut instances = BTreeSet::new();
        for pair in pair_indices(self) {
            if instances.contains(&pair.instance_key) {
                continue;
            }
            instances.insert(pair.instance_key);
            keep.insert(pair.anonce_idx);
            keep.insert(pair.mic_idx);
            if instances.len() >= Self::MAX_COMPLETE_INSTANCES {
                break;
            }
        }
        for index in (0..self.messages.len()).rev() {
            if keep.len() >= Self::RETAINED_MESSAGES {
                break;
            }
            keep.insert(index);
        }
        let kept = self
            .messages
            .iter()
            .enumerate()
            .filter(|(index, _)| keep.contains(index))
            .map(|(_, message)| message.clone())
            .collect();
        self.messages = kept;
    }

    pub fn pair_indices_for_test(&self) -> Vec<(usize, usize)> {
        pair_message_indices(self)
    }
}
