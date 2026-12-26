//! The typed 802.11 packet hierarchy built by [`crate::parser::WlanFrameParser`].

use wifit3_types::EapolPacketView;

use crate::elements::Elements;
use crate::mac::mac_to_str;

/// True for a group (multicast/broadcast) MAC: the I/G bit (LSB of the first octet) is set.
pub fn is_group_mac(mac: &str) -> bool {
    let first = mac.split(':').next().unwrap_or("");
    match u32::from_str_radix(first, 16) {
        Ok(value) => value & 1 != 0,
        Err(_) => true,
    }
}

/// Fields shared by every parsed 802.11 frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketBase {
    /// Airodump-style label: `"beacon"`, `"eapol"`, `"wep_data"`, `"mgmt_5"`, ...
    pub type_label: String,
    /// 802.11 frame type (0 = mgmt, 1 = ctrl, 2 = data).
    pub type_id: u8,
    pub subtype_id: u8,
    pub bssid: String,
    pub source: String,
    pub dest: String,
    pub to_ds: bool,
    pub from_ds: bool,
    pub rssi: i32,
    pub raw: Vec<u8>,
    /// A real SSID on beacon/probe_resp/probe_req/assoc_req; `None` when hidden or absent.
    pub ssid: Option<String>,
    /// The SSID element as sent, also when hidden (empty or NULs).
    pub ssid_bytes: Option<Vec<u8>>,
}

impl PacketBase {
    /// Addr2 (TA): the station that transmitted this frame.
    pub fn transmitter(&self) -> String {
        if self.raw.len() >= 16 {
            mac_to_str(&self.raw[10..16])
        } else {
            self.bssid.clone()
        }
    }

    /// The client (non-AP) STA MAC, decided by the DS bits, or `None`.
    pub fn client_mac(&self) -> Option<String> {
        let mac = if self.to_ds && !self.from_ds {
            Some(self.source.as_str())
        } else if self.from_ds && !self.to_ds {
            Some(self.dest.as_str())
        } else if !self.to_ds && !self.from_ds {
            if !self.source.is_empty() && self.source != self.bssid {
                Some(self.source.as_str())
            } else if !self.dest.is_empty() && self.dest != self.bssid {
                Some(self.dest.as_str())
            } else {
                None
            }
        } else {
            None
        };
        mac.filter(|value| !value.is_empty() && !is_group_mac(value)).map(str::to_string)
    }
}

/// EAPOL-Key handshake fields; unset fields stay empty/`None` on short frames.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EapolPacketData {
    pub msg_num: u8,
    pub replay_counter: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
    pub mic: Option<Vec<u8>>,
    pub payload: Vec<u8>,
    pub pmkid: Option<Vec<u8>>,
    pub akm: Option<u8>,
    /// M2's RSN IE is present but names no single AKM.
    pub akm_selection_rejected: bool,
    pub key_info: Option<u16>,
    /// 802.11r identifiers from an M2's MDE / FTE; empty when absent.
    pub mdid: Vec<u8>,
    pub r0khid: Vec<u8>,
    pub r1khid: Vec<u8>,
}

/// Variant-specific payload of a parsed frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketBody {
    Beacon {
        elements: Elements,
    },
    ProbeResponse {
        elements: Elements,
    },
    ProbeRequest,
    AssocRequest {
        assoc_akm: Option<u8>,
    },
    AssocResponse {
        status: Option<u16>,
    },
    Auth {
        algorithm: Option<u16>,
        transaction_sequence: Option<u16>,
        status: Option<u16>,
    },
    Deauth {
        reason: Option<u16>,
    },
    Eapol(EapolPacketData),
    Eap {
        eap_type: Option<u8>,
    },
    WepData {
        iv: Option<Vec<u8>>,
        cipher: Option<Vec<u8>>,
    },
    Data,
    Management,
}

/// A parsed 802.11 frame: shared header fields plus the typed body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub base: PacketBase,
    pub body: PacketBody,
}

impl Packet {
    pub fn label(&self) -> &str {
        &self.base.type_label
    }

    pub fn elements(&self) -> Option<&Elements> {
        match &self.body {
            PacketBody::Beacon { elements } | PacketBody::ProbeResponse { elements } => {
                Some(elements)
            }
            _ => None,
        }
    }

    pub fn eapol(&self) -> Option<&EapolPacketData> {
        match &self.body {
            PacketBody::Eapol(data) => Some(data),
            _ => None,
        }
    }

    pub fn transmitter(&self) -> String {
        self.base.transmitter()
    }

    pub fn client_mac(&self) -> Option<String> {
        self.base.client_mac()
    }
}

impl EapolPacketView for Packet {
    fn raw_bytes(&self) -> &[u8] {
        &self.base.raw
    }

    fn msg_num(&self) -> u8 {
        self.eapol().map_or(0, |data| data.msg_num)
    }

    fn replay_counter(&self) -> Option<&[u8]> {
        self.eapol().and_then(|data| data.replay_counter.as_deref())
    }

    fn nonce_bytes(&self) -> &[u8] {
        self.eapol().and_then(|data| data.nonce.as_deref()).unwrap_or(&[])
    }

    fn mic_bytes(&self) -> &[u8] {
        self.eapol().and_then(|data| data.mic.as_deref()).unwrap_or(&[])
    }

    fn payload_bytes(&self) -> &[u8] {
        self.eapol().map_or(&[], |data| data.payload.as_slice())
    }

    fn akm_selection_rejected_flag(&self) -> bool {
        self.eapol().is_some_and(|data| data.akm_selection_rejected)
    }

    fn mdid_bytes(&self) -> &[u8] {
        self.eapol().map_or(&[], |data| data.mdid.as_slice())
    }

    fn r0khid_bytes(&self) -> &[u8] {
        self.eapol().map_or(&[], |data| data.r0khid.as_slice())
    }

    fn r1khid_bytes(&self) -> &[u8] {
        self.eapol().map_or(&[], |data| data.r1khid.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(source: &str, dest: &str, bssid: &str, to_ds: bool, from_ds: bool) -> PacketBase {
        PacketBase {
            type_label: "data".to_string(),
            type_id: 2,
            subtype_id: 0,
            bssid: bssid.to_string(),
            source: source.to_string(),
            dest: dest.to_string(),
            to_ds,
            from_ds,
            rssi: -50,
            raw: vec![0u8; 24],
            ssid: None,
            ssid_bytes: None,
        }
    }

    #[test]
    fn group_mac_detection_matches_baseline() {
        assert!(is_group_mac("ff:ff:ff:ff:ff:ff"));
        assert!(is_group_mac("01:00:5e:00:00:01"));
        assert!(is_group_mac("33:33:00:00:00:01"));
        assert!(!is_group_mac("02:aa:bb:cc:dd:ee"));
        assert!(!is_group_mac("00:11:22:33:44:55"));
        assert!(is_group_mac("bogus"));
        assert!(is_group_mac(""));
    }

    #[test]
    fn client_mac_follows_ds_bits_and_rejects_groups() {
        let to_ap = base("02:aa:bb:cc:dd:ee", "00:11:22:33:44:55", "00:11:22:33:44:55", true, false);
        assert_eq!(to_ap.client_mac().as_deref(), Some("02:aa:bb:cc:dd:ee"));
        let from_ap = base("00:11:22:33:44:55", "02:aa:bb:cc:dd:ee", "00:11:22:33:44:55", false, true);
        assert_eq!(from_ap.client_mac().as_deref(), Some("02:aa:bb:cc:dd:ee"));
        let wds = base("02:aa:bb:cc:dd:ee", "02:11:22:33:44:55", "00:11:22:33:44:55", true, true);
        assert_eq!(wds.client_mac(), None);
        let mgmt = base("00:11:22:33:44:55", "ff:ff:ff:ff:ff:ff", "00:11:22:33:44:55", false, false);
        assert_eq!(mgmt.client_mac(), None);
        let straddle = base("02:aa:bb:cc:dd:ee", "00:11:22:33:44:55", "00:11:22:33:44:55", false, false);
        assert_eq!(straddle.client_mac().as_deref(), Some("02:aa:bb:cc:dd:ee"));
    }

    #[test]
    fn transmitter_uses_addr2_or_bssid_fallback() {
        let mut frame = base("00:11:22:33:44:55", "02:aa:bb:cc:dd:ee", "00:11:22:33:44:55", true, false);
        frame.raw = vec![0u8; 24];
        frame.raw[10..16].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(frame.transmitter(), "02:11:22:33:44:55");
        frame.raw = vec![0u8; 10];
        assert_eq!(frame.transmitter(), "00:11:22:33:44:55");
    }
}
