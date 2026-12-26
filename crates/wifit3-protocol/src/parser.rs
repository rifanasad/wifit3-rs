//! Pure-Rust 802.11 frame parsing: [`WlanFrameParser`] builds the typed [`Packet`]
//! hierarchy from raw MPDU bytes (`dot11.parser`).

use wifit3_types::dot11::RSN_OUI;

use crate::eap::{EAP_FAILURE, EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS, EAP_TYPE_EXPANDED};
use crate::eapol::{EAPOL_TYPE_EAP, EAPOL_TYPE_KEY, LLC_SNAP_EAPOL};
use crate::elements::{parse_elements, Elements};
use crate::ie::{iter_information_elements, rsn_akm_selection};
use crate::mac::mac_to_str;
use crate::packet::{EapolPacketData, Packet, PacketBase, PacketBody};
use crate::wsc::{WFA_VENDOR_ID, WFA_VENDOR_TYPE_SIMPLECONFIG};

/// Stateless 802.11 frame parser.
pub struct WlanFrameParser;

impl WlanFrameParser {
    pub const TYPE_MGMT: u8 = 0x00;
    pub const TYPE_CTRL: u8 = 0x01;
    pub const TYPE_DATA: u8 = 0x02;

    pub const SUBTYPE_ASSOC_REQ: u8 = 0x00;
    pub const SUBTYPE_ASSOC_RESP: u8 = 0x01;
    pub const SUBTYPE_REASSOC_REQ: u8 = 0x02;
    pub const SUBTYPE_REASSOC_RESP: u8 = 0x03;
    pub const SUBTYPE_PROBE_REQ: u8 = 0x04;
    pub const SUBTYPE_PROBE_RESP: u8 = 0x05;
    pub const SUBTYPE_BEACON: u8 = 0x08;
    pub const SUBTYPE_DISASSOC: u8 = 0x0a;
    pub const SUBTYPE_AUTH: u8 = 0x0b;
    pub const SUBTYPE_DEAUTH: u8 = 0x0c;

    /// Parse a raw MPDU plus RSSI into the matching typed [`Packet`], or `None`
    /// for noise, unparseable data or unsupported frame types (WDS, control).
    pub fn parse_80211_frame(frame: &[u8], rssi: i32) -> Option<Packet> {
        if !Self::is_valid_frame(frame) {
            return None;
        }

        let fc0 = frame[0];
        let fc1 = frame[1];
        let ftype = (fc0 & 0x0c) >> 2;
        let subtype = (fc0 & 0xf0) >> 4;

        let to_ds = (fc1 & 0x01) != 0;
        let from_ds = (fc1 & 0x02) != 0;

        let addr1 = mac_to_str(&frame[4..10]);
        let addr2 = mac_to_str(&frame[10..16]);
        let addr3 = mac_to_str(&frame[16..22]);

        let (dest, source, bssid) = if !to_ds && !from_ds {
            (addr1, addr2, addr3)
        } else if !to_ds && from_ds {
            (addr1, addr3, addr2)
        } else if to_ds && !from_ds {
            (addr3, addr2, addr1)
        } else {
            return None;
        };

        let base = PacketBase {
            type_label: String::new(),
            type_id: ftype,
            subtype_id: subtype,
            bssid,
            source,
            dest,
            to_ds,
            from_ds,
            rssi,
            raw: frame.to_vec(),
            ssid: None,
            ssid_bytes: None,
        };

        if ftype == Self::TYPE_MGMT {
            return Self::parse_mgmt(frame, subtype, base);
        }
        if ftype == Self::TYPE_DATA {
            return Some(Self::parse_data(frame, fc1, subtype, base));
        }
        None
    }

    fn parse_mgmt(frame: &[u8], subtype: u8, mut base: PacketBase) -> Option<Packet> {
        if subtype == Self::SUBTYPE_BEACON || subtype == Self::SUBTYPE_PROBE_RESP {
            let elements = Self::parse_tags(frame, subtype)?;
            base.ssid = elements.ssid.clone();
            base.ssid_bytes = elements.ssid_bytes.clone();
            if subtype == Self::SUBTYPE_BEACON {
                base.type_label = "beacon".to_string();
                return Some(Packet { base, body: PacketBody::Beacon { elements } });
            }
            base.type_label = "probe_resp".to_string();
            return Some(Packet { base, body: PacketBody::ProbeResponse { elements } });
        }

        if subtype == Self::SUBTYPE_PROBE_REQ {
            let elements = Self::parse_tags(frame, subtype)?;
            base.ssid = elements.ssid;
            base.ssid_bytes = elements.ssid_bytes;
            base.type_label = "probe_req".to_string();
            return Some(Packet { base, body: PacketBody::ProbeRequest });
        }

        if subtype == Self::SUBTYPE_ASSOC_REQ {
            let elements = Self::parse_tags(frame, subtype)?;
            let (assoc_akm, _) = rsn_akm_selection(frame, 28);
            base.ssid = elements.ssid;
            base.ssid_bytes = elements.ssid_bytes;
            base.type_label = "assoc_req".to_string();
            return Some(Packet {
                base,
                body: PacketBody::AssocRequest { assoc_akm },
            });
        }

        if subtype == Self::SUBTYPE_REASSOC_REQ {
            let elements = Self::parse_tags(frame, subtype)?;
            let (assoc_akm, _) = rsn_akm_selection(frame, 34);
            base.ssid = elements.ssid;
            base.ssid_bytes = elements.ssid_bytes;
            base.type_label = "reassoc_req".to_string();
            return Some(Packet {
                base,
                body: PacketBody::AssocRequest { assoc_akm },
            });
        }

        if subtype == Self::SUBTYPE_ASSOC_RESP || subtype == Self::SUBTYPE_REASSOC_RESP {
            let status = if frame.len() >= 28 {
                Some(u16::from_le_bytes([frame[26], frame[27]]))
            } else {
                None
            };
            base.type_label = if subtype == Self::SUBTYPE_ASSOC_RESP {
                "assoc_resp".to_string()
            } else {
                "reassoc_resp".to_string()
            };
            return Some(Packet { base, body: PacketBody::AssocResponse { status } });
        }

        if subtype == Self::SUBTYPE_AUTH {
            base.type_label = format!("mgmt_{subtype}");
            if frame.len() < 30 {
                return Some(Packet {
                    base,
                    body: PacketBody::Auth {
                        algorithm: None,
                        transaction_sequence: None,
                        status: None,
                    },
                });
            }
            let algorithm = u16::from_le_bytes([frame[24], frame[25]]);
            let transaction_sequence = u16::from_le_bytes([frame[26], frame[27]]);
            let status = u16::from_le_bytes([frame[28], frame[29]]);
            return Some(Packet {
                base,
                body: PacketBody::Auth {
                    algorithm: Some(algorithm),
                    transaction_sequence: Some(transaction_sequence),
                    status: Some(status),
                },
            });
        }

        if subtype == Self::SUBTYPE_DEAUTH || subtype == Self::SUBTYPE_DISASSOC {
            let reason = if frame.len() >= 26 {
                Some(u16::from_le_bytes([frame[24], frame[25]]))
            } else {
                None
            };
            base.type_label =
                if subtype == Self::SUBTYPE_DEAUTH { "deauth" } else { "disassoc" }.to_string();
            return Some(Packet { base, body: PacketBody::Deauth { reason } });
        }

        base.type_label = format!("mgmt_{subtype}");
        Some(Packet { base, body: PacketBody::Management })
    }

    fn parse_data(frame: &[u8], fc1: u8, subtype: u8, mut base: PacketBase) -> Packet {
        let mut header_len = 24usize;
        if subtype & 0x08 != 0 {
            header_len += 2;
        }
        if fc1 & 0x80 != 0 {
            header_len += 4;
        }

        if (fc1 & 0x40) != 0 && frame.len() >= header_len + 4 {
            let keyid_byte = frame[header_len + 3];
            if keyid_byte & 0x20 == 0 {
                let cipher_start = header_len + 4;
                let cipher_end = (cipher_start + 16).min(frame.len());
                base.type_label = "wep_data".to_string();
                return Packet {
                    base,
                    body: PacketBody::WepData {
                        iv: Some(frame[header_len..header_len + 3].to_vec()),
                        cipher: Some(frame[cipher_start..cipher_end].to_vec()),
                    },
                };
            }
            base.type_label = "data".to_string();
            return Packet { base, body: PacketBody::Data };
        }

        match Self::parse_eapol(frame, header_len) {
            Some(body) => {
                base.type_label = match &body {
                    PacketBody::Eapol(_) => "eapol",
                    PacketBody::Eap { .. } => "eap",
                    _ => "data",
                }
                .to_string();
                Packet { base, body }
            }
            None => {
                base.type_label = "data".to_string();
                Packet { base, body: PacketBody::Data }
            }
        }
    }

    fn parse_eapol(frame: &[u8], header_len: usize) -> Option<PacketBody> {
        if frame.len() < header_len + 8 {
            return None;
        }
        let window_end = (header_len + 16).min(frame.len());
        let sig_idx = frame[header_len..window_end]
            .windows(LLC_SNAP_EAPOL.len())
            .position(|window| window == LLC_SNAP_EAPOL)?;
        let eapol_start = header_len + sig_idx + LLC_SNAP_EAPOL.len();
        if frame.len() < eapol_start + 2 {
            return Some(PacketBody::Eapol(EapolPacketData::default()));
        }

        if frame[eapol_start + 1] == EAPOL_TYPE_EAP {
            if frame.len() < eapol_start + 4 {
                return None;
            }
            let body_len = usize::from(u16::from_be_bytes([
                frame[eapol_start + 2],
                frame[eapol_start + 3],
            ]));
            let body_start = eapol_start + 4;
            let body_end = body_start.checked_add(body_len)?;
            if body_end > frame.len() {
                return None;
            }
            return Self::parse_eap(&frame[body_start..body_end]);
        }

        let mut fields = EapolPacketData::default();
        if frame.len() >= eapol_start + 99 && frame[eapol_start + 1] == EAPOL_TYPE_KEY {
            let body_len = usize::from(u16::from_be_bytes([
                frame[eapol_start + 2],
                frame[eapol_start + 3],
            ]));
            let pdu_end = eapol_start + 4 + body_len;
            let key_data_len =
                u16::from_be_bytes([frame[eapol_start + 97], frame[eapol_start + 98]]);
            let structured_pdu_end = eapol_start + 99 + usize::from(key_data_len);
            if pdu_end >= eapol_start + 99 && structured_pdu_end <= pdu_end {
                let readable_end = pdu_end.min(frame.len());
                let key_info =
                    u16::from_be_bytes([frame[eapol_start + 5], frame[eapol_start + 6]]);
                let msg_num = Self::classify_eapol_msg(key_info, key_data_len);
                fields.key_info = Some(key_info);
                fields.replay_counter =
                    Some(frame[eapol_start + 9..eapol_start + 17].to_vec());
                fields.nonce = Some(frame[eapol_start + 17..eapol_start + 49].to_vec());
                fields.mic = Some(frame[eapol_start + 81..eapol_start + 97].to_vec());
                fields.msg_num = msg_num;
                if pdu_end == structured_pdu_end && frame.len() >= structured_pdu_end {
                    fields.payload = frame[eapol_start..structured_pdu_end].to_vec();
                }
                if key_data_len > 0 {
                    let key_data =
                        &frame[eapol_start + 99..structured_pdu_end.min(readable_end)];
                    if !key_data.is_empty() {
                        if let Some(pmkid) = Self::extract_pmkid_kde(key_data) {
                            fields.pmkid = Some(pmkid);
                        }
                        if msg_num == 2 {
                            let (akm, rejected) = rsn_akm_selection(key_data, 0);
                            fields.akm = akm;
                            fields.akm_selection_rejected = rejected;
                            let (mdid, r0khid, r1khid) = Self::ft_identifiers(key_data);
                            fields.mdid = mdid;
                            fields.r0khid = r0khid;
                            fields.r1khid = r1khid;
                        }
                    }
                }
            }
        }
        Some(PacketBody::Eapol(fields))
    }

    fn parse_eap(eapol_body: &[u8]) -> Option<PacketBody> {
        if eapol_body.len() < 4 {
            return None;
        }
        let code = eapol_body[0];
        let eap_len = usize::from(u16::from_be_bytes([eapol_body[2], eapol_body[3]]));
        if !matches!(code, EAP_REQUEST | EAP_RESPONSE | EAP_SUCCESS | EAP_FAILURE) {
            return None;
        }
        if eap_len < 4 || eap_len > eapol_body.len() {
            return None;
        }
        let eap = &eapol_body[..eap_len];
        if matches!(code, EAP_SUCCESS | EAP_FAILURE) {
            if eap_len != 4 {
                return None;
            }
            return Some(PacketBody::Eap { eap_type: None });
        }
        if eap_len < 5 {
            return None;
        }
        let eap_type = eap[4];
        if eap_type == EAP_TYPE_EXPANDED {
            if eap_len < 12 {
                return None;
            }
            if eap[5..8] == WFA_VENDOR_ID && eap[8..12] == WFA_VENDOR_TYPE_SIMPLECONFIG {
                if eap_len < 14 {
                    return None;
                }
                return Some(PacketBody::Eapol(EapolPacketData::default()));
            }
        }
        Some(PacketBody::Eap { eap_type: Some(eap_type) })
    }

    /// Classify an EAPOL-Key frame as M1..M4 of the 4-way handshake, or 0.
    pub fn classify_eapol_msg(key_info: u16, key_data_len: u16) -> u8 {
        let install = key_info & 0x0040 != 0;
        let ack = key_info & 0x0080 != 0;
        let mic = key_info & 0x0100 != 0;

        if ack && !mic && !install {
            return 1;
        }
        if ack && mic && install {
            return 3;
        }
        if !ack && mic && !install {
            return if key_data_len > 0 { 2 } else { 4 };
        }
        0
    }

    /// Walk EAPOL Key Data for a PMKID KDE (`0xDD`, length >= 20, RSN OUI + type 4).
    pub fn extract_pmkid_kde(key_data: &[u8]) -> Option<Vec<u8>> {
        for (kde_type, val, _raw) in iter_information_elements(key_data, 0) {
            if kde_type == 0xdd
                && val.len() >= 20
                && val[..3] == RSN_OUI
                && val[3] == 0x04
            {
                let pmkid = &val[4..20];
                if pmkid.iter().any(|&byte| byte != 0) {
                    return Some(pmkid.to_vec());
                }
            }
        }
        None
    }

    /// `(MDID, R0KH-ID, R1KH-ID)` from the Mobility Domain element (54) and the FT
    /// element (55: 82-byte fixed part, then subelements 1 = R1KH-ID, 3 = R0KH-ID).
    pub fn ft_identifiers(key_data: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut mdid = Vec::new();
        let mut r0khid = Vec::new();
        let mut r1khid = Vec::new();
        for (tag_id, value, _raw) in iter_information_elements(key_data, 0) {
            if tag_id == 54 && value.len() == 3 {
                mdid = value[..2].to_vec();
            } else if tag_id == 55 && value.len() >= 82 {
                let mut offset = 82usize;
                while offset + 2 <= value.len() {
                    let subelement_id = value[offset];
                    let end = offset + 2 + usize::from(value[offset + 1]);
                    if end > value.len() {
                        break;
                    }
                    if subelement_id == 1 {
                        r1khid = value[offset + 2..end].to_vec();
                    } else if subelement_id == 3 {
                        r0khid = value[offset + 2..end].to_vec();
                    }
                    offset = end;
                }
            }
        }
        (mdid, r0khid, r1khid)
    }

    fn ie_offset(subtype: u8) -> Option<usize> {
        if subtype == Self::SUBTYPE_BEACON || subtype == Self::SUBTYPE_PROBE_RESP {
            return Some(36);
        }
        if subtype == Self::SUBTYPE_PROBE_REQ {
            return Some(24);
        }
        if subtype == Self::SUBTYPE_ASSOC_REQ {
            return Some(28);
        }
        if subtype == Self::SUBTYPE_REASSOC_REQ {
            return Some(34);
        }
        None
    }

    /// Cheap structural gate before parsing: length, protocol version, management
    /// IE ordering (tag 0 SSID first, tag 1 rates) and data-frame address filter.
    pub fn is_valid_frame(frame: &[u8]) -> bool {
        if frame.len() < 24 {
            return false;
        }
        let fc0 = frame[0];
        if fc0 & 0x03 != 0 {
            return false;
        }
        let ftype = (fc0 & 0x0c) >> 2;
        let subtype = (fc0 & 0xf0) >> 4;

        if ftype == Self::TYPE_MGMT {
            if subtype == Self::SUBTYPE_DEAUTH {
                return frame.len() >= 26;
            }
            if subtype == Self::SUBTYPE_ASSOC_REQ || subtype == Self::SUBTYPE_REASSOC_REQ {
                return true;
            }
            let Some(mut ptr) = Self::ie_offset(subtype) else {
                return true;
            };
            if frame.len() <= ptr + 2 {
                return false;
            }
            if frame[ptr] != 0 {
                return false;
            }
            let t0_len = usize::from(frame[ptr + 1]);
            ptr += 2 + t0_len;
            if frame.len() > ptr + 2 && frame[ptr] != 1 {
                return false;
            }
            return true;
        }

        if ftype == Self::TYPE_DATA {
            let addr2 = &frame[10..16];
            let addr3 = &frame[16..22];
            if addr2.iter().all(|&byte| byte == 0) || addr2.iter().all(|&byte| byte == 0xff) {
                return false;
            }
            if addr3.iter().all(|&byte| byte == 0) {
                return false;
            }
            return true;
        }

        false
    }

    fn parse_tags(frame: &[u8], subtype: u8) -> Option<Elements> {
        let ptr = Self::ie_offset(subtype)?;
        if frame.len() < ptr + 2 {
            return None;
        }
        if frame[ptr] != 0 {
            return None;
        }
        let privacy =
            frame.len() >= 36 && (u16::from_le_bytes([frame[34], frame[35]]) & 0x0010) != 0;
        Some(parse_elements(&frame[ptr..], privacy))
    }
}
