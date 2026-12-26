//! Handshake crackability and pairing rules, mirrored from `wifit3.crack.handshake`.

use std::collections::BTreeSet;

use crate::dot11::{
    AKM_FT_PSK, AKM_FT_PSK_SHA384, AKM_OWE, AKM_PSK, AKM_PSK_SHA256, AKM_PSK_SHA384, is_enterprise_akm,
    is_sae_akm,
};
use crate::models::handshake::{EapolHandshake, HandshakeMessage};

const PAIR_M1M2_E2: u8 = 0x00;
const PAIR_M1M4_E4: u8 = 0x01;
const PAIR_M2M3_E2: u8 = 0x02;
const PAIR_M3M4_E4: u8 = 0x05;
const KEY_INFO_OFFSET: usize = 5;
const KEY_DESCRIPTOR_VERSION_MASK: u16 = 0x0007;
const FT_KEY_DESCRIPTOR_VERSION: u16 = 3;
const MIC_OFFSET: usize = 81;
const MIC_LEN: usize = 16;
const FULL_EAPOL: usize = MIC_OFFSET + MIC_LEN;
const NONCE_LEN: usize = 32;
const ZERO_NONCE: [u8; NONCE_LEN] = [0u8; NONCE_LEN];
const ZERO_MIC: [u8; MIC_LEN] = [0u8; MIC_LEN];
const EAPOL_PAIR_WINDOW_S: f64 = 5.0;
pub const NONCE_ERROR_CORRECTIONS: i128 = 8;
pub const NONCE_CORRECTION_BIT: u8 = 0x80;
const FT_KEY_HOLDER_ID_MAX_LEN: usize = 48;
const FT_PSK_AKMS: [u8; 2] = [AKM_FT_PSK, AKM_FT_PSK_SHA384];
const WPA2_PSK_AKMS: [u8; 2] = [AKM_PSK, AKM_PSK_SHA256];
const PSK_CAPTURE_AKMS: [u8; 3] = [AKM_PSK, AKM_FT_PSK, AKM_PSK_SHA256];
const EAP_LABEL: &str = "EAP/Enterprise";
const OWE_LABEL: &str = "OWE";
const PSK_SHA384_LABEL: &str = "PSK-SHA384";
const UNSUPPORTED_LABEL: &str = "Unsupported AKM";
const SAE_LABEL: &str = "SAE";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrackVerdict {
    Crackable,
    Uncrackable,
    Unknown,
}

impl CrackVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Crackable => "crackable",
            Self::Uncrackable => "uncrackable",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageInfo {
    pub msg_num: u8,
    pub has_nonce: bool,
    pub has_mic: bool,
    pub eapol_complete: bool,
}

impl MessageInfo {
    pub fn useful(&self) -> bool {
        match self.msg_num {
            1 | 3 => self.has_nonce,
            2 => self.has_nonce && self.has_mic && self.eapol_complete,
            4 => self.has_mic && self.eapol_complete && self.has_nonce,
            _ => false,
        }
    }
}

/// A pair that yields a hashcat-crackable WPA*02 or WPA*04 line.
#[derive(Debug, Clone)]
pub struct CrackablePair {
    pub anonce_frame: HandshakeMessage,
    pub mic_frame: HandshakeMessage,
    pub pair_byte: u8,
    pub(crate) anonce_index: usize,
    pub(crate) mic_index: usize,
}

impl CrackablePair {
    pub fn instance_key(&self) -> &[u8] {
        &self.anonce_frame.nonce
    }
}

/// Index-based pair used internally by pruning.
pub(crate) struct PairIndex {
    pub(crate) anonce_idx: usize,
    pub(crate) mic_idx: usize,
    pub(crate) instance_key: Vec<u8>,
}

pub fn eapol_verdict(akm: Option<u8>, hs: &EapolHandshake) -> CrackVerdict {
    if let Some(akm) = akm {
        return if PSK_CAPTURE_AKMS.contains(&akm) {
            CrackVerdict::Crackable
        } else {
            CrackVerdict::Uncrackable
        };
    }
    let offered: BTreeSet<u8> = hs.akm_offered.iter().copied().collect();
    if offered.is_empty() && !hs.vendor_akm_offered && !hs.rsn_ie_seen {
        return CrackVerdict::Crackable;
    }
    if !offered.iter().any(|suite| WPA2_PSK_AKMS.contains(suite)) {
        return CrackVerdict::Uncrackable;
    }
    if offered.iter().all(|suite| WPA2_PSK_AKMS.contains(suite)) && !hs.vendor_akm_offered {
        return CrackVerdict::Crackable;
    }
    CrackVerdict::Unknown
}

pub fn crackable_pmkid_akm(hs: &EapolHandshake) -> Option<u8> {
    if hs.pmkid_akm == Some(AKM_FT_PSK) {
        return if ft_identifiers_frame(hs).is_some() { Some(AKM_FT_PSK) } else { None };
    }
    if let Some(akm) = hs.pmkid_akm {
        return if WPA2_PSK_AKMS.contains(&akm) { Some(akm) } else { None };
    }
    let offered: BTreeSet<u8> = hs.akm_offered.iter().copied().collect();
    if hs.vendor_akm_offered || !offered.iter().all(|suite| WPA2_PSK_AKMS.contains(suite)) {
        return None;
    }
    if offered.is_empty() && hs.rsn_ie_seen {
        return None;
    }
    let psk_offered: BTreeSet<u8> = if offered.is_empty() {
        WPA2_PSK_AKMS.iter().copied().collect()
    } else {
        offered
    };
    let m1_akm = match hs.pmkid_key_descriptor_version {
        Some(2) => Some(AKM_PSK),
        Some(3) => Some(AKM_PSK_SHA256),
        _ => None,
    };
    if let Some(akm) = m1_akm {
        if psk_offered.contains(&akm) {
            return Some(akm);
        }
    }
    if psk_offered.contains(&AKM_PSK) { Some(AKM_PSK) } else { Some(AKM_PSK_SHA256) }
}

pub fn pmkid_crackable(hs: &EapolHandshake) -> bool {
    crackable_pmkid_akm(hs).is_some()
}

pub fn uncrackable_label(akm: Option<u8>, hs: &EapolHandshake) -> Option<&'static str> {
    if eapol_verdict(akm, hs) != CrackVerdict::Uncrackable {
        return None;
    }
    if let Some(akm) = akm {
        if is_enterprise_akm(akm) {
            return Some(EAP_LABEL);
        }
        if akm == AKM_OWE {
            return Some(OWE_LABEL);
        }
        if akm == AKM_PSK_SHA384 {
            return Some(PSK_SHA384_LABEL);
        }
        if FT_PSK_AKMS.contains(&akm) {
            return Some("FT");
        }
        if is_sae_akm(akm) {
            return Some(SAE_LABEL);
        }
        return Some(UNSUPPORTED_LABEL);
    }
    let offered: BTreeSet<u8> = hs.akm_offered.iter().copied().collect();
    let has_eap = offered.iter().any(|suite| is_enterprise_akm(*suite));
    let has_owe = offered.contains(&AKM_OWE);
    let has_ft = offered.iter().any(|suite| FT_PSK_AKMS.contains(suite));
    let has_sae = offered.iter().any(|suite| is_sae_akm(*suite));
    if has_eap && !(has_sae || has_ft || has_owe) {
        return Some(EAP_LABEL);
    }
    if has_owe && !(has_sae || has_ft || has_eap) {
        return Some(OWE_LABEL);
    }
    if has_ft && !has_sae {
        return Some("FT");
    }
    if offered.contains(&AKM_PSK_SHA384) && !(has_sae || has_ft) {
        return Some(PSK_SHA384_LABEL);
    }
    if has_sae {
        return Some(SAE_LABEL);
    }
    Some(UNSUPPORTED_LABEL)
}

pub fn describe(frame: &HandshakeMessage) -> MessageInfo {
    MessageInfo {
        msg_num: frame.msg_num,
        has_nonce: frame.nonce.len() == NONCE_LEN && frame.nonce.as_slice() != ZERO_NONCE,
        has_mic: frame.mic.len() == MIC_LEN && frame.mic.as_slice() != ZERO_MIC,
        eapol_complete: frame.eapol_payload.len() >= FULL_EAPOL,
    }
}

fn ft_identifiers_complete(frame: &HandshakeMessage) -> bool {
    frame.mdid.len() == 2
        && !frame.r0khid.is_empty()
        && frame.r0khid.len() <= FT_KEY_HOLDER_ID_MAX_LEN
        && !frame.r1khid.is_empty()
        && frame.r1khid.len() <= FT_KEY_HOLDER_ID_MAX_LEN
}

pub fn ft_identifiers_frame(hs: &EapolHandshake) -> Option<&HandshakeMessage> {
    hs.messages.iter().find(|frame| ft_identifiers_complete(frame))
}

fn key_info_from_payload(payload: &[u8]) -> u16 {
    let high = payload.get(KEY_INFO_OFFSET).copied().unwrap_or(0);
    let low = payload.get(KEY_INFO_OFFSET + 1).copied().unwrap_or(0);
    (u16::from(high) << 8) | u16::from(low)
}

fn ft_pair_incomplete(frame: &HandshakeMessage) -> bool {
    if frame.akm != Some(AKM_FT_PSK) {
        return false;
    }
    let key_info = key_info_from_payload(&frame.eapol_payload);
    let version = key_info & KEY_DESCRIPTOR_VERSION_MASK;
    !(frame.msg_num == 2
        && version == FT_KEY_DESCRIPTOR_VERSION
        && ft_identifiers_complete(frame))
}

fn parse_replay(frame: &HandshakeMessage) -> Option<u128> {
    if frame.replay_hex.is_empty() {
        return Some(0);
    }
    let mut value: u128 = 0;
    for byte in frame.replay_hex.bytes() {
        let digit = match byte {
            b'0'..=b'9' => u128::from(byte - b'0'),
            b'a'..=b'f' => u128::from(byte - b'a' + 10),
            b'A'..=b'F' => u128::from(byte - b'A' + 10),
            _ => return None,
        };
        value = value.checked_mul(16)?.checked_add(digit)?;
    }
    Some(value)
}

fn within_window(a: &HandshakeMessage, b: &HandshakeMessage) -> bool {
    if a.timestamp <= 0.0 || b.timestamp <= 0.0 {
        return true;
    }
    (a.timestamp - b.timestamp).abs() <= EAPOL_PAIR_WINDOW_S
}

fn mic_frame_usable(frame: &HandshakeMessage) -> bool {
    let info = describe(frame);
    info.has_mic && info.eapol_complete && info.has_nonce
}

struct Candidate {
    rejected: bool,
    rcgap: u128,
    confidence: u8,
    dist: usize,
    donor_idx: usize,
    mic_idx: usize,
    pair_byte: u8,
}

fn pairs_ignoring_akm_indices(hs: &EapolHandshake) -> Vec<(usize, usize, u8)> {
    let mut by_msg: [Vec<usize>; 5] = std::array::from_fn(|_| Vec::new());
    for (index, frame) in hs.messages.iter().enumerate() {
        if (1..=4).contains(&frame.msg_num) {
            by_msg[usize::from(frame.msg_num)].push(index);
        }
    }
    let mut candidates: Vec<Candidate> = Vec::new();
    let mic_indices = by_msg[2].iter().chain(by_msg[4].iter()).copied();
    for mic_idx in mic_indices {
        let mic = &hs.messages[mic_idx];
        if !mic_frame_usable(mic) {
            continue;
        }
        let Some(rc) = parse_replay(mic) else { continue };
        let rc = i128::try_from(rc).unwrap_or(i128::MAX);
        let options: [(&Vec<usize>, i128, u8, u8); 2] = if mic.msg_num == 2 {
            [
                (&by_msg[3], rc.saturating_add(1), PAIR_M2M3_E2, 0),
                (&by_msg[1], rc, PAIR_M1M2_E2, 1),
            ]
        } else {
            [
                (&by_msg[3], rc, PAIR_M3M4_E4, 2),
                (&by_msg[1], rc.saturating_sub(1), PAIR_M1M4_E4, 3),
            ]
        };
        for (donors, expected_rc, pair_byte, confidence) in options {
            for &donor_idx in donors {
                let donor = &hs.messages[donor_idx];
                if donor.nonce.len() != NONCE_LEN || donor.nonce.as_slice() == ZERO_NONCE {
                    continue;
                }
                let (low, high) = if donor.msg_num < mic.msg_num {
                    (donor_idx, mic_idx)
                } else {
                    (mic_idx, donor_idx)
                };
                if low > high {
                    continue;
                }
                if !within_window(donor, mic) {
                    continue;
                }
                let Some(donor_rc) = parse_replay(donor) else { continue };
                let donor_rc = i128::try_from(donor_rc).unwrap_or(i128::MAX);
                let rcgap = (donor_rc - expected_rc).unsigned_abs();
                if rcgap > u128::try_from(NONCE_ERROR_CORRECTIONS).unwrap_or(8) {
                    continue;
                }
                let dist = donor_idx.abs_diff(mic_idx);
                candidates.push(Candidate {
                    rejected: mic.akm_selection_rejected,
                    rcgap,
                    confidence,
                    dist,
                    donor_idx,
                    mic_idx,
                    pair_byte,
                });
            }
        }
    }
    candidates.sort_by(|a, b| {
        (a.rejected, a.rcgap, a.confidence, a.dist)
            .cmp(&(b.rejected, b.rcgap, b.confidence, b.dist))
    });
    let mut out = Vec::new();
    let mut used_keystones = BTreeSet::new();
    let mut seen_anonce: BTreeSet<Vec<u8>> = BTreeSet::new();
    for candidate in candidates {
        if used_keystones.contains(&candidate.mic_idx) {
            continue;
        }
        let donor_nonce = &hs.messages[candidate.donor_idx].nonce;
        if seen_anonce.contains(donor_nonce) {
            continue;
        }
        used_keystones.insert(candidate.mic_idx);
        seen_anonce.insert(donor_nonce.clone());
        out.push((candidate.donor_idx, candidate.mic_idx, candidate.pair_byte));
    }
    out
}

fn crackable_indices(hs: &EapolHandshake) -> Vec<(usize, usize, u8)> {
    pairs_ignoring_akm_indices(hs)
        .into_iter()
        .filter(|(_, mic_idx, _)| {
            let mic = &hs.messages[*mic_idx];
            !mic.akm_selection_rejected
                && eapol_verdict(mic.akm, hs) == CrackVerdict::Crackable
                && !ft_pair_incomplete(mic)
        })
        .collect()
}

pub(crate) fn pair_indices(hs: &EapolHandshake) -> Vec<PairIndex> {
    crackable_indices(hs)
        .into_iter()
        .map(|(anonce_idx, mic_idx, _)| PairIndex {
            anonce_idx,
            mic_idx,
            instance_key: hs.messages[anonce_idx].nonce.clone(),
        })
        .collect()
}

pub fn crackable_pairs(hs: &EapolHandshake) -> Vec<CrackablePair> {
    crackable_indices(hs)
        .into_iter()
        .map(|(anonce_idx, mic_idx, pair_byte)| CrackablePair {
            anonce_frame: hs.messages[anonce_idx].clone(),
            mic_frame: hs.messages[mic_idx].clone(),
            pair_byte,
            anonce_index: anonce_idx,
            mic_index: mic_idx,
        })
        .collect()
}

pub fn withheld_capture_label(hs: &EapolHandshake) -> Option<&'static str> {
    for (_, mic_idx, _) in pairs_ignoring_akm_indices(hs) {
        let mic = &hs.messages[mic_idx];
        if mic.akm_selection_rejected {
            return Some(UNSUPPORTED_LABEL);
        }
        if ft_pair_incomplete(mic) {
            return Some("FT");
        }
        if let Some(label) = uncrackable_label(mic.akm, hs) {
            return Some(label);
        }
    }
    None
}

pub fn handshake_uncrackable_label(hs: &EapolHandshake) -> Option<&'static str> {
    let selection = hs
        .messages
        .iter()
        .rev()
        .find(|frame| frame.akm.is_some() || frame.akm_selection_rejected);
    match selection {
        None => uncrackable_label(None, hs),
        Some(frame) if frame.akm_selection_rejected => Some(UNSUPPORTED_LABEL),
        Some(frame) => uncrackable_label(frame.akm, hs),
    }
}

pub fn handshake_akm_is_sae(hs: &EapolHandshake) -> bool {
    handshake_uncrackable_label(hs) == Some(SAE_LABEL)
}

pub fn handshake_messages(
    hs: &EapolHandshake,
    pair: &CrackablePair,
) -> Vec<HandshakeMessage> {
    let anonce = &pair.anonce_frame.nonce;
    let snonce = &pair.mic_frame.nonce;
    let mut answering_m2_replays: BTreeSet<i128> = BTreeSet::new();
    for frame in &hs.messages {
        if &frame.nonce == anonce && within_window(frame, &pair.mic_frame) {
            if let Some(rc) = parse_replay(frame) {
                let rc = i128::try_from(rc).unwrap_or(i128::MAX);
                if frame.msg_num == 1 {
                    answering_m2_replays.insert(rc);
                } else if frame.msg_num == 3 {
                    answering_m2_replays.insert(rc.saturating_sub(1));
                }
            }
        }
    }
    let mut messages: Vec<HandshakeMessage> = Vec::new();
    for (index, frame) in hs.messages.iter().enumerate() {
        if !within_window(frame, &pair.mic_frame) {
            continue;
        }
        if matches!(frame.msg_num, 1 | 3) && &frame.nonce == anonce {
            messages.push(frame.clone());
        } else if index == pair.mic_index {
            messages.push(frame.clone());
        } else if frame.msg_num == 2 && &frame.nonce == snonce {
            if let Some(rc) = parse_replay(frame) {
                let rc = i128::try_from(rc).unwrap_or(i128::MAX);
                if answering_m2_replays.contains(&rc) {
                    messages.push(frame.clone());
                }
            }
        } else if frame.msg_num == 4 && &frame.nonce == snonce {
            messages.push(frame.clone());
        } else if frame.msg_num == 4 && frame.nonce.as_slice() == ZERO_NONCE {
            if let Some(frame_rc) = parse_replay(frame) {
                let frame_rc = i128::try_from(frame_rc).unwrap_or(i128::MAX);
                let answers = messages.iter().any(|m3| {
                    m3.msg_num == 3
                        && parse_replay(m3).is_some_and(|rc| {
                            let rc = i128::try_from(rc).unwrap_or(i128::MAX);
                            (rc - frame_rc).unsigned_abs()
                                <= u128::try_from(NONCE_ERROR_CORRECTIONS).unwrap_or(8)
                        })
                });
                if answers {
                    messages.push(frame.clone());
                }
            }
        }
    }
    messages
}

pub fn messages_label<'a>(messages: impl IntoIterator<Item = &'a HandshakeMessage>) -> String {
    let numbers: BTreeSet<u8> = messages.into_iter().map(|m| m.msg_num).collect();
    numbers.iter().map(|n| format!("M{n}")).collect::<Vec<_>>().join("+")
}

fn mac_compact(value: &str) -> String {
    value.replace([':', '-'], "").to_lowercase()
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Build the `WPA*02*…` (or FT-PSK `WPA*04*…`) hashline for a crackable pair.
pub fn hc22000_line(
    ssid_bytes: &[u8],
    hs: &EapolHandshake,
    pair: &CrackablePair,
) -> String {
    let frame = &pair.mic_frame;
    let mut payload = frame.eapol_payload.clone();
    let len = payload.len();
    let start = MIC_OFFSET.min(len);
    let end = (MIC_OFFSET + MIC_LEN).min(len);
    let _ = payload.splice(start..end, std::iter::repeat_n(0u8, MIC_LEN));
    let is_ft = frame.akm == Some(AKM_FT_PSK);
    let kind = if is_ft { "04" } else { "02" };
    let pair_byte = pair.pair_byte | NONCE_CORRECTION_BIT;
    let mut line = format!(
        "WPA*{kind}*{}*{}*{}*{}*{}*{}*{pair_byte:02x}",
        hex_encode(&frame.mic),
        mac_compact(&hs.bssid.to_string()),
        mac_compact(&hs.client_mac.to_string()),
        hex_encode(ssid_bytes),
        hex_encode(&pair.anonce_frame.nonce),
        hex_encode(&payload),
    );
    if is_ft {
        line.push_str(&format!(
            "*{}*{}*{}",
            hex_encode(&frame.mdid),
            hex_encode(&frame.r0khid),
            hex_encode(&frame.r1khid),
        ));
    }
    line
}

pub fn crackable_captures(
    ap: &crate::models::access_point::AccessPoint,
) -> BTreeSet<(String, Vec<u8>)> {
    let mut captures = BTreeSet::new();
    for (client, hs) in &ap.handshakes {
        for pair in crackable_pairs(hs) {
            captures.insert((client.to_string(), pair.instance_key().to_vec()));
        }
        let pmkid = hs.pmkid.as_ref().filter(|pmkid| !pmkid.is_empty() && pmkid_crackable(hs));
        if let Some(pmkid) = pmkid {
            captures.insert((client.to_string(), pmkid.clone()));
        }
    }
    captures
}

pub fn pair_message_indices(hs: &EapolHandshake) -> Vec<(usize, usize)> {
    crackable_pairs(hs)
        .into_iter()
        .map(|pair| (pair.anonce_index, pair.mic_index))
        .collect()
}
