//! Handshake crackability and pairing rules, mirrored from `wifit3.crack.handshake`.

use std::collections::BTreeSet;

use crate::dot11::{
    AKM_FT_PSK, AKM_FT_PSK_SHA384, AKM_OWE, AKM_PSK, AKM_PSK_SHA256, AKM_PSK_SHA384,
    is_enterprise_akm, is_sae_akm,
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
/// The AKMs a plain-PSK capture counts under (the baseline's `PSK_CAPTURE_AKMS`).
pub const PSK_CAPTURE_AKMS: [u8; 3] = [AKM_PSK, AKM_FT_PSK, AKM_PSK_SHA256];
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
    let psk_offered: BTreeSet<u8> =
        if offered.is_empty() { WPA2_PSK_AKMS.iter().copied().collect() } else { offered };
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
    !(frame.msg_num == 2 && version == FT_KEY_DESCRIPTOR_VERSION && ft_identifiers_complete(frame))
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
            [(&by_msg[3], rc.saturating_add(1), PAIR_M2M3_E2, 0), (&by_msg[1], rc, PAIR_M1M2_E2, 1)]
        } else {
            [(&by_msg[3], rc, PAIR_M3M4_E4, 2), (&by_msg[1], rc.saturating_sub(1), PAIR_M1M4_E4, 3)]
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
        (a.rejected, a.rcgap, a.confidence, a.dist).cmp(&(
            b.rejected,
            b.rcgap,
            b.confidence,
            b.dist,
        ))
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
    let selection =
        hs.messages.iter().rev().find(|frame| frame.akm.is_some() || frame.akm_selection_rejected);
    match selection {
        None => uncrackable_label(None, hs),
        Some(frame) if frame.akm_selection_rejected => Some(UNSUPPORTED_LABEL),
        Some(frame) => uncrackable_label(frame.akm, hs),
    }
}

pub fn handshake_akm_is_sae(hs: &EapolHandshake) -> bool {
    handshake_uncrackable_label(hs) == Some(SAE_LABEL)
}

pub fn handshake_messages(hs: &EapolHandshake, pair: &CrackablePair) -> Vec<HandshakeMessage> {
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
        if (matches!(frame.msg_num, 1 | 3) && &frame.nonce == anonce) || index == pair.mic_index {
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
pub fn hc22000_line(ssid_bytes: &[u8], hs: &EapolHandshake, pair: &CrackablePair) -> String {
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
    crackable_pairs(hs).into_iter().map(|pair| (pair.anonce_index, pair.mic_index)).collect()
}

/// Ports of `tests/crack/test_wpa_handshake.py`. The four tests whose baseline
/// bodies also assert through `hc22000_format` keep their pure assertions here;
/// the hashline-binding halves live in `wifit3-crypto`'s `hc22000_format` tests
/// (the dependency direction forbids types -> crypto).
#[cfg(test)]
mod tests {
    use super::*;
    use crate::newtypes::{Bssid, MacAddress};

    const ANONCE: [u8; 32] = [0xaa; 32];
    const SNONCE: [u8; 32] = [0x02; 32];

    fn rc(n: u64) -> String {
        format!("{n:016x}")
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// An `HandshakeMessage` with the fields crackability cares about:
    /// `clipped()` simulates a truncated 802.1X payload, `no_mic()` an M1-style
    /// no-MIC frame.
    struct Frame {
        msg: u8,
        replay: u64,
        nonce: Vec<u8>,
        mic: bool,
        complete: bool,
        ts: f64,
        akm: Option<u8>,
        keyver: u16,
        mdid: Vec<u8>,
        r0khid: Vec<u8>,
        r1khid: Vec<u8>,
    }

    impl Frame {
        fn new(msg: u8, replay: u64) -> Self {
            Self {
                msg,
                replay,
                nonce: vec![msg; 32],
                mic: true,
                complete: true,
                ts: 0.0,
                akm: None,
                keyver: 0,
                mdid: Vec::new(),
                r0khid: Vec::new(),
                r1khid: Vec::new(),
            }
        }

        fn nonce(mut self, nonce: &[u8]) -> Self {
            self.nonce = nonce.to_vec();
            self
        }

        fn no_mic(mut self) -> Self {
            self.mic = false;
            self
        }

        fn clipped(mut self) -> Self {
            self.complete = false;
            self
        }

        fn ts(mut self, ts: f64) -> Self {
            self.ts = ts;
            self
        }

        fn akm(mut self, akm: Option<u8>) -> Self {
            self.akm = akm;
            self
        }

        fn keyver(mut self, keyver: u16) -> Self {
            self.keyver = keyver;
            self
        }

        fn ft_identifiers(mut self) -> Self {
            self.mdid = vec![0x12, 0x34];
            self.r0khid = b"r0kh.example.test".to_vec();
            self.r1khid = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
            self
        }

        fn build(self) -> HandshakeMessage {
            let mut payload = vec![0u8; if self.complete { 120 } else { 50 }];
            payload[5] = (self.keyver >> 8) as u8;
            payload[6] = self.keyver as u8;
            HandshakeMessage {
                raw: Vec::new(),
                msg_num: self.msg,
                replay_hex: rc(self.replay),
                nonce: self.nonce,
                mic: if self.mic { vec![0x11; 16] } else { vec![0u8; 16] },
                eapol_payload: payload,
                timestamp: self.ts,
                akm: self.akm,
                akm_selection_rejected: false,
                mdid: self.mdid,
                r0khid: self.r0khid,
                r1khid: self.r1khid,
            }
        }
    }

    fn m(msg: u8, replay: u64) -> Frame {
        Frame::new(msg, replay)
    }

    fn hs(messages: Vec<HandshakeMessage>) -> EapolHandshake {
        let mut handshake = EapolHandshake::with_beacon(
            Bssid::parse("aa:bb:cc:dd:ee:ff").expect("bssid"),
            MacAddress::parse("11:22:33:44:55:66").expect("mac"),
            b"B".to_vec(),
        );
        handshake.messages = messages;
        handshake
    }

    /// A structurally perfect M1+M2 (always a crackable pair if the AKM allows),
    /// tagged with the AP's offered AKM suites and the client's chosen one (on M2).
    fn m1m2(offered: &[u8], client: Option<u8>, vendor: bool) -> EapolHandshake {
        let mut handshake = hs(vec![
            m(1, 5).nonce(&ANONCE).no_mic().build(),
            m(2, 5).nonce(&SNONCE).akm(client).build(),
        ]);
        handshake.akm_offered = offered.to_vec();
        handshake.vendor_akm_offered = vendor;
        handshake
    }

    fn hs_pmkid(
        offered: &[u8],
        client: Option<u8>,
        m1_key_descriptor_version: Option<u8>,
        vendor: bool,
    ) -> EapolHandshake {
        let mut handshake = hs(Vec::new());
        handshake.pmkid = Some(vec![0x01; 16]);
        handshake.pmkid_akm = client;
        handshake.akm_offered = offered.to_vec();
        handshake.pmkid_key_descriptor_version = m1_key_descriptor_version;
        handshake.vendor_akm_offered = vendor;
        handshake
    }

    fn keystone_akm(handshake: &EapolHandshake) -> Option<u8> {
        handshake.messages.iter().find(|frame| frame.msg_num == 2).and_then(|frame| frame.akm)
    }

    fn verdict(handshake: &EapolHandshake) -> CrackVerdict {
        eapol_verdict(keystone_akm(handshake), handshake)
    }

    fn label(handshake: &EapolHandshake) -> Option<&'static str> {
        uncrackable_label(keystone_akm(handshake), handshake)
    }

    #[test]
    fn m1_m2_crackable() {
        let handshake =
            hs(vec![m(1, 5).nonce(&ANONCE).no_mic().build(), m(2, 5).nonce(&SNONCE).build()]);
        let pairs = crackable_pairs(&handshake);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].pair_byte, 0x00);
        assert_eq!(pairs[0].mic_frame.msg_num, 2);
        assert_eq!(pairs[0].anonce_frame.nonce, ANONCE);
    }

    #[test]
    fn m2_m3_crackable_uses_m2_keystone() {
        let handshake = hs(vec![m(2, 5).nonce(&SNONCE).build(), m(3, 6).nonce(&ANONCE).build()]);
        let pairs = crackable_pairs(&handshake);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].pair_byte, 0x02);
        // The keystone is M2, never M3.
        assert_eq!(pairs[0].mic_frame.msg_num, 2);
    }

    #[test]
    fn clipped_m2_is_not_crackable() {
        // The exact failure that lost a capture: M2's 802.1X payload was
        // truncated, so it can't be the MIC frame -> no crackable pair.
        let handshake =
            hs(vec![m(2, 5).nonce(&SNONCE).clipped().build(), m(3, 6).nonce(&ANONCE).build()]);
        assert!(crackable_pairs(&handshake).is_empty());
    }

    #[test]
    fn m3_m4_only_with_echoed_snonce() {
        let zeroed = hs(vec![m(3, 6).nonce(&ANONCE).build(), m(4, 6).nonce(&ZERO_NONCE).build()]);
        // Zeroed M4 nonce -> no SNonce.
        assert!(crackable_pairs(&zeroed).is_empty());
        let echoed = hs(vec![m(3, 6).nonce(&ANONCE).build(), m(4, 6).nonce(&SNONCE).build()]);
        let pairs = crackable_pairs(&echoed);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].pair_byte, 0x05);
    }

    #[test]
    fn replay_gap_within_nc_pairs() {
        // hcxpcapngtool tolerates a replay-counter gap up to the NC value (8):
        // an M3 a few counts off from M2.replay+1 still pairs.
        let handshake = hs(vec![m(2, 5).nonce(&SNONCE).build(), m(3, 9).nonce(&ANONCE).build()]);
        let pairs = crackable_pairs(&handshake);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].anonce_frame.nonce, ANONCE);
    }

    #[test]
    fn replay_gap_beyond_nc_not_paired() {
        // Past the NC tolerance (8) a replay mismatch is treated as unrelated.
        let handshake = hs(vec![m(2, 5).nonce(&SNONCE).build(), m(3, 20).nonce(&ANONCE).build()]);
        assert!(crackable_pairs(&handshake).is_empty());
    }

    #[test]
    fn lone_m2_binds_to_nearest_preceding_m1() {
        // NETGEAR2G shape: the AP spams several M1s (all replay 0, a fresh
        // ANonce each) with stale M3s ahead, then the client sends ONE M2
        // answering the last M1. The M2 binds to that nearest preceding M1,
        // never a stale earlier M3, so exactly one pair with the newest ANonce.
        let (a1, a2, a3) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
        let handshake = hs(vec![
            m(1, 0).nonce(&a1).no_mic().build(),
            m(3, 1).nonce(&a1).build(),
            m(1, 0).nonce(&a2).no_mic().build(),
            m(3, 1).nonce(&a2).build(),
            m(1, 0).nonce(&a3).no_mic().build(),
            m(2, 0).nonce(&SNONCE).build(),
        ]);
        let pairs = crackable_pairs(&handshake);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].anonce_frame.nonce, a3);
        assert_eq!((pairs[0].anonce_frame.msg_num, pairs[0].mic_frame.msg_num), (1, 2));
    }

    #[test]
    fn reconnect_spam_does_not_cross_pair() {
        // Reconnect spam (the real NETGEAR2G HW capture): the AP resets its
        // key-replay counter each association, so a STALE M3 from a prior
        // attempt (a_old, replay 6) and a FRESH M2 from the next attempt
        // (replay 5) collide on the M2+M3 replay+1 rule. The fresh M2 must
        // bind only within its OWN association: to the M1 it answered (a_new),
        // never to the stale a_old M3 ahead of it. No timestamps, so the
        // binding runs purely off arrival order.
        let (a_old, a_new) = ([0xa1u8; 32], [0xb2u8; 32]);
        let handshake = hs(vec![
            m(1, 5).nonce(&a_old).no_mic().build(),
            m(3, 6).nonce(&a_old).build(),
            m(4, 6).nonce(&ZERO_NONCE).build(),
            m(1, 5).nonce(&a_new).no_mic().build(),
            m(2, 5).nonce(&SNONCE).build(),
        ]);
        let pairs = crackable_pairs(&handshake);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].anonce_frame.nonce, a_new);
        assert_eq!(pairs[0].mic_frame.nonce, SNONCE);
        assert!(!pairs.iter().any(|pair| pair.anonce_frame.nonce == a_old));
    }

    #[test]
    fn one_instance_per_anonce() {
        // M1+M2 and M2+M3 of the SAME association collapse to one instance.
        let handshake = hs(vec![
            m(1, 5).nonce(&ANONCE).no_mic().build(),
            m(2, 5).nonce(&SNONCE).build(),
            m(3, 6).nonce(&ANONCE).build(),
        ]);
        assert_eq!(crackable_pairs(&handshake).len(), 1);
    }

    #[test]
    fn rehandshake_is_two_instances() {
        let handshake = hs(vec![
            m(2, 5).nonce(&SNONCE).build(),
            m(3, 6).nonce(&ANONCE).build(),
            m(2, 9).nonce(&[0x07; 32]).build(),
            m(3, 10).nonce(&[0x55; 32]).build(),
        ]);
        assert_eq!(crackable_pairs(&handshake).len(), 2);
    }

    #[test]
    fn handshake_messages_full_4way_with_m1_retry() {
        let m1 = m(1, 1).nonce(&ANONCE).no_mic().ts(100.000).build();
        let m1_retry = m(1, 1).nonce(&ANONCE).no_mic().ts(100.004).build();
        let m2 = m(2, 1).nonce(&SNONCE).ts(100.008).build();
        let m3 = m(3, 2).nonce(&ANONCE).ts(100.020).build();
        let m4 = m(4, 2).nonce(&ZERO_NONCE).ts(100.024).build();
        let handshake = hs(vec![m1.clone(), m1_retry.clone(), m2.clone(), m3.clone(), m4.clone()]);
        let pairs = crackable_pairs(&handshake);
        assert_eq!(pairs.len(), 1);
        assert_eq!(handshake_messages(&handshake, &pairs[0]), vec![m1, m1_retry, m2, m3, m4]);
    }

    #[test]
    fn handshake_messages_snonce_answering_several_anonces() {
        // The AP sends a fresh ANonce with each M1 retry; the client keeps one
        // SNonce, and each M2 answers exactly one M1 by replay counter.
        let anonces: [[u8; 32]; 3] = [[0x31; 32], [0x32; 32], [0x33; 32]];
        let mut m1s = Vec::new();
        let mut m2s = Vec::new();
        for replay in [1u64, 2, 3] {
            m1s.push(
                m(1, replay)
                    .nonce(&anonces[(replay - 1) as usize])
                    .no_mic()
                    .ts(100.0 + replay as f64)
                    .build(),
            );
            m2s.push(m(2, replay).nonce(&SNONCE).ts(100.005 + replay as f64).build());
        }
        let mut frames = Vec::new();
        for index in 0..3 {
            frames.push(m1s[index].clone());
            frames.push(m2s[index].clone());
        }
        let handshake = hs(frames);
        let pairs = crackable_pairs(&handshake);
        assert_eq!(pairs.len(), 3);
        for replay in [1usize, 2, 3] {
            let anonce = anonces[replay - 1];
            let pair = pairs
                .iter()
                .find(|pair| pair.anonce_frame.nonce == anonce)
                .expect("pair for anonce");
            assert_eq!(
                handshake_messages(&handshake, pair),
                vec![m1s[replay - 1].clone(), m2s[replay - 1].clone()]
            );
        }
    }

    #[test]
    fn handshake_messages_excludes_next_association_m4() {
        let a_m1 = m(1, 1).nonce(&ANONCE).no_mic().ts(100.0).build();
        let a_m2 = m(2, 1).nonce(&SNONCE).ts(100.01).build();
        let a_m3 = m(3, 2).nonce(&ANONCE).ts(100.02).build();
        let b_m1 = m(1, 1).nonce(&[0x55; 32]).no_mic().ts(120.0).build();
        let b_m2 = m(2, 1).nonce(&[0x07; 32]).ts(120.01).build();
        let b_m3 = m(3, 2).nonce(&[0x55; 32]).ts(120.02).build();
        let b_m4 = m(4, 2).nonce(&ZERO_NONCE).ts(120.03).build();
        let handshake = hs(vec![
            a_m1.clone(),
            a_m2.clone(),
            a_m3.clone(),
            b_m1.clone(),
            b_m2.clone(),
            b_m3.clone(),
            b_m4.clone(),
        ]);
        let pairs = crackable_pairs(&handshake);
        let a_pair = pairs.iter().find(|pair| pair.anonce_frame.nonce == ANONCE).expect("A pair");
        let b_pair =
            pairs.iter().find(|pair| pair.anonce_frame.nonce == [0x55; 32]).expect("B pair");
        assert_eq!(handshake_messages(&handshake, a_pair), vec![a_m1, a_m2, a_m3]);
        assert_eq!(handshake_messages(&handshake, b_pair), vec![b_m1, b_m2, b_m3, b_m4]);
    }

    #[test]
    fn describe_flags() {
        let good = describe(&m(2, 5).nonce(&SNONCE).build());
        assert!(good.has_nonce && good.has_mic && good.eapol_complete && good.useful());
        let clipped = describe(&m(2, 5).nonce(&SNONCE).clipped().build());
        assert!(clipped.has_nonce && clipped.has_mic && !clipped.eapol_complete);
        assert!(!clipped.useful());
        let m1 = describe(&m(1, 5).nonce(&ANONCE).no_mic().build());
        // M1 needs no MIC.
        assert!(m1.has_nonce && !m1.has_mic && m1.useful());
    }

    // ----- AKM crackability gating (SAE / FT / SHA256-PMKID) -----------------

    #[test]
    fn sae_only_ap_suppresses_handshake() {
        // The user's Beryl AX: beacon offers SAE only -> every 4-way is
        // uncrackable, so no pair is emitted.
        let handshake = m1m2(&[8], None, false);
        assert_eq!(verdict(&handshake), CrackVerdict::Uncrackable);
        assert!(crackable_pairs(&handshake).is_empty());
    }

    #[test]
    fn sae_ext_key_only_ap_suppresses_handshake() {
        // WPA3-H2E uses SAE-EXT-KEY (24), still SAE-family -> uncrackable.
        assert!(crackable_pairs(&m1m2(&[24], None, false)).is_empty());
    }

    #[test]
    fn transition_ap_psk_client_is_crackable() {
        // Transition AP, but THIS client negotiated PSK (M2 RSN IE) -> crackable.
        let handshake = m1m2(&[2, 8], Some(2), false);
        assert_eq!(verdict(&handshake), CrackVerdict::Crackable);
        assert_eq!(crackable_pairs(&handshake).len(), 1);
    }

    #[test]
    fn transition_ap_sae_client_suppressed() {
        // Same transition AP, but this client chose SAE -> uncrackable.
        let handshake = m1m2(&[2, 8], Some(8), false);
        assert_eq!(verdict(&handshake), CrackVerdict::Uncrackable);
        assert!(crackable_pairs(&handshake).is_empty());
    }

    #[test]
    fn transition_ap_unknown_client_not_emitted() {
        // Transition AP with no M2 AKM yet: can't confirm which side -> withhold.
        let handshake = m1m2(&[2, 8], None, false);
        assert_eq!(verdict(&handshake), CrackVerdict::Unknown);
        assert!(crackable_pairs(&handshake).is_empty());
    }

    fn ft_m1m2(keyver: u16, identifiers: bool) -> EapolHandshake {
        let mut frame = m(2, 5).nonce(&SNONCE).akm(Some(4)).keyver(keyver);
        if identifiers {
            frame = frame.ft_identifiers();
        }
        let mut handshake = hs(vec![m(1, 5).nonce(&ANONCE).no_mic().build(), frame.build()]);
        handshake.akm_offered = vec![4];
        handshake
    }

    #[test]
    fn ft_psk_handshake_withheld_without_ft_identifiers() {
        // FT-PSK (4) cracks only as WPA*04, which needs MDID / R0KH-ID / R1KH-ID.
        let handshake = ft_m1m2(3, false);
        assert_eq!(verdict(&handshake), CrackVerdict::Crackable);
        assert!(crackable_pairs(&handshake).is_empty());
        assert_eq!(withheld_capture_label(&handshake), Some("FT"));
    }

    #[test]
    fn ft_psk_handshake_withheld_unless_m2_keyver_3() {
        let handshake = ft_m1m2(2, true);
        assert!(crackable_pairs(&handshake).is_empty());
        assert_eq!(withheld_capture_label(&handshake), Some("FT"));
    }

    #[test]
    fn ft_psk_handshake_withheld_on_m4_keystone() {
        let handshake = hs(vec![
            m(3, 6).nonce(&ANONCE).build(),
            m(4, 6).nonce(&SNONCE).akm(Some(4)).keyver(3).ft_identifiers().build(),
        ]);
        let mut handshake = handshake;
        handshake.akm_offered = vec![4];
        assert!(crackable_pairs(&handshake).is_empty());
        assert_eq!(withheld_capture_label(&handshake), Some("FT"));
    }

    #[test]
    fn ft_psk_handshake_emits_wpa04_with_ft_identifiers() {
        let handshake = ft_m1m2(3, true);
        let pairs = crackable_pairs(&handshake);
        assert_eq!(pairs.len(), 1);
        assert_eq!(withheld_capture_label(&handshake), None);
        let line = hc22000_line(b"FTNet", &handshake, &pairs[0]);
        let fields: Vec<&str> = line.split('*').collect();
        assert_eq!(fields[1], "04");
        assert_eq!(fields[8], "80");
        assert_eq!(&fields[9..], ["1234", &hex(b"r0kh.example.test"), "020000000001"]);
    }

    #[test]
    fn ft_psk_sha384_uncrackable_and_badged_ft() {
        // AKM 19 has a passphrase PMK, but -m 22000's FT path is SHA-256 only.
        // Not Enterprise.
        let handshake = m1m2(&[19], Some(19), false);
        assert_eq!(verdict(&handshake), CrackVerdict::Uncrackable);
        assert!(crackable_pairs(&handshake).is_empty());
        assert_eq!(label(&handshake), Some("FT"));
        assert_eq!(withheld_capture_label(&handshake), Some("FT"));
    }

    #[test]
    fn ft_psk_only_ap_suppressed_without_client_akm() {
        assert!(crackable_pairs(&m1m2(&[4, 19], None, false)).is_empty());
    }

    #[test]
    fn psk_sha384_uncrackable_and_badged() {
        let handshake = m1m2(&[20], Some(20), false);
        assert_eq!(verdict(&handshake), CrackVerdict::Uncrackable);
        assert!(crackable_pairs(&handshake).is_empty());
        assert_eq!(label(&handshake), Some("PSK-SHA384"));
        assert_eq!(withheld_capture_label(&handshake), Some("PSK-SHA384"));
    }

    #[test]
    fn psk_sha384_only_ap_unknown_client_badged() {
        let handshake = m1m2(&[20], None, false);
        assert_eq!(verdict(&handshake), CrackVerdict::Uncrackable);
        assert!(crackable_pairs(&handshake).is_empty());
        assert_eq!(withheld_capture_label(&handshake), Some("PSK-SHA384"));
    }

    #[test]
    fn wpa2_plus_ft_unknown_client_withheld() {
        // WPA2+FT AP (PSK + FT-PSK), client AKM unknown -> can't tell -> withhold.
        assert_eq!(verdict(&m1m2(&[2, 4], None, false)), CrackVerdict::Unknown);
    }

    #[test]
    fn no_sae_or_ft_offered_is_unchanged() {
        // Plain WPA2-PSK (no SAE/FT): behaves exactly as before: the gate only
        // ever removes SAE/FT false-positives, never plain-PSK captures.
        let handshake = m1m2(&[2], None, false);
        assert_eq!(verdict(&handshake), CrackVerdict::Crackable);
        assert_eq!(crackable_pairs(&handshake).len(), 1);
        // No AKM info at all (fixtures / pre-AKM captures): still crackable.
        assert_eq!(crackable_pairs(&m1m2(&[], None, false)).len(), 1);
    }

    #[test]
    fn mixed_akm_only_the_psk_instance_is_crackable() {
        // The EvilTwin bug: an SAE 4-way (akm 8) then a later PSK 4-way (akm 2)
        // pool into one handshake; only the PSK instance cracks, the SAE one
        // stays withheld + badged.
        let handshake = hs(vec![
            m(1, 5).nonce(&[0xaa; 32]).no_mic().ts(100.0).akm(Some(8)).build(),
            m(2, 5).nonce(&[0x11; 32]).ts(100.1).akm(Some(8)).build(),
            m(1, 9).nonce(&[0xbb; 32]).no_mic().ts(200.0).akm(Some(2)).build(),
            m(2, 9).nonce(&[0x22; 32]).ts(200.1).akm(Some(2)).build(),
        ]);
        let mut handshake = handshake;
        handshake.akm_offered = vec![2, 8]; // transition AP
        let pairs = crackable_pairs(&handshake);
        // The PSK keystone only.
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].mic_frame.akm, Some(2));
        // The SAE instance is still surfaced.
        assert_eq!(withheld_capture_label(&handshake), Some("SAE"));
    }

    // ----- EAP / Enterprise gating -------------------------------------------

    #[test]
    fn eap_only_ap_suppresses_handshake() {
        // Enterprise AP (EAP AKM): a full 4-way is captured but the PMK comes
        // from the 802.1X MSK, not a passphrase -> hashcat -m 22000 can't touch it.
        let handshake = m1m2(&[1], None, false);
        assert_eq!(verdict(&handshake), CrackVerdict::Uncrackable);
        assert!(crackable_pairs(&handshake).is_empty());
        assert_eq!(label(&handshake), Some("EAP/Enterprise"));
        assert_eq!(withheld_capture_label(&handshake), Some("EAP/Enterprise"));
    }

    #[test]
    fn eap_variants_all_suppressed() {
        // FT-EAP (3), EAP-SHA256 (5), EAP-Suite-B[-192] (11/12), FT-EAP-Suite-B-192 (13).
        for suite in [3u8, 5, 11, 12, 13] {
            assert!(crackable_pairs(&m1m2(&[suite], None, false)).is_empty(), "{suite}");
        }
    }

    #[test]
    fn transition_ap_eap_client_suppressed() {
        // WPA2-Enterprise/PSK transition, THIS client negotiated EAP -> withheld + badged.
        let handshake = m1m2(&[1, 2], Some(1), false);
        assert_eq!(verdict(&handshake), CrackVerdict::Uncrackable);
        assert_eq!(withheld_capture_label(&handshake), Some("EAP/Enterprise"));
    }

    #[test]
    fn transition_ap_psk_client_over_eap_is_crackable() {
        // Same transition AP, but this client negotiated PSK -> crackable, no EAP badge.
        let handshake = m1m2(&[1, 2], Some(2), false);
        assert_eq!(verdict(&handshake), CrackVerdict::Crackable);
        assert_eq!(crackable_pairs(&handshake).len(), 1);
        assert_eq!(withheld_capture_label(&handshake), None);
    }

    #[test]
    fn transition_ap_eap_unknown_client_not_badged_eap() {
        // EAP+PSK offered, client unknown: withhold (could be PSK), but don't
        // badge it EAP: we can't confirm which side.
        let handshake = m1m2(&[1, 2], None, false);
        assert_eq!(verdict(&handshake), CrackVerdict::Unknown);
        assert!(crackable_pairs(&handshake).is_empty());
        assert_eq!(withheld_capture_label(&handshake), None);
    }

    #[test]
    fn withheld_capture_label_needs_a_usable_pairing() {
        // withheld_capture_label fires only on a real captured 4-way, not a
        // stray M1, so the log line means "you got a handshake but it's
        // worthless", not noise.
        let mut m1_only = hs(vec![m(1, 5).nonce(&ANONCE).no_mic().build()]);
        m1_only.akm_offered = vec![1];
        // The AKM says EAP...
        assert_eq!(uncrackable_label(None, &m1_only), Some("EAP/Enterprise"));
        // ...but there is no usable pair.
        assert_eq!(withheld_capture_label(&m1_only), None);
    }

    #[test]
    fn withheld_capture_label_badges_sae_and_ft() {
        // SAE and FT are captured-but-uncrackable too, so they now badge; a
        // plain-PSK capture still isn't badged at all.
        assert_eq!(withheld_capture_label(&m1m2(&[8], None, false)), Some("SAE"));
        assert_eq!(withheld_capture_label(&m1m2(&[4], Some(4), false)), Some("FT"));
        assert_eq!(withheld_capture_label(&m1m2(&[2], None, false)), None);
    }

    #[test]
    fn handshake_uncrackable_label_needs_no_pair() {
        // Unlike withheld_capture_label, it reads the AKM off any frame, so an
        // incomplete SAE handshake (a lone M2) is still named; a crackable PSK
        // frame is not.
        let mut sae = hs(vec![m(2, 5).nonce(&SNONCE).akm(Some(8)).build()]);
        sae.akm_offered = vec![8];
        assert_eq!(withheld_capture_label(&sae), None);
        assert_eq!(handshake_uncrackable_label(&sae), Some("SAE"));
        assert_eq!(
            handshake_uncrackable_label(&hs(vec![m(2, 5).nonce(&SNONCE).akm(Some(2)).build()])),
            None
        );
    }

    // ----- OWE / Enhanced Open gating -----------------------------------------

    #[test]
    fn owe_only_ap_suppresses_handshake() {
        // OWE (Enhanced Open, AKM 18): a full 4-way is captured but the PMK is
        // ECDH-derived, not a passphrase; badged 'OWE'.
        let handshake = m1m2(&[18], None, false);
        assert_eq!(verdict(&handshake), CrackVerdict::Uncrackable);
        assert!(crackable_pairs(&handshake).is_empty());
        assert_eq!(label(&handshake), Some("OWE"));
        assert_eq!(withheld_capture_label(&handshake), Some("OWE"));
    }

    #[test]
    fn owe_client_akm_suppressed_and_badged() {
        // Client's negotiated AKM = OWE -> withheld + badged, authoritative even
        // with no beacon AKM list parsed yet.
        let handshake = m1m2(&[], Some(18), false);
        assert_eq!(verdict(&handshake), CrackVerdict::Uncrackable);
        assert_eq!(withheld_capture_label(&handshake), Some("OWE"));
    }

    #[test]
    fn owe_label_not_confused_with_sae() {
        // An OWE-only AP must badge 'OWE', never fall through to the 'SAE' default.
        assert_eq!(label(&m1m2(&[18], None, false)), Some("OWE"));
        assert_eq!(withheld_capture_label(&m1m2(&[18], None, false)), Some("OWE"));
    }

    #[test]
    fn owe_needs_a_usable_pairing() {
        // Like EAP: the OWE badge fires only on a real captured 4-way, not a stray M1.
        let mut m1_only = hs(vec![m(1, 5).nonce(&ANONCE).no_mic().build()]);
        m1_only.akm_offered = vec![18];
        assert_eq!(uncrackable_label(None, &m1_only), Some("OWE"));
        assert_eq!(withheld_capture_label(&m1_only), None);
    }

    // ----- PMKID (WPA*01) gating ----------------------------------------------

    #[test]
    fn pmkid_plain_psk_crackable() {
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[2], Some(2), None, false)), Some(2));
        // Unknown client, PSK-only AP.
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[2], None, None, false)), Some(2));
    }

    #[test]
    fn pmkid_sha256_client_crackable() {
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[2, 6], Some(6), None, false)), Some(6));
    }

    #[test]
    fn pmkid_sha256_only_ap_crackable() {
        // SHA256-PSK offered with no plain PSK -> the PMKID can only be HMAC-SHA256.
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[6], None, None, false)), Some(6));
    }

    #[test]
    fn pmkid_unknown_client_assumes_sha1() {
        // Asymmetry vs SAE: AKM 6 is rare, so a PMKID of unknown AKM on a
        // PSK+PSK256 AP is assumed to be the common SHA1 one (emit).
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[2, 6], None, None, false)), Some(2));
    }

    #[test]
    fn pmkid_unknown_client_takes_m1_key_descriptor_version() {
        // hcxpcapngtool's rule: a PMKID from a keyver-3 M1 is HMAC-SHA256, from
        // keyver 2 HMAC-SHA1.
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[2, 6], None, Some(3), false)), Some(6));
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[2, 6], None, Some(2), false)), Some(2));
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[], None, Some(3), false)), Some(6));
    }

    #[test]
    fn pmkid_m1_key_descriptor_version_never_overrides_the_withhold() {
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[1], None, Some(2), false)), None);
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[2, 8], None, Some(2), false)), None);
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[4, 6], None, Some(3), false)), None);
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[2, 6], Some(8), Some(3), false)), None);
    }

    #[test]
    fn pmkid_sae_or_ft_unknown_withheld() {
        // SAE/FT in the mix with unknown client -> strict withhold (could be the
        // uncrackable one).
        assert!(!pmkid_crackable(&hs_pmkid(&[2, 8], None, None, false))); // PSK + SAE
        assert!(!pmkid_crackable(&hs_pmkid(&[2, 4], None, None, false))); // PSK + FT-PSK
    }

    #[test]
    fn ft_pmkid_needs_ft_identifiers_from_an_m2() {
        let mut handshake = hs_pmkid(&[4], Some(4), None, false);
        assert_eq!(crackable_pmkid_akm(&handshake), None);
        handshake
            .messages
            .push(m(2, 5).nonce(&SNONCE).akm(Some(4)).keyver(3).ft_identifiers().build());
        assert_eq!(crackable_pmkid_akm(&handshake), Some(4));
    }

    #[test]
    fn ft_psk_sha384_pmkid_suppressed() {
        let mut handshake = hs_pmkid(&[19], Some(19), None, false);
        handshake
            .messages
            .push(m(2, 5).nonce(&SNONCE).akm(Some(19)).keyver(3).ft_identifiers().build());
        assert!(!pmkid_crackable(&handshake));
    }

    #[test]
    fn akm6_eapol_and_pmkid_both_crackable() {
        assert_eq!(crackable_pairs(&m1m2(&[6], Some(6), false)).len(), 1);
        assert!(pmkid_crackable(&hs_pmkid(&[6], Some(6), None, false)));
    }

    #[test]
    fn hc22000_line_shape() {
        let handshake =
            hs(vec![m(1, 5).nonce(&ANONCE).no_mic().build(), m(2, 5).nonce(&SNONCE).build()]);
        let pairs = crackable_pairs(&handshake);
        let line = hc22000_line(b"TestNet", &handshake, &pairs[0]);
        let parts: Vec<&str> = line.split('*').collect();
        assert_eq!(parts[0], "WPA");
        assert_eq!(parts[1], "02");
        assert_eq!(parts[2], "11".repeat(16)); // MIC (from M2)
        assert_eq!(parts[3], "aabbccddeeff"); // AP MAC
        assert_eq!(parts[6], hex(&ANONCE)); // ANonce
        assert_eq!(parts[8], "80"); // M1+M2 (0x00) | NC bit (0x80)
    }

    #[test]
    fn reserved_akm_is_not_crackable_and_never_misnamed_sae() {
        // The hashline-binding half (hc.eapol_hashlines) lives in wifit3-crypto.
        let handshake = m1m2(&[42], Some(42), false);
        assert_eq!(verdict(&handshake), CrackVerdict::Uncrackable);
        assert!(crackable_pairs(&handshake).is_empty());
        assert!(!handshake.is_complete());
        assert_eq!(label(&handshake), Some("Unsupported AKM"));
        assert_eq!(withheld_capture_label(&handshake), Some("Unsupported AKM"));
    }

    #[test]
    fn reserved_akm_unknown_selection_offer_is_withheld() {
        assert_eq!(verdict(&m1m2(&[42], None, false)), CrackVerdict::Uncrackable);
        assert!(crackable_pairs(&m1m2(&[42], None, false)).is_empty());
        assert_eq!(verdict(&m1m2(&[2, 42], None, false)), CrackVerdict::Unknown);
        assert!(crackable_pairs(&m1m2(&[2, 42], None, false)).is_empty());
    }

    #[test]
    fn vendor_akm_only_is_not_legacy_psk_fallback() {
        let handshake = m1m2(&[], None, true);
        assert_eq!(verdict(&handshake), CrackVerdict::Uncrackable);
        assert!(crackable_pairs(&handshake).is_empty());
        assert_eq!(withheld_capture_label(&handshake), Some("Unsupported AKM"));
    }

    #[test]
    fn vendor_akm_mixed_with_psk_needs_a_proven_selection() {
        assert_eq!(verdict(&m1m2(&[2], None, true)), CrackVerdict::Unknown);
        assert!(crackable_pairs(&m1m2(&[2], None, true)).is_empty());
        assert_eq!(crackable_pairs(&m1m2(&[2], Some(2), true)).len(), 1);
    }

    #[test]
    fn vendor_akm_pmkid_fallback_is_withheld() {
        // The hc.pmkid_hashline half lives in wifit3-crypto.
        let cases: [&[u8]; 2] = [&[], &[2]];
        for offered in cases {
            let handshake = hs_pmkid(offered, None, Some(2), true);
            assert_eq!(crackable_pmkid_akm(&handshake), None);
        }
    }

    #[test]
    fn mixed_eap_psk_crackable_only_with_a_proven_psk_selection() {
        assert_eq!(crackable_pairs(&m1m2(&[1, 2], Some(2), false)).len(), 1);
        assert!(crackable_pairs(&m1m2(&[1, 2], None, false)).is_empty());
    }

    #[test]
    fn pmkid_mixed_enterprise_psk_offer_withheld_without_selection() {
        // The hc.pmkid_hashline half lives in wifit3-crypto.
        let handshake = hs_pmkid(&[1, 2], None, Some(2), false);
        assert_eq!(crackable_pmkid_akm(&handshake), None);
        assert!(!pmkid_crackable(&handshake));
        let cases: [&[u8]; 4] = [&[2, 42], &[42], &[2, 8], &[2, 4]];
        for offered in cases {
            assert_eq!(
                crackable_pmkid_akm(&hs_pmkid(offered, None, Some(2), false)),
                None,
                "{offered:?}"
            );
        }
    }

    #[test]
    fn pmkid_mixed_offer_crackable_with_a_proven_psk_selection() {
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[1, 2], Some(2), None, false)), Some(2));
    }

    #[test]
    fn pmkid_legacy_fallback_with_no_akm_evidence_is_preserved() {
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[], None, None, false)), Some(2));
        assert_eq!(crackable_pmkid_akm(&hs_pmkid(&[], None, Some(3), false)), Some(6));
    }

    #[test]
    fn rsn_ie_without_a_standard_akm_is_withheld() {
        let mut eapol = m1m2(&[], None, false);
        eapol.rsn_ie_seen = true;
        assert_eq!(verdict(&eapol), CrackVerdict::Uncrackable);
        assert!(crackable_pairs(&eapol).is_empty());
        let mut pmkid = hs_pmkid(&[], None, Some(2), false);
        pmkid.rsn_ie_seen = true;
        assert_eq!(crackable_pmkid_akm(&pmkid), None);
    }
}
