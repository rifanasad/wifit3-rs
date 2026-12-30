//! AP-side 802.11 frame builders for the FakeAP responder (`dot11.ap`).

use std::collections::BTreeMap;

use wifit3_types::dot11::{AKM_PSK, CIPHER_CCMP};

use crate::auth_assoc::{CAP_ESS, CAP_PRIVACY, CAP_SHORT_PREAMBLE, CAP_SHORT_SLOT};
use crate::chan::{channel_operating_class, is_dfs_channel, same_band};
use crate::eapol::{LLC_SNAP_EAPOL, data_header, eapol_key};
use crate::error::{ProtocolError, Result};
use crate::ie::{
    AP_HT_CAP_IE, COUNTRY_STRING_LEN, ELEMID_COUNTRY, ERP_IE, SAE_H2E_ONLY, TIM_IE,
    WMM_PARAMETER_IE, country_ie, csa_ie, ds_param_ie, ecsa_ie, ext_rates_ie, force_psk_akm,
    generic_rsn_ie, ht_operation_ie, iter_information_elements, rates_ie, rsn_ie,
    secondary_channel_offset_ie, ssid_ie,
};
use crate::mac::{BROADCAST_MAC, mac_header};
use crate::rsn::parse_rsn_element;

const BEACON_HEAD: usize = 36;
const ELEMID_SSID: u8 = 0x00;
const ELEMID_RSN: u8 = 0x30;
const AID_FIELD_BITS: u16 = 0xC000;
const M1_KEY_INFO: u16 = 0x008A;
const CCMP_KEY_LEN: u16 = 16;
const CAP_SPECTRUM_MANAGEMENT: u16 = 0x0100;
const BEACON_INTERVAL_TU: u16 = 100;
const CAP_ESS_PRIVACY: u16 = 0x0011;
const CAPABILITY_OFFSET: usize = 34;
const ELEMID_SUPP_RATES: u8 = 0x01;
const ELEMID_EXT_RATES: u8 = 0x32;
const ELEMID_DS: u8 = 0x03;
const ELEMID_HT_CAP: u8 = 0x2D;
const ELEMID_HT_OP: u8 = 0x3D;
const ELEMID_VHT_OP: u8 = 0xC0;
const ELEMID_RSNXE: u8 = 0xF4;
const ELEMID_EXT: u8 = 0xFF;
const ELEMID_VENDOR: u8 = 0xDD;
const ELEMID_RM_ENABLED_CAP: u8 = 0x46;
const ELEMID_VHT_CAP: u8 = 0xBF;
const ELEMID_EXT_CAP: u8 = 0x7F;
const WMM_OUI_TYPE: [u8; 4] = [0x00, 0x50, 0xF2, 0x02];
const HT_CAP_40MHZ: u8 = 0x02;
const EXTID_HE_CAP: u8 = 35;
const EXTID_HE_OP: u8 = 36;
const EXTID_BSS_COLOR_CCA: u8 = 42;
const EXTID_SPATIAL_REUSE: u8 = 39;
const EXTID_MU_EDCA: u8 = 38;
const EXTID_EHT_CAP: u8 = 108;
const EXTID_EHT_OP: u8 = 106;
const ASSOC_RESP_ELEMENTS: [(u8, Option<u8>); 15] = [
    (ELEMID_SUPP_RATES, None),
    (ELEMID_EXT_RATES, None),
    (ELEMID_RM_ENABLED_CAP, None),
    (ELEMID_HT_CAP, None),
    (ELEMID_HT_OP, None),
    (ELEMID_VHT_CAP, None),
    (ELEMID_VHT_OP, None),
    (ELEMID_EXT, Some(EXTID_HE_CAP)),
    (ELEMID_EXT, Some(EXTID_HE_OP)),
    (ELEMID_EXT, Some(EXTID_BSS_COLOR_CCA)),
    (ELEMID_EXT, Some(EXTID_SPATIAL_REUSE)),
    (ELEMID_EXT, Some(EXTID_MU_EDCA)),
    (ELEMID_EXT_CAP, None),
    (ELEMID_EXT, Some(EXTID_EHT_CAP)),
    (ELEMID_EXT, Some(EXTID_EHT_OP)),
];

/// Network security advertised by a [`BssConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encryption {
    Open,
    Wpa2Psk,
}

impl Encryption {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Wpa2Psk => "wpa2-psk",
        }
    }
}

impl std::fmt::Display for Encryption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The BSS a beacon or probe response advertises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BssConfig {
    pub bssid: Vec<u8>,
    pub ssid: Vec<u8>,
    pub channel: i32,
    pub encryption: Encryption,
    pub group_cipher: u8,
    pub country_string: Vec<u8>,
}

impl BssConfig {
    pub fn new(bssid: &[u8], ssid: &[u8], channel: i32, encryption: Encryption) -> Self {
        Self {
            bssid: bssid.to_vec(),
            ssid: ssid.to_vec(),
            channel,
            encryption,
            group_cipher: CIPHER_CCMP,
            country_string: Vec::new(),
        }
    }

    pub fn with_group_cipher(mut self, group_cipher: u8) -> Self {
        self.group_cipher = group_cipher;
        self
    }

    pub fn with_country_string(mut self, country_string: &[u8]) -> Self {
        self.country_string = country_string.to_vec();
        self
    }
}

/// Channel switch announced in a beacon's CSA/ECSA elements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelSwitch {
    pub new_channel: i32,
    pub count: u8,
}

impl ChannelSwitch {
    pub const fn new(new_channel: i32, count: u8) -> Self {
        Self { new_channel, count }
    }
}

fn capability(bss: &BssConfig) -> u16 {
    let mut capability = CAP_ESS;
    if bss.encryption != Encryption::Open {
        capability |= CAP_PRIVACY;
    }
    if bss.channel <= 14 {
        capability |= CAP_SHORT_PREAMBLE | CAP_SHORT_SLOT;
    }
    if is_dfs_channel(bss.channel) {
        capability |= CAP_SPECTRUM_MANAGEMENT;
    }
    capability
}

fn fixed_fields(bss: &BssConfig, tsf: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&tsf.to_le_bytes());
    out.extend_from_slice(&BEACON_INTERVAL_TU.to_le_bytes());
    out.extend_from_slice(&capability(bss).to_le_bytes());
    out
}

fn elements(bss: &BssConfig, tim: bool, switch: Option<(ChannelSwitch, u8)>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&ssid_ie(&bss.ssid));
    out.extend_from_slice(&rates_ie(bss.channel));
    if bss.channel <= 14 {
        out.extend_from_slice(&ds_param_ie(bss.channel));
    }
    if tim {
        out.extend_from_slice(&TIM_IE);
    }
    if !bss.country_string.is_empty() {
        out.extend_from_slice(&country_ie(&bss.country_string, bss.channel));
    }
    if let Some((switch, _)) = switch {
        out.extend_from_slice(&csa_ie(switch.new_channel, switch.count));
    }
    if bss.channel <= 14 {
        out.extend_from_slice(&ERP_IE);
    }
    out.extend_from_slice(&ext_rates_ie(bss.channel));
    if bss.encryption == Encryption::Wpa2Psk {
        out.extend_from_slice(&rsn_ie(bss.group_cipher));
    }
    out.extend_from_slice(&AP_HT_CAP_IE);
    out.extend_from_slice(&ht_operation_ie(bss.channel));
    if let Some((switch, operating_class)) = switch {
        out.extend_from_slice(&ecsa_ie(switch.new_channel, operating_class, switch.count));
        out.extend_from_slice(&secondary_channel_offset_ie(0));
    }
    out.extend_from_slice(&WMM_PARAMETER_IE);
    out
}

/// Beacon for `bss` with timestamp `tsf` (µs).
pub fn build_beacon(bss: &BssConfig, tsf: u64, switch: Option<ChannelSwitch>) -> Result<Vec<u8>> {
    let resolved = match switch {
        Some(switch) => Some((switch, channel_operating_class(switch.new_channel)?)),
        None => None,
    };
    let mut out = mac_header([0x80, 0x00], &BROADCAST_MAC, &bss.bssid, &bss.bssid, [0, 0]);
    out.extend_from_slice(&fixed_fields(bss, tsf));
    out.extend_from_slice(&elements(bss, true, resolved));
    Ok(out)
}

/// Probe response to `client`: the beacon's fields and elements, minus TIM.
pub fn build_probe_response(bss: &BssConfig, client: &[u8], tsf: u64) -> Vec<u8> {
    let mut out = mac_header([0x50, 0x00], client, &bss.bssid, &bss.bssid, [0, 0]);
    out.extend_from_slice(&fixed_fields(bss, tsf));
    out.extend_from_slice(&elements(bss, false, None));
    out
}

fn resp_header(fc: [u8; 2], bssid: &[u8], client: &[u8]) -> Vec<u8> {
    mac_header(fc, client, bssid, bssid, [0, 0])
}

/// Authentication response: `algorithm`, sequence 2, `status`.
pub fn auth_resp(bssid: &[u8], client: &[u8], algorithm: u16, status: u16) -> Vec<u8> {
    let mut out = resp_header([0xb0, 0x00], bssid, client);
    out.extend_from_slice(&algorithm.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&status.to_le_bytes());
    out
}

/// (Re)Association Response with capability, status, AID and the beacon's elements.
pub fn assoc_resp(bss: &BssConfig, client: &[u8], aid: u16, status: u16, reassoc: bool) -> Vec<u8> {
    let fc = if reassoc { [0x30, 0x00] } else { [0x10, 0x00] };
    let mut out = resp_header(fc, &bss.bssid, client);
    out.extend_from_slice(&capability(bss).to_le_bytes());
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&(aid | AID_FIELD_BITS).to_le_bytes());
    out.extend_from_slice(&rates_ie(bss.channel));
    out.extend_from_slice(&ext_rates_ie(bss.channel));
    out.extend_from_slice(&AP_HT_CAP_IE);
    out.extend_from_slice(&ht_operation_ie(bss.channel));
    out.extend_from_slice(&WMM_PARAMETER_IE);
    out
}

/// (Re)Association Response copying the twin beacon's capability and elements
/// in hostapd's `send_assoc_resp` order (the baseline's `assoc_resp` with
/// `twin_beacon`), with band-aware rates for `channel` when the beacon has none.
pub fn assoc_resp_with_beacon(
    bssid: &[u8],
    client: &[u8],
    aid: u16,
    channel: i32,
    status: u16,
    reassoc: bool,
    twin_beacon: &[u8],
) -> Vec<u8> {
    let mut capability_bits = CAP_ESS_PRIVACY;
    if twin_beacon.len() >= BEACON_HEAD {
        let offset = CAPABILITY_OFFSET;
        capability_bits |= u16::from_le_bytes([twin_beacon[offset], twin_beacon[offset + 1]]);
    }
    let fc = if reassoc { [0x30, 0x00] } else { [0x10, 0x00] };
    let mut out = resp_header(fc, bssid, client);
    out.extend_from_slice(&capability_bits.to_le_bytes());
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&(aid | AID_FIELD_BITS).to_le_bytes());
    out.extend_from_slice(&assoc_resp_elements(twin_beacon, channel));
    out
}

fn assoc_resp_elements(twin_beacon: &[u8], channel: i32) -> Vec<u8> {
    let mut found: BTreeMap<(u8, Option<u8>), Vec<u8>> = BTreeMap::new();
    let mut wmm: Vec<u8> = Vec::new();
    for (tag_id, body, elem) in iter_information_elements(twin_beacon, BEACON_HEAD) {
        if tag_id == ELEMID_VENDOR && body.len() >= 4 && body[..4] == WMM_OUI_TYPE {
            wmm = elem.to_vec();
        } else if tag_id == ELEMID_EXT && !body.is_empty() {
            found.insert((tag_id, Some(body[0])), elem.to_vec());
        } else {
            found.insert((tag_id, None), elem.to_vec());
        }
    }
    if !found.contains_key(&(ELEMID_SUPP_RATES, None))
        && !found.contains_key(&(ELEMID_EXT_RATES, None))
    {
        found.insert((ELEMID_SUPP_RATES, None), rates_ie(channel));
        found.insert((ELEMID_EXT_RATES, None), ext_rates_ie(channel));
    }
    let mut out = Vec::new();
    for key in ASSOC_RESP_ELEMENTS {
        if let Some(elem) = found.get(&key) {
            out.extend_from_slice(elem);
        }
    }
    out.extend_from_slice(&wmm);
    out
}

fn beacon_channel(tags: &[u8]) -> Option<u8> {
    let mut ht_op_primary = None;
    for (tag_id, body, _elem) in iter_information_elements(tags, 0) {
        if tag_id == ELEMID_DS && !body.is_empty() {
            return Some(body[0]);
        }
        if tag_id == ELEMID_HT_OP && !body.is_empty() && ht_op_primary.is_none() {
            ht_op_primary = Some(body[0]);
        }
    }
    ht_op_primary
}

fn ht_cap_to_20mhz(elem: &[u8]) -> Vec<u8> {
    if elem.len() < 3 {
        return elem.to_vec();
    }
    let mut out = elem.to_vec();
    out[2] &= !HT_CAP_40MHZ;
    out
}

fn ht_op_to_channel(elem: &[u8], channel: i32) -> Vec<u8> {
    let mut out = elem.to_vec();
    if out.len() >= 4 {
        out[2] = channel as u8;
        out[3] &= !0x07;
    }
    out
}

fn vht_op_to_20mhz(elem: &[u8]) -> Vec<u8> {
    let mut out = elem.to_vec();
    if out.len() >= 5 {
        out[2] = 0;
        out[3] = 0;
        out[4] = 0;
    }
    out
}

fn without_sae_h2e_selector(elem: &[u8]) -> Vec<u8> {
    if elem.len() < 2 {
        return Vec::new();
    }
    let rates: Vec<u8> = elem[2..].iter().copied().filter(|&rate| rate != SAE_H2E_ONLY).collect();
    if rates.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(2 + rates.len());
    out.push(elem[0]);
    out.push(rates.len() as u8);
    out.extend_from_slice(&rates);
    out
}

/// The target's beacon rewritten to a 20 MHz WPA2-PSK twin on `decoy_channel`.
/// `bssid` rewrites Addr2/Addr3. Rates are the target's, or generic ones for
/// `decoy_channel` when it is on the other band.
pub fn beacon_clone(
    real_beacon: &[u8],
    decoy_channel: i32,
    bssid: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if real_beacon.len() < BEACON_HEAD {
        return Err(ProtocolError::BeaconTooShortToRewrite(real_beacon.len()));
    }
    let mut out = real_beacon[..BEACON_HEAD].to_vec();
    out[22..24].fill(0);
    if let Some(bssid) = bssid {
        if bssid.len() >= 6 {
            out[10..16].copy_from_slice(&bssid[..6]);
            out[16..22].copy_from_slice(&bssid[..6]);
        }
    }
    let tags = &real_beacon[BEACON_HEAD..];
    let real_channel = beacon_channel(tags);
    let cross_band =
        real_channel.is_some_and(|channel| !same_band(i32::from(channel), decoy_channel));
    let has_ext_rates =
        iter_information_elements(tags, 0).iter().any(|(tag_id, _, _)| *tag_id == ELEMID_EXT_RATES);
    for (tag_id, _body, elem) in iter_information_elements(tags, 0) {
        if tag_id == ELEMID_SUPP_RATES && cross_band {
            out.extend_from_slice(&rates_ie(decoy_channel));
            if !has_ext_rates {
                out.extend_from_slice(&ext_rates_ie(decoy_channel));
            }
        } else if tag_id == ELEMID_EXT_RATES && cross_band {
            out.extend_from_slice(&ext_rates_ie(decoy_channel));
        } else if tag_id == ELEMID_SUPP_RATES || tag_id == ELEMID_EXT_RATES {
            out.extend_from_slice(&without_sae_h2e_selector(elem));
        } else if tag_id == ELEMID_HT_CAP {
            out.extend_from_slice(&ht_cap_to_20mhz(elem));
        } else if tag_id == ELEMID_RSN {
            let rsn = force_psk_akm(elem, AKM_PSK, false).unwrap_or_else(generic_rsn_ie);
            out.extend_from_slice(&rsn);
        } else if tag_id == ELEMID_DS {
            out.extend_from_slice(&ds_param_ie(decoy_channel));
        } else if tag_id == ELEMID_HT_OP {
            out.extend_from_slice(&ht_op_to_channel(elem, decoy_channel));
        } else if tag_id == ELEMID_VHT_OP {
            out.extend_from_slice(&vht_op_to_20mhz(elem));
        } else if tag_id != ELEMID_RSNXE {
            out.extend_from_slice(elem);
        }
    }
    Ok(out)
}

/// 4-way message 1 (AP to client): our ANonce, no MIC.
pub fn eapol_m1(bssid: &[u8], client: &[u8], anonce: &[u8], replay: u64) -> Result<Vec<u8>> {
    let payload = eapol_key(M1_KEY_INFO, CCMP_KEY_LEN, replay, anonce, b"", &[0u8; 16])?;
    let mut out = data_header(false, bssid, client);
    out.extend_from_slice(&LLC_SNAP_EAPOL);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// The BSS that `frame` advertises, but on `channel` under `encryption`.
pub fn parse_bss_config(
    frame: &[u8],
    channel: i32,
    bssid: Option<&[u8]>,
    encryption: Encryption,
    ssid: Option<&[u8]>,
) -> Result<BssConfig> {
    if frame.len() < BEACON_HEAD {
        return Err(ProtocolError::FrameTooShortToParse(frame.len()));
    }
    let mut target_ssid = Vec::new();
    let mut group_cipher = CIPHER_CCMP;
    let mut country_string = Vec::new();
    for (tag_id, body, _raw) in iter_information_elements(frame, BEACON_HEAD) {
        match tag_id {
            ELEMID_SSID => target_ssid = body.to_vec(),
            ELEMID_COUNTRY if body.len() >= COUNTRY_STRING_LEN => {
                country_string = body[..COUNTRY_STRING_LEN].to_vec();
            }
            ELEMID_RSN => {
                if let Some(cipher) = parse_rsn_element(body).and_then(|rsn| rsn.group_cipher_suite)
                {
                    group_cipher = cipher;
                }
            }
            _ => {}
        }
    }
    let bssid = match bssid {
        Some(value) => value.to_vec(),
        None => frame[16..22].to_vec(),
    };
    let ssid = match ssid {
        Some(value) => value.to_vec(),
        None => target_ssid,
    };
    Ok(BssConfig { bssid, ssid, channel, encryption, group_cipher, country_string })
}
