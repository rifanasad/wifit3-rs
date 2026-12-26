//! AP-side 802.11 frame builders for the FakeAP responder (`dot11.ap`).

use wifit3_types::dot11::CIPHER_CCMP;

use crate::auth_assoc::{CAP_ESS, CAP_PRIVACY, CAP_SHORT_PREAMBLE, CAP_SHORT_SLOT};
use crate::chan::{channel_operating_class, is_dfs_channel};
use crate::eapol::{data_header, eapol_key, LLC_SNAP_EAPOL};
use crate::error::{ProtocolError, Result};
use crate::ie::{
    country_ie, csa_ie, ds_param_ie, ecsa_ie, ext_rates_ie, ht_operation_ie, iter_information_elements,
    rates_ie, rsn_ie, secondary_channel_offset_ie, ssid_ie, AP_HT_CAP_IE, COUNTRY_STRING_LEN,
    ELEMID_COUNTRY, ERP_IE, TIM_IE, WMM_PARAMETER_IE,
};
use crate::mac::{mac_header, BROADCAST_MAC};
use crate::rsn::parse_rsn_element;

const BEACON_HEAD: usize = 36;
const ELEMID_SSID: u8 = 0x00;
const ELEMID_RSN: u8 = 0x30;
const AID_FIELD_BITS: u16 = 0xC000;
const M1_KEY_INFO: u16 = 0x008A;
const CCMP_KEY_LEN: u16 = 16;
const CAP_SPECTRUM_MANAGEMENT: u16 = 0x0100;
const BEACON_INTERVAL_TU: u16 = 100;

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
pub fn assoc_resp(
    bss: &BssConfig,
    client: &[u8],
    aid: u16,
    status: u16,
    reassoc: bool,
) -> Vec<u8> {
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
