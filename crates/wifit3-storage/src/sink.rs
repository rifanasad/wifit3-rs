//! Synchronous offline slice of the session-wide 802.11 picture
//! (`wlan/sink.py`).
//!
//! `OfflineSink` folds parsed RX frames into the AP/client registry without
//! hardware or event-loop state: signal smoothing, AP refresh/decloak, sibling
//! links, handshake/PMKID tracking, WPS M1 identity, SAE commits, WEP IV
//! tallying and own-MAC bookkeeping. Live-only pieces (packet dashboard,
//! async waiters, TX/injection helpers, delayed own-MAC release and the
//! WEP ARP/ChopChop rings) are intentionally left for `wifit3-wireless`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use wifit3_protocol::mac::mac_to_str;
use wifit3_protocol::packet::{Packet, PacketBody, is_group_mac};
use wifit3_protocol::sae::parse_sae_commit;
use wifit3_protocol::wsc::{WPS_M1, WpsElement, apply_wsc_identity, parse_rx_frame};
use wifit3_types::dot11::{AKM_FT_PSK, AKM_PSK, AKM_PSK_SHA256, SaePwe};
use wifit3_types::models::{
    AccessPoint, ClientStation, EapolHandshake, HandshakeMessage, IdSource, IdentityAttrs, WepStats,
};
use wifit3_types::newtypes::{Bssid, Channel, MacAddress, SsidBytes};
use wifit3_types::text::displayable_ssid;

const KEY_DESCRIPTOR_VERSION_MASK: u16 = 0x0007;
const EAPOL_KEY_DESCRIPTOR_TYPE_OFFSET: usize = 4;
const EAPOL_KEY_DESCRIPTOR_TYPE_RSN: u8 = 2;
const KEY_INFO_PAIRWISE: u16 = 0x0008;
const KEY_INFO_ACK: u16 = 0x0080;
const KEY_INFO_MIC: u16 = 0x0100;

fn epoch_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

/// Process-relative monotonic seconds (first call reads 0.0). The baseline uses
/// `time.monotonic()` (an absolute boot reference); only differences of this
/// clock are ever compared (`last_beacon_time` ages a beacon), so the offset
/// is behaviourally irrelevant.
fn monotonic_now() -> f64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_secs_f64()
}

fn enc_rank(label: &str) -> u8 {
    match label {
        "OPEN" => 0,
        "WEP" => 1,
        _ => 2,
    }
}

fn smooth(history_map: &mut BTreeMap<String, VecDeque<i32>>, card_id: &str, rssi: i32) -> i32 {
    let history = history_map.entry(card_id.to_string()).or_default();
    if rssi > -100 || history.is_empty() {
        if history.len() >= OfflineSink::SIGNAL_WINDOW_SIZE {
            history.pop_front();
        }
        history.push_back(rssi);
    }
    if history.is_empty() {
        return -100;
    }
    let total: i64 = history.iter().map(|value| i64::from(*value)).sum();
    let average = total as f64 / history.len() as f64;
    average.round_ties_even() as i32
}

fn record_ap_signal(ap: &mut AccessPoint, card_id: &str, rssi: i32) {
    let smoothed = smooth(&mut ap.signal_history, card_id, rssi);
    ap.signal_by_card.insert(card_id.to_string(), smoothed);
}

fn record_client_signal(client: &mut ClientStation, card_id: &str, rssi: i32) {
    let smoothed = smooth(&mut client.signal_history, card_id, rssi);
    client.signal_by_card.insert(card_id.to_string(), smoothed);
}

fn decloak_ap(
    ap: &mut AccessPoint,
    ssid: Option<&str>,
    method: &str,
    ssid_bytes: Option<&[u8]>,
    reveal_frame: Option<&[u8]>,
) {
    let Some(ssid) = ssid.filter(|value| !value.is_empty()) else {
        return;
    };
    if ap.is_hidden() {
        ap.decloak_method = Some(method.to_string());
    }
    let bytes = match ssid_bytes {
        Some(value) => value,
        None => ssid.as_bytes(),
    };
    ap.ssid = Some(ssid.to_string());
    let changed = ap.ssid_bytes.as_ref().map(SsidBytes::as_bytes) != Some(bytes);
    if changed {
        ap.ssid_bytes = Some(SsidBytes::new(bytes));
        ap.ssid_displayable = Some(displayable_ssid(bytes));
        ap.decloak_reveal_frame = reveal_frame.map(<[u8]>::to_vec);
    }
}

fn apply_wps_fields(ap: &mut AccessPoint, wps: &WpsElement) {
    ap.wps = true;
    ap.wps_locked = wps.locked;
    ap.wps_version = wps.version.clone();
    ap.wps_config_methods = wps.config_methods;
    ap.wps_device_password_id = wps.device_password_id;
    ap.wps_selected_registrar = wps.selected_registrar;
    ap.identity.update(
        IdSource::WscBeacon,
        &IdentityAttrs {
            manufacturer: wps.manufacturer.clone(),
            model_name: wps.model_name.clone(),
            model_number: wps.model_number.clone(),
            device_name: wps.device_name.clone(),
            serial_number: None,
            device_type: wps.device_type.clone(),
        },
    );
}

/// The `ap.sae_commits` registry key for a commit scalar (the baseline's
/// `f"{scalar:064x}"`): 64-digit zero-padded lowercase hex.
pub fn sae_scalar_key(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    let trimmed = hex.trim_start_matches('0');
    let digits = if trimmed.is_empty() { "0" } else { trimmed };
    if digits.len() >= 64 { digits.to_string() } else { format!("{digits:0>64}") }
}

fn pairwise_key_frame(pkt: &Packet, key_info_flags: u16) -> bool {
    let Some(eapol) = pkt.eapol() else {
        return false;
    };
    let Some(key_info) = eapol.key_info else {
        return false;
    };
    eapol.payload.len() > EAPOL_KEY_DESCRIPTOR_TYPE_OFFSET
        && eapol.payload[EAPOL_KEY_DESCRIPTOR_TYPE_OFFSET] == EAPOL_KEY_DESCRIPTOR_TYPE_RSN
        && (key_info & !KEY_DESCRIPTOR_VERSION_MASK) == (KEY_INFO_PAIRWISE | key_info_flags)
        && eapol.nonce.as_deref().is_some_and(|nonce| nonce.iter().any(|byte| *byte != 0))
        && eapol.mic.as_deref().is_some_and(|mic| {
            mic.iter().any(|byte| *byte != 0) == (key_info_flags & KEY_INFO_MIC != 0)
        })
}

fn confirm_pmkid_akm(
    awaiting: &mut BTreeMap<(Bssid, MacAddress), Packet>,
    hs: &mut EapolHandshake,
    pkt: &Packet,
) {
    let key = (hs.bssid, hs.client_mac);
    let m1 = awaiting.remove(&key);
    if hs.pmkid_akm.is_some() {
        return;
    }
    let Some(eapol) = pkt.eapol() else {
        return;
    };
    if eapol.msg_num == 1 {
        let pmkid_matches = eapol.pmkid.is_some() && eapol.pmkid == hs.pmkid;
        if pmkid_matches
            && pkt.base.from_ds
            && !pkt.base.to_ds
            && pkt.base.source == hs.bssid.to_string()
            && pairwise_key_frame(pkt, KEY_INFO_ACK)
        {
            awaiting.insert(key, pkt.clone());
        }
        return;
    }
    let Some(m1) = m1 else {
        return;
    };
    let Some(m1_eapol) = m1.eapol() else {
        return;
    };
    let (Some(m1_key_info), Some(pkt_key_info)) = (m1_eapol.key_info, eapol.key_info) else {
        return;
    };
    let Some(akm) = eapol.akm else {
        return;
    };
    let key_version: u16 = match akm {
        AKM_PSK => 2,
        AKM_PSK_SHA256 | AKM_FT_PSK => 3,
        _ => return,
    };
    if eapol.msg_num != 2
        || !pkt.base.to_ds
        || pkt.base.from_ds
        || pkt.base.source != hs.client_mac.to_string()
        || !pairwise_key_frame(pkt, KEY_INFO_MIC)
        || eapol.replay_counter != m1_eapol.replay_counter
    {
        return;
    }
    if (m1_key_info & KEY_DESCRIPTOR_VERSION_MASK) == key_version
        && (pkt_key_info & KEY_DESCRIPTOR_VERSION_MASK) == key_version
    {
        hs.pmkid_akm = Some(akm);
    }
}

/// The deduplicated 802.11 picture across the cards of one offline session.
#[derive(Debug, Clone, Default)]
pub struct OfflineSink {
    pub access_points: BTreeMap<Bssid, AccessPoint>,
    pub clients: BTreeMap<MacAddress, ClientStation>,
    pub own_macs: BTreeSet<String>,
    pub probed_ssids: BTreeSet<String>,
    pmkid_m1_awaiting_m2: BTreeMap<(Bssid, MacAddress), Packet>,
    assoc_request_by_client: BTreeMap<(Bssid, MacAddress), (Packet, f64)>,
    wep_ivs: BTreeMap<Bssid, BTreeSet<Vec<u8>>>,
}

impl OfflineSink {
    pub const SIBLING_BIT_DIFF_MAX: u32 = 4;
    pub const SIGNAL_WINDOW_SIZE: usize = 8;
    pub const ASSOC_RESPONSE_WINDOW_S: f64 = 0.1;
    pub const SAE_COMMITS_MAX: usize = 8;

    pub fn new() -> Self {
        Self::default()
    }

    /// Fold one deduplicated RX frame into the picture. `timestamp` is the
    /// epoch-seconds receive time (`None` means now).
    pub fn update(
        &mut self,
        pkt: &Packet,
        card_id: &str,
        channel_hint: u8,
        timestamp: Option<f64>,
    ) {
        let timestamp = timestamp.unwrap_or_else(epoch_now);

        if matches!(pkt.body, PacketBody::ProbeRequest) {
            if let Some(ssid) = pkt.base.ssid.as_deref().filter(|value| !value.is_empty()) {
                self.probed_ssids.insert(ssid.to_string());
            }
        }

        let bssid = pkt.base.bssid.as_str();
        if bssid.is_empty() || bssid == "Unknown" || bssid == "ff:ff:ff:ff:ff:ff" {
            return;
        }
        let Ok(bssid_key) = Bssid::parse(bssid) else {
            return;
        };

        self.on_beacon_frame(pkt, card_id, channel_hint, timestamp);
        self.on_wepdata_frame(pkt, bssid_key);
        self.track_client(pkt, card_id, timestamp, bssid_key);
        self.on_eapol_frame(pkt, timestamp, bssid_key);
        self.on_sae_auth_frame(pkt, bssid_key);
        self.on_eap_frame(pkt, bssid_key);
    }

    /// Fold EvilTwin's injected M1 into the sink, bypassing the array's
    /// own-frame RX filter, so a client's M2 pairs with it (the baseline's
    /// `record_injected_eapol`).
    pub fn record_injected_eapol(&mut self, frame: &[u8]) {
        let Some(pkt) = wifit3_protocol::parser::WlanFrameParser::parse_80211_frame(frame, 0)
        else {
            return;
        };
        if !matches!(pkt.body, PacketBody::Eapol(_)) {
            return;
        }
        let Ok(bssid_key) = Bssid::parse(&pkt.base.bssid) else {
            return;
        };
        self.on_eapol_frame(&pkt, epoch_now(), bssid_key);
    }

    /// Fold EvilTwin's own beacon into the sink with `card_id` and
    /// `channel_hint`, so a twin on its own BSSID has the AP record its 4-way
    /// is tracked under (the baseline's `record_injected_beacon`).
    pub fn record_injected_beacon(&mut self, frame: &[u8], card_id: &str, channel_hint: u8) {
        let Some(pkt) = wifit3_protocol::parser::WlanFrameParser::parse_80211_frame(frame, -100)
        else {
            return;
        };
        if !matches!(pkt.body, PacketBody::Beacon { .. }) {
            return;
        }
        self.on_beacon_frame(&pkt, card_id, channel_hint, epoch_now());
    }

    /// Update per-card RSSI from a cross-card duplicate; no-op for unknown BSSIDs.
    pub fn record_signal(&mut self, card_id: &str, bssid: &str, rssi: i32) {
        let Ok(key) = Bssid::parse(bssid) else {
            return;
        };
        if let Some(ap) = self.access_points.get_mut(&key) {
            record_ap_signal(ap, card_id, rssi);
        }
    }

    fn on_beacon_frame(
        &mut self,
        pkt: &Packet,
        card_id: &str,
        channel_hint: u8,
        timestamp: f64,
    ) -> bool {
        let elements = match &pkt.body {
            PacketBody::Beacon { elements } | PacketBody::ProbeResponse { elements } => elements,
            _ => return false,
        };
        let frame_type = pkt.label();
        let Ok(bssid) = Bssid::parse(&pkt.base.bssid) else {
            return true;
        };
        let rssi = pkt.base.rssi;
        let ssid = pkt.base.ssid.as_deref();
        let ssid_bytes = pkt.base.ssid_bytes.as_deref();
        let channel = elements.channel.unwrap_or(channel_hint);
        let enc = &elements.encryption;
        let akms = elements.akms();
        let akm_suites = elements.akm_suites();
        let rsn_valid = elements.rsn.is_some();
        let vendor_akm_offered = elements.vendor_akm_offered();
        let pairwise_cipher = elements.pairwise_cipher().map(str::to_string);
        let wpa3 = elements.wpa3;
        let transition_mode = elements.transition_mode;
        let pmf_capable = elements.pmf_capable();
        let pmf_required = elements.pmf_required();
        let beacon_protection = elements.beacon_protection;
        let wps = elements.wps.as_ref();

        let recompute_siblings = match self.access_points.entry(bssid) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                let mut ap = AccessPoint::new(bssid);
                ap.ssid = ssid.map(str::to_string);
                ap.ssid_bytes = if ssid.is_some_and(|value| !value.is_empty()) {
                    ssid_bytes.map(SsidBytes::new)
                } else {
                    None
                };
                ap.finalize_ssid();
                ap.channel = Channel::new(channel);
                ap.encryption = enc.clone();
                ap.akms = akms;
                ap.akm_suites = akm_suites;
                ap.rsn_valid = rsn_valid;
                ap.vendor_akm_offered = vendor_akm_offered;
                ap.pairwise_cipher = pairwise_cipher;
                ap.beacons = u64::from(frame_type == "beacon");
                ap.wpa3 = wpa3;
                ap.transition_mode = transition_mode;
                ap.pmf_capable = pmf_capable;
                ap.pmf_required = pmf_required;
                ap.beacon_protection = beacon_protection;
                ap.channel_switch = elements.channel_switch;
                ap.sae_pwe = elements.sae_pwe;
                ap.chipset = elements.chipset.clone();
                ap.last_seen = timestamp;
                if let Some(wps) = wps {
                    apply_wps_fields(&mut ap, wps);
                }
                record_ap_signal(&mut ap, card_id, rssi);
                slot.insert(ap);
                true
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let ap = slot.get_mut();
                let old_channel = ap.channel;
                if frame_type == "beacon" {
                    ap.beacons += 1;
                }
                let reveal_frame = if matches!(pkt.body, PacketBody::ProbeResponse { .. }) {
                    Some(pkt.base.raw.as_slice())
                } else {
                    None
                };
                decloak_ap(ap, ssid, frame_type, ssid_bytes, reveal_frame);
                record_ap_signal(ap, card_id, rssi);
                ap.channel = Channel::new(channel);
                ap.channel_switch = elements.channel_switch;
                let channel_changed = old_channel != ap.channel;
                let new_rank = (enc_rank(enc), rsn_valid);
                let old_rank = (enc_rank(&ap.encryption), ap.rsn_valid);
                if new_rank >= old_rank {
                    ap.encryption = enc.clone();
                    ap.akms = akms;
                    ap.akm_suites = akm_suites;
                    ap.rsn_valid = rsn_valid;
                    ap.vendor_akm_offered = vendor_akm_offered;
                    ap.pairwise_cipher = pairwise_cipher;
                    ap.wpa3 = wpa3;
                    ap.transition_mode = transition_mode;
                    ap.pmf_capable = pmf_capable;
                    ap.pmf_required = pmf_required;
                    ap.beacon_protection = beacon_protection;
                }
                if let Some(chipset) = elements.chipset.as_deref().filter(|v| !v.is_empty()) {
                    ap.chipset = Some(chipset.to_string());
                }
                if elements.sae_pwe != SaePwe::HuntAndPeckOnly {
                    ap.sae_pwe = elements.sae_pwe;
                }
                if let Some(wps) = wps {
                    apply_wps_fields(ap, wps);
                }
                channel_changed
            }
        };
        if recompute_siblings {
            self.recompute_siblings_for(bssid);
        }

        let Some(ap) = self.access_points.get_mut(&bssid) else {
            return true;
        };
        ap.last_seen = ap.last_seen.max(timestamp);
        if let Some(rsn_ie) = elements.rsn_element_raw.as_deref().filter(|v| !v.is_empty()) {
            if rsn_valid || !ap.rsn_valid {
                ap.rsn_ie = Some(rsn_ie.to_vec());
            }
        }
        if frame_type == "beacon" {
            if let Some(bytes) = pkt.base.ssid_bytes.as_deref().filter(|v| !v.is_empty()) {
                if bytes.iter().all(|byte| *byte == 0) {
                    ap.hidden_ssid_len = Some(bytes.len());
                }
            }
            if !pkt.base.raw.is_empty() {
                let raw_beacon = pkt.base.raw.clone();
                ap.last_beacon_frame = Some(raw_beacon.clone());
                ap.last_beacon_time = monotonic_now();
                let akm_suites_for_hs = ap.akm_suites.clone();
                let vendor_akm_offered = ap.vendor_akm_offered;
                let rsn_known = ap.rsn_ie.is_some();
                for hs in ap.handshakes.values_mut() {
                    if hs.beacon_frame.as_ref().is_none_or(|frame| frame.is_empty()) {
                        hs.beacon_frame = Some(raw_beacon.clone());
                    }
                    if !akm_suites_for_hs.is_empty() && hs.akm_offered.is_empty() {
                        hs.akm_offered = akm_suites_for_hs.clone();
                    }
                    if vendor_akm_offered {
                        hs.vendor_akm_offered = true;
                    }
                    if rsn_known {
                        hs.rsn_ie_seen = true;
                    }
                }
            }
        }
        true
    }

    fn on_wepdata_frame(&mut self, pkt: &Packet, bssid_key: Bssid) -> bool {
        let PacketBody::WepData { iv, .. } = &pkt.body else {
            return false;
        };
        let Some(ap) = self.access_points.get(&bssid_key) else {
            return true;
        };
        if ap.encryption.to_uppercase() != "WEP" {
            return true;
        }
        let Some(iv) = iv.as_ref().filter(|value| !value.is_empty()) else {
            return true;
        };
        let unique_ivs = {
            let seen = self.wep_ivs.entry(bssid_key).or_default();
            seen.insert(iv.clone());
            seen.len() as u64
        };
        if let Some(ap) = self.access_points.get_mut(&bssid_key) {
            match ap.wep.as_mut() {
                Some(stats) => stats.unique_ivs = unique_ivs,
                None => ap.wep = Some(WepStats { unique_ivs }),
            }
        }
        true
    }

    fn track_client(
        &mut self,
        pkt: &Packet,
        card_id: &str,
        timestamp: f64,
        bssid_key: Bssid,
    ) -> bool {
        let frame_type = pkt.label();
        if !matches!(
            frame_type,
            "probe_req"
                | "assoc_req"
                | "reassoc_req"
                | "data"
                | "wep_data"
                | "eapol"
                | "eap"
                | "deauth"
                | "disassoc"
                | "assoc_resp"
                | "reassoc_resp"
        ) {
            return false;
        }
        let rssi = pkt.base.rssi;
        if matches!(frame_type, "deauth" | "disassoc")
            && pkt.base.source == pkt.base.bssid
            && is_group_mac(&pkt.base.dest)
        {
            for client in self.clients.values_mut() {
                if client.bssid == Some(bssid_key) {
                    client.akm_selected = None;
                }
            }
            self.pmkid_m1_awaiting_m2.retain(|(bssid, _), _| *bssid != bssid_key);
            return true;
        }
        let Some(client_mac) = pkt.client_mac() else {
            return true;
        };
        if client_mac.is_empty() || self.own_macs.contains(&client_mac) {
            return true;
        }
        let Ok(client_key) = MacAddress::parse(&client_mac) else {
            return true;
        };
        let failed_assoc_response = matches!(
            &pkt.body,
            PacketBody::AssocResponse { status } if !matches!(status, None | Some(0))
        );
        if matches!(frame_type, "assoc_req" | "reassoc_req" | "deauth" | "disassoc")
            || failed_assoc_response
        {
            self.pmkid_m1_awaiting_m2.remove(&(bssid_key, client_key));
        }
        self.clients.entry(client_key).or_insert_with(|| ClientStation::new(client_key));
        let mut old_bssid: Option<Bssid> = None;
        {
            let client = self.clients.get_mut(&client_key).expect("client inserted");
            record_client_signal(client, card_id, rssi);
            client.packets += 1;
            if matches!(
                frame_type,
                "assoc_req" | "reassoc_req" | "data" | "wep_data" | "eapol" | "eap"
            ) && !pkt.base.bssid.is_empty()
            {
                if client.bssid != Some(bssid_key) {
                    client.akm_selected = None;
                    old_bssid = client.bssid;
                }
                client.bssid = Some(bssid_key);
                if let PacketBody::AssocRequest { assoc_akm } = &pkt.body {
                    client.akm_selected = *assoc_akm;
                }
            }
            if failed_assoc_response && client.bssid == Some(bssid_key) {
                client.akm_selected = None;
            }
            if matches!(frame_type, "deauth" | "disassoc") && client.bssid == Some(bssid_key) {
                client.akm_selected = None;
            }
        }
        if let Some(old) = old_bssid {
            self.pmkid_m1_awaiting_m2.remove(&(old, client_key));
        }
        if matches!(pkt.body, PacketBody::AssocRequest { .. }) {
            self.assoc_request_by_client.insert((bssid_key, client_key), (pkt.clone(), timestamp));
        } else if matches!(pkt.body, PacketBody::AssocResponse { .. }) {
            if let Some((request_pkt, request_time)) =
                self.assoc_request_by_client.remove(&(bssid_key, client_key))
            {
                let status = match &pkt.body {
                    PacketBody::AssocResponse { status } => *status,
                    _ => None,
                };
                if status == Some(0) && timestamp - request_time <= Self::ASSOC_RESPONSE_WINDOW_S {
                    if let Some(ap) = self.access_points.get_mut(&bssid_key) {
                        decloak_ap(
                            ap,
                            request_pkt.base.ssid.as_deref(),
                            request_pkt.label(),
                            request_pkt.base.ssid_bytes.as_deref(),
                            Some(request_pkt.base.raw.as_slice()),
                        );
                    }
                }
            }
        }
        true
    }

    fn on_sae_auth_frame(&mut self, pkt: &Packet, bssid_key: Bssid) {
        if !matches!(pkt.body, PacketBody::Auth { .. }) {
            return;
        }
        if !self.access_points.contains_key(&bssid_key) {
            return;
        }
        let Some(commit) = parse_sae_commit(pkt) else {
            return;
        };
        let source_own = self.own_macs.contains(&pkt.base.source);
        let dest_own = self.own_macs.contains(&pkt.base.dest);
        let source_is_bssid = pkt.base.source == pkt.base.bssid;
        let Some(ap) = self.access_points.get_mut(&bssid_key) else {
            return;
        };
        if !source_own && !dest_own {
            ap.observed_sae_methods.insert(commit.method);
        }
        if !source_is_bssid {
            return;
        }
        if ap.sae_commits.len() >= Self::SAE_COMMITS_MAX && !dest_own {
            return;
        }
        let key = sae_scalar_key(&commit.scalar);
        ap.sae_commits.entry(key).or_insert(commit);
    }

    fn on_eapol_frame(&mut self, pkt: &Packet, timestamp: f64, bssid_key: Bssid) -> bool {
        if pkt.eapol().is_none() {
            return false;
        }
        if !self.access_points.contains_key(&bssid_key) {
            return true;
        }
        if let Some(parsed) = parse_rx_frame(&pkt.base.raw) {
            if parsed.wsc_msg_type == WPS_M1 {
                if let Some(ap) = self.access_points.get_mut(&bssid_key) {
                    if apply_wsc_identity(&mut ap.identity, IdSource::WscM1, &parsed.attrs) {
                        ap.wps = true;
                    }
                }
            }
        }
        let Some(client_mac) = pkt.client_mac() else {
            return true;
        };
        if client_mac.is_empty() || pkt.base.raw.is_empty() {
            return true;
        }
        let Some(eapol) = pkt.eapol() else {
            return true;
        };
        if eapol.replay_counter.as_deref().is_none_or(|replay| replay.is_empty()) {
            return true;
        }
        let Ok(client_key) = MacAddress::parse(&client_mac) else {
            return true;
        };
        let mut akm = eapol.akm;
        if akm.is_none() && !eapol.akm_selection_rejected {
            if let Some(client_obj) = self.clients.get(&client_key) {
                if client_obj.bssid == Some(bssid_key) {
                    akm = client_obj.akm_selected;
                }
            }
        }
        let is_own = self.own_macs.contains(&client_mac);
        let pkt_raw = pkt.base.raw.as_slice();
        let pmkid = eapol.pmkid.clone();
        let key_info = eapol.key_info;

        let ap = self.access_points.get_mut(&bssid_key).expect("AP exists");
        let last_beacon = ap.last_beacon_frame.clone();
        let akm_suites = ap.akm_suites.clone();
        let vendor_akm_offered = ap.vendor_akm_offered;
        let rsn_known = ap.rsn_ie.is_some();
        let hs = match ap.handshakes.entry(client_key) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                let hs = entry.into_mut();
                if rsn_known {
                    hs.akm_offered = akm_suites;
                    hs.vendor_akm_offered = vendor_akm_offered;
                    hs.rsn_ie_seen = true;
                }
                hs
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                let mut hs = EapolHandshake::new(bssid_key, client_key);
                hs.beacon_frame = last_beacon;
                hs.akm_offered = akm_suites;
                hs.vendor_akm_offered = vendor_akm_offered;
                hs.rsn_ie_seen = rsn_known;
                entry.insert(hs)
            }
        };
        if !is_own && !hs.has_message(pkt_raw) {
            if let Ok(message) = HandshakeMessage::from_packet(pkt, akm, timestamp) {
                hs.add_message(message);
            }
        }
        if let Some(pmkid) = pmkid.filter(|value| !value.is_empty()) {
            let empty_existing = hs.pmkid.as_ref().is_none_or(|existing| existing.is_empty());
            if empty_existing {
                hs.pmkid = Some(pmkid);
                hs.pmkid_akm = akm;
                if let Some(info) = key_info {
                    hs.pmkid_key_descriptor_version =
                        Some((info & KEY_DESCRIPTOR_VERSION_MASK) as u8);
                }
            }
        }
        confirm_pmkid_akm(&mut self.pmkid_m1_awaiting_m2, hs, pkt);
        true
    }

    fn on_eap_frame(&mut self, pkt: &Packet, bssid_key: Bssid) -> bool {
        let PacketBody::Eap { eap_type: Some(eap_type) } = &pkt.body else {
            return false;
        };
        if let Some(ap) = self.access_points.get_mut(&bssid_key) {
            ap.observed_eap_methods.insert(*eap_type);
        }
        true
    }

    /// Set `ap.ssid` (ignoring a missing/empty name), recording the first
    /// decloak method and updating bytes/display/reveal frame when they change.
    pub fn decloak(
        &self,
        ap: &mut AccessPoint,
        ssid: Option<&str>,
        method: &str,
        ssid_bytes: Option<&[u8]>,
        reveal_frame: Option<&[u8]>,
    ) {
        decloak_ap(ap, ssid, method, ssid_bytes, reveal_frame);
    }

    /// The six octets of an `aa:bb:..`-form MAC, or `None` if malformed.
    pub fn mac_octets(mac: &str) -> Option<[u8; 6]> {
        let parts: Vec<&str> = mac.split(':').collect();
        if parts.len() != 6 {
            return None;
        }
        let mut out = [0u8; 6];
        for (slot, part) in out.iter_mut().zip(parts.iter()) {
            *slot = u8::from_str_radix(part, 16).ok()?;
        }
        Some(out)
    }

    /// Same-radio heuristic: MACs differ within `SIBLING_BIT_DIFF_MAX` bits, or one octet.
    pub fn is_sibling(a: &[u8], b: &[u8]) -> bool {
        let mut bit_diff = 0u32;
        let mut byte_diff = 0u32;
        for (x, y) in a.iter().zip(b.iter()) {
            let delta = x ^ y;
            if delta != 0 {
                byte_diff += 1;
                bit_diff += delta.count_ones();
            }
        }
        bit_diff > 0 && (bit_diff <= Self::SIBLING_BIT_DIFF_MAX || byte_diff == 1)
    }

    fn recompute_siblings_for(&mut self, bssid: Bssid) {
        let Some(ap) = self.access_points.get(&bssid) else {
            return;
        };
        let stale = ap.siblings.clone();
        let channel = ap.channel;
        for stale_bssid in stale {
            if let Some(other) = self.access_points.get_mut(&stale_bssid) {
                if let Some(position) = other.siblings.iter().position(|item| *item == bssid) {
                    other.siblings.remove(position);
                }
            }
        }
        let Some(octets) = Self::mac_octets(&bssid.to_string()) else {
            if let Some(ap) = self.access_points.get_mut(&bssid) {
                ap.siblings.clear();
            }
            return;
        };
        let candidates: Vec<Bssid> = self
            .access_points
            .iter()
            .filter(|(other_bssid, other_ap)| **other_bssid != bssid && other_ap.channel == channel)
            .filter(|(other_bssid, _)| {
                Self::mac_octets(&other_bssid.to_string())
                    .is_some_and(|other_octets| Self::is_sibling(&octets, &other_octets))
            })
            .map(|(other_bssid, _)| *other_bssid)
            .collect();
        for other_bssid in &candidates {
            if let Some(other_ap) = self.access_points.get_mut(other_bssid) {
                if !other_ap.siblings.contains(&bssid) {
                    other_ap.siblings.push(bssid);
                }
            }
        }
        if let Some(ap) = self.access_points.get_mut(&bssid) {
            ap.siblings = candidates;
        }
    }

    /// The lowest SSID among `ap`'s named siblings; empty when none.
    pub fn guessid_bytes(&self, ap: &AccessPoint) -> Vec<u8> {
        let mut best: Option<&[u8]> = None;
        for bssid in &ap.siblings {
            let Some(sibling) = self.access_points.get(bssid) else {
                continue;
            };
            if sibling.is_hidden() {
                continue;
            }
            let Some(bytes) = sibling
                .ssid_bytes
                .as_ref()
                .map(SsidBytes::as_bytes)
                .filter(|value| !value.is_empty())
            else {
                continue;
            };
            if best.is_none_or(|current| bytes < current) {
                best = Some(bytes);
            }
        }
        best.unwrap_or(&[]).to_vec()
    }

    /// `guessid_bytes` as the UI shows it.
    pub fn guessid(&self, ap: &AccessPoint) -> String {
        displayable_ssid(&self.guessid_bytes(ap))
    }

    /// Snapshot of the discovered access points.
    pub fn get_access_points(&self) -> Vec<AccessPoint> {
        self.access_points.values().cloned().collect()
    }

    /// Mark `mac` as one we transmit as: frames from/to it are not clients.
    pub fn register_own_mac(&mut self, mac: &str) -> String {
        let mac_str = mac.to_lowercase();
        self.own_macs.insert(mac_str.clone());
        if let Ok(parsed) = MacAddress::parse(&mac_str) {
            self.clients.remove(&parsed);
        }
        mac_str
    }

    /// Byte-form counterpart of [`Self::register_own_mac`].
    pub fn register_own_mac_bytes(&mut self, mac: &[u8]) -> String {
        self.register_own_mac(&mac_to_str(mac))
    }

    /// Back-compat alias used by the campaigns and UI.
    pub fn register_forged_mac(&mut self, mac: &str) -> String {
        self.register_own_mac(mac)
    }

    /// Back-compat alias for [`Self::own_macs`].
    pub fn forged_macs(&self) -> &BTreeSet<String> {
        &self.own_macs
    }
}

/// Parse raw bytes with the 802.11 parser and fold the result into a sink.
pub fn feed_raw_frame(
    sink: &mut OfflineSink,
    frame: &[u8],
    card_id: &str,
    timestamp: Option<f64>,
) -> bool {
    let Some(packet) = wifit3_protocol::parser::WlanFrameParser::parse_80211_frame(frame, 0) else {
        return false;
    };
    sink.update(&packet, card_id, 1, timestamp);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifit3_protocol::ap::{beacon_clone, eapol_m1};
    use wifit3_protocol::eapol::{LLC_SNAP_EAPOL, data_header, eapol_key};
    use wifit3_protocol::elements::Elements;
    use wifit3_protocol::ie::{ds_param_ie, generic_rsn_ie, rates_ie, ssid_ie};
    use wifit3_protocol::mac::{mac_header, str_to_mac};
    use wifit3_protocol::packet::{EapolPacketData, PacketBase};
    use wifit3_protocol::parser::WlanFrameParser;
    use wifit3_protocol::rsn::{RsnElement, WpaElement};
    use wifit3_protocol::sae::{AUTH_SAE, AUTH_TR_SEQ_SAE_COMMIT};
    use wifit3_protocol::wsc::{
        ATTR_DEV_NAME, ATTR_MANUFACTURER, ATTR_MODEL_NAME, ATTR_MODEL_NUMBER, ATTR_MSG_TYPE,
        ATTR_VERSION, DOT1X_TYPE_EAP_PACKET, DOT1X_VERSION, EAP_REQUEST, EAP_TYPE_EXPANDED,
        WFA_VENDOR_ID, WFA_VENDOR_TYPE_SIMPLECONFIG, WPS_M1, WSC_MSG, tlv, tlv_u8,
    };
    use wifit3_types::dot11::{SaeCommitStatus, SaeGroup};
    use wifit3_types::models::{
        CrackVerdict, IdKey, IdSource, crackable_pairs, crackable_pmkid_akm, eapol_verdict,
        pmkid_crackable, uncrackable_label, withheld_capture_label,
    };

    const BSSID: &str = "aa:bb:cc:dd:ee:ff";
    const W0: &str = "wlan0";
    const W1: &str = "wlan1";

    // ----- typed-frame helpers (the Rust shape of tests/frames.py `pkt`) -----

    /// Fixture builder mirroring `tests/frames.py` `_BASE`: every header field a
    /// typed test packet needs, so the argument count is intentionally high.
    #[allow(clippy::too_many_arguments)]
    fn base(
        type_label: &str,
        type_id: u8,
        subtype_id: u8,
        bssid: &str,
        source: &str,
        dest: &str,
        to_ds: bool,
        from_ds: bool,
        rssi: i32,
    ) -> PacketBase {
        PacketBase {
            type_label: type_label.to_string(),
            type_id,
            subtype_id,
            bssid: bssid.to_string(),
            source: source.to_string(),
            dest: dest.to_string(),
            to_ds,
            from_ds,
            rssi,
            raw: Vec::new(),
            ssid: None,
            ssid_bytes: None,
        }
    }

    fn elements_of(pkt: &mut Packet) -> &mut Elements {
        match &mut pkt.body {
            PacketBody::Beacon { elements } | PacketBody::ProbeResponse { elements } => elements,
            _ => panic!("not a beacon/probe-response frame"),
        }
    }

    fn eapol_of(pkt: &mut Packet) -> &mut EapolPacketData {
        match &mut pkt.body {
            PacketBody::Eapol(data) => data,
            _ => panic!("not an eapol frame"),
        }
    }

    /// A `Test_SSID` beacon on channel 6, WPA2, rssi -40 (the `_beacon()` default).
    fn beacon(bssid: &str) -> Packet {
        let mut pkt = Packet {
            base: base("beacon", 0, 8, bssid, bssid, "ff:ff:ff:ff:ff:ff", false, false, -40),
            body: PacketBody::Beacon { elements: default_elements() },
        };
        pkt.base.ssid = Some("Test_SSID".to_string());
        pkt.base.ssid_bytes = Some(b"Test_SSID".to_vec());
        let elements = elements_of(&mut pkt);
        elements.ssid = Some("Test_SSID".to_string());
        elements.ssid_bytes = Some(b"Test_SSID".to_vec());
        elements.channel = Some(6);
        elements.encryption = "WPA2".to_string();
        pkt
    }

    fn default_elements() -> Elements {
        Elements {
            ssid: None,
            ssid_bytes: None,
            channel: None,
            encryption: "OPEN".to_string(),
            rsn: None,
            rsn_element_raw: None,
            wpa: None,
            wps: None,
            chipset: None,
            beacon_protection: false,
            wpa3: false,
            transition_mode: false,
            channel_switch: None,
            sae_pwe: SaePwe::HuntAndPeckOnly,
        }
    }

    fn probe_resp(bssid: &str, ssid: Option<&str>) -> Packet {
        let mut pkt = Packet {
            base: base("probe_resp", 0, 5, bssid, bssid, "ff:ff:ff:ff:ff:ff", false, false, -40),
            body: PacketBody::ProbeResponse { elements: default_elements() },
        };
        if let Some(ssid) = ssid {
            pkt.base.ssid = Some(ssid.to_string());
            let elements = elements_of(&mut pkt);
            elements.ssid = Some(ssid.to_string());
            elements.ssid_bytes = Some(ssid.as_bytes().to_vec());
            elements.channel = Some(6);
            elements.encryption = "WPA2".to_string();
        }
        pkt
    }

    fn eapol(bssid: &str, source: &str, dest: &str, msg_num: u8) -> Packet {
        Packet {
            base: base("eapol", 2, 0, bssid, source, dest, false, false, -45),
            body: PacketBody::Eapol(EapolPacketData {
                msg_num,
                replay_counter: Some(vec![0u8; 8]),
                nonce: Some(vec![0u8; 32]),
                mic: Some(vec![0u8; 16]),
                payload: vec![0u8; 99],
                pmkid: None,
                akm: None,
                akm_selection_rejected: false,
                key_info: None,
                mdid: Vec::new(),
                r0khid: Vec::new(),
                r1khid: Vec::new(),
            }),
        }
    }

    /// One frame of the baseline `_four_way(client, replay)` helper.
    fn four_way_frame(bssid: &str, client: &str, msg_num: u8, replay: u64) -> Packet {
        let from_ap = matches!(msg_num, 1 | 3);
        let (source, dest) = if from_ap { (bssid, client) } else { (client, bssid) };
        let mut pkt = eapol(bssid, source, dest, msg_num);
        let unit = format!("m{msg_num}-replay{replay}").into_bytes();
        let mut raw = Vec::with_capacity(unit.len() * 8);
        for _ in 0..8 {
            raw.extend_from_slice(&unit);
        }
        pkt.base.raw = raw;
        let fields = eapol_of(&mut pkt);
        fields.replay_counter = Some(replay.to_be_bytes().to_vec());
        fields.nonce = Some(vec![msg_num; 32]);
        fields.mic = Some(vec![msg_num; 16]);
        pkt
    }

    fn four_way(bssid: &str, client: &str, replay: u64) -> Vec<Packet> {
        (1..=4u8).map(|msg_num| four_way_frame(bssid, client, msg_num, replay)).collect()
    }

    fn assoc_req(bssid: &str, client: &str, akm: Option<u8>, ssid: Option<&str>) -> Packet {
        let mut pkt = Packet {
            base: base("assoc_req", 0, 0, bssid, client, bssid, false, false, -45),
            body: PacketBody::AssocRequest { assoc_akm: akm },
        };
        if let Some(ssid) = ssid {
            pkt.base.ssid = Some(ssid.to_string());
        }
        pkt
    }

    fn reassoc_req(bssid: &str, client: &str, akm: Option<u8>) -> Packet {
        Packet {
            base: base("reassoc_req", 0, 2, bssid, client, bssid, false, false, -45),
            body: PacketBody::AssocRequest { assoc_akm: akm },
        }
    }

    fn assoc_resp(bssid: &str, client: &str, status: Option<u16>, reassoc: bool) -> Packet {
        let label = if reassoc { "reassoc_resp" } else { "assoc_resp" };
        let subtype = if reassoc { 3 } else { 1 };
        Packet {
            base: base(label, 0, subtype, bssid, bssid, client, false, false, -45),
            body: PacketBody::AssocResponse { status },
        }
    }

    fn disconnect(bssid: &str, source: &str, dest: &str, deauth: bool) -> Packet {
        let label = if deauth { "deauth" } else { "disassoc" };
        Packet {
            base: base(
                label,
                0,
                if deauth { 0x0c } else { 0x0a },
                bssid,
                source,
                dest,
                false,
                false,
                -45,
            ),
            body: PacketBody::Deauth { reason: None },
        }
    }

    fn data_frame(bssid: &str, source: &str, dest: &str, to_ds: bool, from_ds: bool) -> Packet {
        Packet {
            base: base("data", 2, 0, bssid, source, dest, to_ds, from_ds, -50),
            body: PacketBody::Data,
        }
    }

    fn probe_req(bssid: &str, source: &str, ssid: Option<&str>) -> Packet {
        let mut pkt = Packet {
            base: base("probe_req", 0, 4, bssid, source, "ff:ff:ff:ff:ff:ff", false, false, -60),
            body: PacketBody::ProbeRequest,
        };
        if let Some(ssid) = ssid {
            pkt.base.ssid = Some(ssid.to_string());
        }
        pkt
    }

    fn wep_data(bssid: &str, source: &str, dest: &str, iv: Vec<u8>) -> Packet {
        Packet {
            base: base("wep_data", 2, 0, bssid, source, dest, false, false, -45),
            body: PacketBody::WepData { iv: Some(iv), cipher: None },
        }
    }

    fn pmf_rsn(pmf_capable: bool, pmf_required: bool) -> RsnElement {
        RsnElement {
            group_cipher_suite: None,
            pairwise_cipher: None,
            pairwise_cipher_suites: Vec::new(),
            pairwise_cipher_count: 0,
            akms: Vec::new(),
            akm_suites: Vec::new(),
            akm_suite_count: 0,
            vendor_akm_offered: false,
            pmf_capable,
            pmf_required,
            group_management_cipher_suite: None,
        }
    }

    fn key(mac: &str) -> MacAddress {
        MacAddress::parse(mac).expect("valid MAC")
    }

    fn bssid_key(mac: &str) -> Bssid {
        Bssid::parse(mac).expect("valid BSSID")
    }

    fn ap_of(sink: &OfflineSink, mac: &str) -> AccessPoint {
        sink.access_points.get(&bssid_key(mac)).cloned().expect("AP exists")
    }

    fn client_of(sink: &OfflineSink, mac: &str) -> ClientStation {
        sink.clients.get(&key(mac)).cloned().expect("client exists")
    }

    fn handshake_of(sink: &OfflineSink, ap_mac: &str, client_mac: &str) -> EapolHandshake {
        ap_of(sink, ap_mac).handshakes.get(&key(client_mac)).cloned().expect("handshake exists")
    }

    // ----- raw WPS/EAP frame builders (the baseline `_wps_m1_frame` / `_eap_identity_frame`) -----

    fn wps_m1_frame(bssid: &str, client: &str) -> Vec<u8> {
        let bssid_bytes = str_to_mac(bssid).unwrap();
        let client_bytes = str_to_mac(client).unwrap();
        let mut attrs = tlv_u8(ATTR_VERSION, 0x10);
        attrs.extend_from_slice(&tlv_u8(ATTR_MSG_TYPE, WPS_M1));
        attrs.extend_from_slice(&tlv(ATTR_MANUFACTURER, b"TP-Link"));
        attrs.extend_from_slice(&tlv(ATTR_MODEL_NAME, b"Archer AX10"));
        attrs.extend_from_slice(&tlv(ATTR_MODEL_NUMBER, b"AX10"));
        attrs.extend_from_slice(&tlv(ATTR_DEV_NAME, b"Office AP\x00"));
        let mut expanded = vec![EAP_TYPE_EXPANDED];
        expanded.extend_from_slice(&WFA_VENDOR_ID);
        expanded.extend_from_slice(&WFA_VENDOR_TYPE_SIMPLECONFIG);
        expanded.push(WSC_MSG);
        expanded.push(0x00);
        expanded.extend_from_slice(&attrs);
        let eap_len = u16::try_from(4 + expanded.len()).unwrap();
        let mut eap = vec![EAP_REQUEST, 1];
        eap.extend_from_slice(&eap_len.to_be_bytes());
        eap.extend_from_slice(&expanded);
        // 802.1X Packet Body Length = the whole EAP packet (baseline `_eapol_eap`).
        let eapol_len = u16::try_from(eap.len()).unwrap();
        let mut eapol = vec![DOT1X_VERSION, DOT1X_TYPE_EAP_PACKET];
        eapol.extend_from_slice(&eapol_len.to_be_bytes());
        eapol.extend_from_slice(&eap);
        let mut frame = vec![0x08, 0x02, 0x00, 0x00];
        frame.extend_from_slice(&client_bytes);
        frame.extend_from_slice(&bssid_bytes);
        frame.extend_from_slice(&bssid_bytes);
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&LLC_SNAP_EAPOL);
        frame.extend_from_slice(&eapol);
        frame
    }

    fn eap_identity_frame(bssid: &str, client: &str, username: &[u8]) -> Vec<u8> {
        let mut eap_body = vec![1u8];
        eap_body.extend_from_slice(username);
        let eap_len = u16::try_from(4 + eap_body.len()).unwrap();
        let mut eap = vec![2u8, 1];
        eap.extend_from_slice(&eap_len.to_be_bytes());
        eap.extend_from_slice(&eap_body);
        // 802.1X Packet Body Length = the whole EAP packet (baseline `_eapol_eap`).
        let eapol_len = u16::try_from(eap.len()).unwrap();
        let mut eapol = vec![DOT1X_VERSION, DOT1X_TYPE_EAP_PACKET];
        eapol.extend_from_slice(&eapol_len.to_be_bytes());
        eapol.extend_from_slice(&eap);
        let mut frame = vec![0x08, 0x01, 0x00, 0x00];
        frame.extend_from_slice(&str_to_mac(bssid).unwrap());
        frame.extend_from_slice(&str_to_mac(client).unwrap());
        frame.extend_from_slice(&str_to_mac(bssid).unwrap());
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&LLC_SNAP_EAPOL);
        frame.extend_from_slice(&eapol);
        frame
    }

    fn failed_assoc_response_frame(subtype: u8, client: &str, bssid: &str) -> Vec<u8> {
        let mut frame = vec![subtype << 4, 0x00, 0x00, 0x00];
        frame.extend_from_slice(&str_to_mac(client).unwrap());
        frame.extend_from_slice(&str_to_mac(bssid).unwrap());
        frame.extend_from_slice(&str_to_mac(bssid).unwrap());
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&[0x11, 0x00, 0x01, 0x00, 0x01, 0xc0]);
        frame
    }

    // ----- registry + per-card signal -----

    #[test]
    fn beacon_creates_ap_and_smooths_signal_per_card() {
        let mut sink = OfflineSink::new();
        sink.update(&beacon(BSSID), W0, 1, None);
        let ap = sink.get_access_points().remove(0);
        assert_eq!(ap.bssid.to_string(), BSSID);
        assert_eq!(ap.ssid.as_deref(), Some("Test_SSID"));
        assert_eq!(ap.channel.get(), 6);
        assert_eq!(ap.encryption, "WPA2");
        assert_eq!(ap.beacons, 1);
        assert_eq!(ap.signal(), -40);
        assert_eq!(ap.signal_by_card.get(W0), Some(&-40));

        let mut second = beacon(BSSID);
        second.base.rssi = -50;
        sink.update(&second, W0, 1, None);
        let ap = ap_of(&sink, BSSID);
        assert_eq!(ap.beacons, 2);
        assert_eq!(ap.signal(), -45);
        assert_eq!(ap.signal_by_card.get(W0), Some(&-45));
    }

    #[test]
    fn signal_sliding_window_absorbs_spikes_and_evicts_old_samples() {
        let mut sink = OfflineSink::new();
        for _ in 0..8 {
            let mut pkt = beacon(BSSID);
            pkt.base.rssi = -70;
            sink.update(&pkt, W0, 1, None);
        }
        let ap = ap_of(&sink, BSSID);
        assert_eq!(ap.signal(), -70);
        assert_eq!(ap.signal_history.get(W0).map(VecDeque::len), Some(8));

        // A 16 dBm noisy drop is dampened to only 2 dBm across the 8-sample window.
        let mut spike = beacon(BSSID);
        spike.base.rssi = -86;
        sink.update(&spike, W0, 1, None);
        let ap = ap_of(&sink, BSSID);
        assert_eq!(ap.signal(), -72);
        assert_eq!(ap.signal_history.get(W0).map(VecDeque::len), Some(8));
    }

    #[test]
    fn signal_sliding_window_ignores_dummy_minus_100() {
        let mut sink = OfflineSink::new();
        let mut first = beacon(BSSID);
        first.base.rssi = -65;
        sink.update(&first, W0, 1, None);
        // A driver emitting -100 for a frame with a missing RSSI report must not drag down signal.
        let mut dummy = beacon(BSSID);
        dummy.base.rssi = -100;
        sink.update(&dummy, W0, 1, None);
        let ap = ap_of(&sink, BSSID);
        assert_eq!(ap.signal(), -65);
        assert_eq!(ap.signal_history.get(W0).map(VecDeque::len), Some(1));
    }

    #[test]
    fn signal_is_strongest_across_cards() {
        let mut sink = OfflineSink::new();
        let mut weak = beacon(BSSID);
        weak.base.rssi = -70;
        sink.update(&weak, W0, 1, None);
        let mut strong = beacon(BSSID);
        strong.base.rssi = -55;
        sink.update(&strong, W1, 1, None);
        let ap = ap_of(&sink, BSSID);
        assert_eq!(ap.signal_by_card.get(W0), Some(&-70));
        assert_eq!(ap.signal_by_card.get(W1), Some(&-55));
        assert_eq!(ap.signal(), -55);
    }

    #[test]
    fn record_signal_updates_per_card_on_duplicate() {
        let mut sink = OfflineSink::new();
        let mut first = beacon(BSSID);
        first.base.rssi = -70;
        sink.update(&first, W0, 1, None);
        sink.record_signal(W1, BSSID, -50);
        let ap = ap_of(&sink, BSSID);
        assert_eq!(ap.signal_by_card.get(W0), Some(&-70));
        assert_eq!(ap.signal_by_card.get(W1), Some(&-50));
        assert_eq!(ap.signal(), -50);
        assert_eq!(ap.beacons, 1);
    }

    #[test]
    fn record_signal_unknown_bssid_is_noop() {
        let mut sink = OfflineSink::new();
        sink.record_signal(W0, "de:ad:be:ef:00:00", -30);
        assert!(sink.get_access_points().is_empty());
    }

    #[test]
    fn channel_hint_used_only_when_beacon_lacks_channel() {
        let mut sink = OfflineSink::new();
        let mut pkt = beacon(BSSID);
        let elements = elements_of(&mut pkt);
        elements.channel = None;
        sink.update(&pkt, W0, 11, None);
        assert_eq!(ap_of(&sink, BSSID).channel.get(), 11);

        let with_channel = beacon(BSSID);
        sink.update(&with_channel, W1, 3, None);
        assert_eq!(ap_of(&sink, BSSID).channel.get(), 6);
    }

    // ----- WPS identity -----

    #[test]
    fn wps_identity_fields_persist_on_ap() {
        let mut sink = OfflineSink::new();
        let mut pkt = beacon(BSSID);
        let elements = elements_of(&mut pkt);
        elements.wps = Some(WpsElement {
            manufacturer: Some("MikroTik".to_string()),
            model_name: Some("RouterBOARD".to_string()),
            device_name: Some("Office AP".to_string()),
            ..Default::default()
        });
        sink.update(&pkt, W0, 1, None);
        let ap = ap_of(&sink, BSSID);
        assert!(ap.wps);
        assert_eq!(ap.identity.manufacturer(), Some("MikroTik"));
        assert_eq!(ap.identity.model_name(), Some("RouterBOARD"));
        assert_eq!(ap.identity.device_name(), Some("Office AP"));
        assert_eq!(ap.identity.summary(), "MikroTik RouterBOARD");
    }

    #[test]
    fn wps_m1_identity_fields_are_applied_by_sink() {
        let mut sink = OfflineSink::new();
        sink.update(&beacon(BSSID), W0, 1, None);
        let frame = wps_m1_frame(BSSID, "02:00:00:00:00:01");
        let parsed = WlanFrameParser::parse_80211_frame(&frame, -45).expect("parses");
        assert_eq!(parsed.label(), "eapol");
        sink.update(&parsed, W0, 1, None);
        let ap = ap_of(&sink, BSSID);
        assert!(ap.wps);
        assert_eq!(
            ap.identity.get_source_value(IdKey::Manufacturer, IdSource::WscM1),
            Some("TP-Link")
        );
        assert_eq!(
            ap.identity.get_source_value(IdKey::ModelName, IdSource::WscM1),
            Some("Archer AX10")
        );
        assert_eq!(ap.identity.get_source_value(IdKey::ModelNumber, IdSource::WscM1), Some("AX10"));
        assert_eq!(
            ap.identity.get_source_value(IdKey::DeviceName, IdSource::WscM1),
            Some("Office AP")
        );
        assert_eq!(ap.identity.manufacturer(), Some("TP-Link"));
        assert_eq!(ap.identity.model_name(), Some("Archer AX10"));
        assert_eq!(ap.identity.model_number(), Some("AX10"));
        assert_eq!(ap.identity.device_name(), Some("Office AP"));
        assert_eq!(ap.identity.summary(), "TP-Link Archer AX10");
    }

    #[test]
    fn wps_m1_via_parser_still_sets_wps_and_records_no_eap_method() {
        let mut sink = OfflineSink::new();
        sink.update(&beacon(BSSID), W0, 1, None);
        let frame = wps_m1_frame(BSSID, "02:00:00:00:00:01");
        let parsed = WlanFrameParser::parse_80211_frame(&frame, -45).expect("parses");
        sink.update(&parsed, W0, 1, None);
        let ap = ap_of(&sink, BSSID);
        assert!(ap.wps);
        assert!(ap.observed_eap_methods.is_empty());
    }

    #[test]
    fn eap_method_recorded_on_ap_without_identity() {
        let mut sink = OfflineSink::new();
        sink.update(&beacon(BSSID), W0, 1, None);
        let frame = eap_identity_frame(BSSID, "de:ad:be:ef:00:01", b"alice@corp.example");
        let parsed = WlanFrameParser::parse_80211_frame(&frame, -40).expect("parses");
        sink.update(&parsed, W0, 1, None);

        let ap = ap_of(&sink, BSSID);
        assert!(ap.observed_eap_methods.contains(&1));
        // Privacy: no handshake is minted from EAP, and the username reaches no model.
        assert!(ap.handshakes.is_empty());
        assert!(!format!("{ap:?}").contains("alice"));
        let client = client_of(&sink, "de:ad:be:ef:00:01");
        assert!(!format!("{client:?}").contains("alice"));
    }

    // ----- encryption / decloak / clients -----

    #[test]
    fn encryption_keeps_strongest_evidence_not_latest() {
        let mut sink = OfflineSink::new();
        let mut strong = beacon(BSSID);
        let elements = elements_of(&mut strong);
        elements.encryption = "WPA2-PSK-CCMP".to_string();
        elements.wpa = Some(WpaElement {
            pairwise_cipher: None,
            akms: vec!["PSK".to_string()],
            akm_suites: Vec::new(),
            vendor_akm_offered: false,
        });
        sink.update(&strong, W0, 1, None);
        let mut wep = beacon(BSSID);
        let elements = elements_of(&mut wep);
        elements.encryption = "WEP".to_string();
        sink.update(&wep, W0, 1, None);
        assert_eq!(ap_of(&sink, BSSID).encryption, "WPA2-PSK-CCMP");
    }

    #[test]
    fn invalid_rsn_followup_keeps_valid_security_profile() {
        let mut sink = OfflineSink::new();
        let valid_rsn = vec![0x30, 0x02, 0x01, 0x00];
        let mut first = beacon(BSSID);
        {
            let elements = elements_of(&mut first);
            elements.encryption = "WPA3-EAP-CCMP".to_string();
            elements.rsn = Some(RsnElement {
                group_cipher_suite: None,
                pairwise_cipher: Some("CCMP".to_string()),
                pairwise_cipher_suites: Vec::new(),
                pairwise_cipher_count: 0,
                akms: vec!["EAP-SHA256".to_string()],
                akm_suites: vec![5],
                akm_suite_count: 1,
                vendor_akm_offered: false,
                pmf_capable: true,
                pmf_required: true,
                group_management_cipher_suite: None,
            });
            elements.rsn_element_raw = Some(valid_rsn.clone());
            elements.wpa3 = true;
        }
        sink.update(&first, W0, 1, None);
        let mut second = probe_resp(BSSID, Some("Test_SSID"));
        {
            let elements = elements_of(&mut second);
            elements.encryption = "WPA2".to_string();
            elements.rsn_element_raw = Some(vec![0x30, 0x02, 0x02, 0x00]);
        }
        sink.update(&second, W0, 1, None);
        let ap = ap_of(&sink, BSSID);
        assert!(ap.rsn_valid);
        assert_eq!(ap.rsn_ie, Some(valid_rsn));
        assert_eq!(ap.akm_suites, vec![5]);
        assert!(ap.wpa3 && ap.pmf_capable && ap.pmf_required);
    }

    #[test]
    fn decloak_via_probe_resp() {
        let mut sink = OfflineSink::new();
        let mut hidden = beacon(BSSID);
        hidden.base.ssid = None;
        hidden.base.ssid_bytes = Some(Vec::new());
        let elements = elements_of(&mut hidden);
        elements.ssid = None;
        elements.ssid_bytes = Some(Vec::new());
        sink.update(&hidden, W0, 1, None);
        assert!(ap_of(&sink, BSSID).ssid.is_none());
        sink.update(&probe_resp(BSSID, Some("Now_Visible")), W0, 1, None);
        let ap = ap_of(&sink, BSSID);
        assert_eq!(ap.ssid.as_deref(), Some("Now_Visible"));
        assert_eq!(ap.decloak_method.as_deref(), Some("probe_resp"));
    }

    #[test]
    fn a_nul_filled_beacon_gives_the_hidden_ssid_length() {
        let mut sink = OfflineSink::new();
        let mut hidden = beacon(BSSID);
        hidden.base.ssid = None;
        hidden.base.ssid_bytes = Some(vec![0u8; 8]);
        let elements = elements_of(&mut hidden);
        elements.ssid = None;
        elements.ssid_bytes = Some(vec![0u8; 8]);
        sink.update(&hidden, W0, 1, None);
        let ap = ap_of(&sink, BSSID);
        assert!(ap.is_hidden());
        assert!(ap.ssid_bytes.is_none());
        assert_eq!(ap.hidden_ssid_len, Some(8));
    }

    #[test]
    fn last_seen_is_the_latest_frame_time_not_the_last_in_order() {
        let mut sink = OfflineSink::new();
        sink.update(&beacon(BSSID), W0, 1, Some(200.0));
        sink.update(&beacon(BSSID), W0, 1, Some(100.0));
        assert_eq!(ap_of(&sink, BSSID).last_seen, 200.0);
    }

    #[test]
    fn an_empty_ssid_beacon_gives_no_hidden_ssid_length() {
        let mut sink = OfflineSink::new();
        let mut hidden = beacon(BSSID);
        hidden.base.ssid = None;
        hidden.base.ssid_bytes = Some(Vec::new());
        let elements = elements_of(&mut hidden);
        elements.ssid = None;
        elements.ssid_bytes = Some(Vec::new());
        sink.update(&hidden, W0, 1, None);
        assert!(ap_of(&sink, BSSID).hidden_ssid_len.is_none());
    }

    // ----- association / AKM tracking -----

    #[test]
    fn assoc_req_stamps_client_akm() {
        let mut sink = OfflineSink::new();
        let client = "12:22:33:44:55:66";
        sink.update(&assoc_req(BSSID, client, Some(0x02), None), W0, 1, None);
        let client = client_of(&sink, client);
        assert_eq!(client.akm_selected, Some(0x02));
        assert_eq!(client.bssid, Some(bssid_key(BSSID)));
    }

    #[test]
    fn roam_without_new_akm_does_not_reuse_previous_selection() {
        let mut sink = OfflineSink::new();
        let client = "12:22:33:44:55:66";
        let other_bssid = "aa:bb:cc:dd:ee:01";
        let mut first = beacon(BSSID);
        let elements = elements_of(&mut first);
        elements.wpa = Some(WpaElement {
            pairwise_cipher: None,
            akms: Vec::new(),
            akm_suites: vec![2],
            vendor_akm_offered: false,
        });
        sink.update(&first, W0, 1, None);
        let mut second = beacon(other_bssid);
        second.base.ssid = Some("Enterprise".to_string());
        second.base.source = other_bssid.to_string();
        let elements = elements_of(&mut second);
        elements.ssid = Some("Enterprise".to_string());
        elements.wpa = Some(WpaElement {
            pairwise_cipher: None,
            akms: Vec::new(),
            akm_suites: vec![1],
            vendor_akm_offered: false,
        });
        sink.update(&second, W0, 1, None);
        sink.update(&assoc_req(BSSID, client, Some(2), None), W0, 1, None);
        let mut moved = eapol(other_bssid, other_bssid, client, 2);
        moved.base.raw = vec![0u8; 100];
        let fields = eapol_of(&mut moved);
        fields.nonce = Some(vec![0x01; 32]);
        fields.mic = Some(vec![0x02; 16]);
        sink.update(&moved, W0, 1, None);
        let moved = client_of(&sink, client);
        assert_eq!(moved.bssid, Some(bssid_key(other_bssid)));
        assert_eq!(moved.akm_selected, None);
        let hs = handshake_of(&sink, other_bssid, client);
        assert_eq!(hs.messages.len(), 1);
        assert_eq!(hs.messages[0].akm, None);
    }

    #[test]
    fn disconnect_invalidates_same_bssid_akm_before_unproven_eapol() {
        for (deauth, source, dest) in [
            (true, BSSID, "12:22:33:44:55:66"),
            (false, BSSID, "12:22:33:44:55:66"),
            (true, "12:22:33:44:55:66", BSSID),
            (false, "12:22:33:44:55:66", BSSID),
        ] {
            let client = "12:22:33:44:55:66";
            let mut sink = OfflineSink::new();
            let mut beacon_pkt = beacon(BSSID);
            beacon_pkt.base.raw = vec![0u8; 36];
            let elements = elements_of(&mut beacon_pkt);
            elements.rsn = Some(RsnElement {
                group_cipher_suite: None,
                pairwise_cipher: None,
                pairwise_cipher_suites: Vec::new(),
                pairwise_cipher_count: 0,
                akms: vec!["EAP".to_string(), "PSK".to_string()],
                akm_suites: vec![1, 2],
                akm_suite_count: 2,
                vendor_akm_offered: false,
                pmf_capable: false,
                pmf_required: false,
                group_management_cipher_suite: None,
            });
            elements.rsn_element_raw = Some(vec![0x30, 0x02, 0x01, 0x00]);
            sink.update(&beacon_pkt, W0, 1, None);
            sink.update(&assoc_req(BSSID, client, Some(2), None), W0, 1, None);
            sink.update(&disconnect(BSSID, source, dest, deauth), W0, 1, None);
            assert_eq!(client_of(&sink, client).akm_selected, None);

            let mut m3 = eapol(BSSID, BSSID, client, 3);
            m3.base.raw = b"m3".repeat(40);
            let fields = eapol_of(&mut m3);
            let mut replay = vec![0u8; 7];
            replay.push(5);
            fields.replay_counter = Some(replay);
            fields.nonce = Some(vec![0xaa; 32]);
            fields.mic = Some(vec![0x11; 16]);
            sink.update(&m3, W0, 1, None);
            let mut m4 = eapol(BSSID, client, BSSID, 4);
            m4.base.raw = b"m4".repeat(40);
            let fields = eapol_of(&mut m4);
            fields.nonce = Some(vec![0xbb; 32]);
            fields.mic = Some(vec![0x22; 16]);
            sink.update(&m4, W0, 1, None);

            let hs = handshake_of(&sink, BSSID, client);
            assert!(hs.messages.iter().all(|message| message.akm.is_none()));
            assert!(crackable_pairs(&hs).is_empty());
        }
    }

    #[test]
    fn failed_assoc_and_reassoc_responses_invalidate_selected_akm() {
        for (request_subtype, response_subtype, response_label) in
            [(0u8, 1u8, "assoc_resp"), (2, 3, "reassoc_resp")]
        {
            let mut sink = OfflineSink::new();
            let client = "12:22:33:44:55:66";
            let mut beacon_pkt = beacon(BSSID);
            beacon_pkt.base.raw = vec![0u8; 36];
            let elements = elements_of(&mut beacon_pkt);
            elements.rsn = Some(RsnElement {
                group_cipher_suite: None,
                pairwise_cipher: None,
                pairwise_cipher_suites: Vec::new(),
                pairwise_cipher_count: 0,
                akms: vec!["EAP".to_string(), "PSK".to_string()],
                akm_suites: vec![1, 2],
                akm_suite_count: 2,
                vendor_akm_offered: false,
                pmf_capable: false,
                pmf_required: false,
                group_management_cipher_suite: None,
            });
            elements.rsn_element_raw = Some(vec![0x30, 0x02, 0x01, 0x00]);
            sink.update(&beacon_pkt, W0, 1, None);
            let request = if request_subtype == 0 {
                assoc_req(BSSID, client, Some(2), None)
            } else {
                reassoc_req(BSSID, client, Some(2))
            };
            sink.update(&request, W0, 1, None);
            let raw_response = failed_assoc_response_frame(response_subtype, client, BSSID);
            let response = WlanFrameParser::parse_80211_frame(&raw_response, -45).expect("parses");
            assert_eq!(response.label(), response_label);
            sink.update(&response, W0, 1, None);
            assert_eq!(client_of(&sink, client).akm_selected, None);

            let mut m1 = eapol(BSSID, BSSID, client, 1);
            m1.base.raw = b"m1-after-rejection".to_vec();
            let mut replay = vec![0u8; 7];
            replay.push(1);
            let fields = eapol_of(&mut m1);
            fields.replay_counter = Some(replay);
            fields.nonce = Some(vec![0xaa; 32]);
            fields.pmkid = Some(vec![0x07; 16]);
            fields.key_info = Some(2);
            sink.update(&m1, W0, 1, None);
            let hs = handshake_of(&sink, BSSID, client);
            assert_eq!(hs.pmkid_akm, None);
            assert!(!pmkid_crackable(&hs));
        }
    }

    #[test]
    fn ap_group_disconnect_invalidates_all_clients_for_bssid() {
        for deauth in [true, false] {
            let mut sink = OfflineSink::new();
            let clients = ["12:22:33:44:55:66", "12:22:33:44:55:67"];
            for client in clients {
                sink.update(&assoc_req(BSSID, client, Some(2), None), W0, 1, None);
            }
            sink.update(&disconnect(BSSID, BSSID, "ff:ff:ff:ff:ff:ff", deauth), W0, 1, None);
            for client in clients {
                assert_eq!(client_of(&sink, client).akm_selected, None);
            }
        }
    }

    #[test]
    fn group_disconnect_not_from_ap_does_not_clear_other_clients() {
        let mut sink = OfflineSink::new();
        let sender = "12:22:33:44:55:66";
        let other_client = "12:22:33:44:55:67";
        for client in [sender, other_client] {
            sink.update(&assoc_req(BSSID, client, Some(2), None), W0, 1, None);
        }
        sink.update(&disconnect(BSSID, sender, "ff:ff:ff:ff:ff:ff", true), W0, 1, None);
        let other = client_of(&sink, other_client);
        assert_eq!(other.akm_selected, Some(2));
        assert_eq!(other.bssid, Some(bssid_key(BSSID)));
    }

    #[test]
    fn m1_after_ten_seconds_of_beacons_keeps_assoc_akm() {
        let mut sink = OfflineSink::new();
        let client = "12:22:33:44:55:66";
        let mut beacon_pkt = beacon(BSSID);
        beacon_pkt.base.raw = vec![0u8; 36];
        let elements = elements_of(&mut beacon_pkt);
        elements.rsn = Some(RsnElement {
            group_cipher_suite: None,
            pairwise_cipher: None,
            pairwise_cipher_suites: Vec::new(),
            pairwise_cipher_count: 0,
            akms: vec!["EAP".to_string(), "PSK".to_string()],
            akm_suites: vec![1, 2],
            akm_suite_count: 2,
            vendor_akm_offered: false,
            pmf_capable: false,
            pmf_required: false,
            group_management_cipher_suite: None,
        });
        elements.rsn_element_raw = Some(vec![0x30, 0x02, 0x01, 0x00]);
        sink.update(&beacon_pkt, W0, 1, None);
        sink.update(&assoc_req(BSSID, client, Some(2), None), W0, 1, None);
        for _ in 0..100 {
            // 100 beacon intervals of 102.4 ms = 10.24 s
            sink.update(&beacon_pkt, W0, 1, None);
        }
        let mut m1 = eapol(BSSID, BSSID, client, 1);
        m1.base.raw = b"late-m1".to_vec();
        let mut replay = vec![0u8; 7];
        replay.push(1);
        let fields = eapol_of(&mut m1);
        fields.replay_counter = Some(replay);
        fields.nonce = Some(vec![0xaa; 32]);
        fields.pmkid = Some(vec![0x07; 16]);
        fields.key_info = Some(2);
        sink.update(&m1, W0, 1, None);

        let hs = handshake_of(&sink, BSSID, client);
        assert_eq!(client_of(&sink, client).akm_selected, Some(2));
        assert_eq!(hs.messages[0].akm, Some(2));
        assert_eq!(hs.pmkid_akm, Some(2));
    }

    #[test]
    fn rekey_four_way_without_new_assoc_keeps_akm() {
        let mut sink = OfflineSink::new();
        let client = "12:22:33:44:55:66";
        let mut beacon_pkt = beacon(BSSID);
        beacon_pkt.base.raw = vec![0u8; 36];
        sink.update(&beacon_pkt, W0, 1, None);
        sink.update(&assoc_req(BSSID, client, Some(2), None), W0, 1, None);
        for frame in four_way(BSSID, client, 1).into_iter().chain(four_way(BSSID, client, 2)) {
            sink.update(&frame, W0, 1, None);
        }
        let hs = handshake_of(&sink, BSSID, client);
        assert_eq!(hs.messages.len(), 8);
        assert!(hs.messages.iter().all(|message| message.akm == Some(2)));
    }

    #[test]
    fn reassoc_with_different_akm_gives_newest() {
        let mut sink = OfflineSink::new();
        let client = "12:22:33:44:55:66";
        let mut beacon_pkt = beacon(BSSID);
        let elements = elements_of(&mut beacon_pkt);
        elements.rsn = Some(RsnElement {
            group_cipher_suite: None,
            pairwise_cipher: None,
            pairwise_cipher_suites: Vec::new(),
            pairwise_cipher_count: 0,
            akms: Vec::new(),
            akm_suites: vec![2, 8],
            akm_suite_count: 2,
            vendor_akm_offered: false,
            pmf_capable: false,
            pmf_required: false,
            group_management_cipher_suite: None,
        });
        sink.update(&beacon_pkt, W0, 1, None);
        sink.update(&assoc_req(BSSID, client, Some(2), None), W0, 1, None);
        sink.update(&reassoc_req(BSSID, client, Some(8)), W0, 1, None);
        for frame in four_way(BSSID, client, 1) {
            sink.update(&frame, W0, 1, None);
        }
        let hs = handshake_of(&sink, BSSID, client);
        assert_eq!(client_of(&sink, client).akm_selected, Some(8));
        assert!(hs.messages.iter().all(|message| message.akm == Some(8)));
    }

    #[test]
    fn decloak_via_accepted_assoc_req() {
        for (request_label, reassoc) in [("assoc_req", false), ("reassoc_req", true)] {
            let mut sink = OfflineSink::new();
            let client = "12:22:33:44:55:66";
            let mut hidden = beacon(BSSID);
            hidden.base.ssid = None;
            hidden.base.ssid_bytes = Some(Vec::new());
            let elements = elements_of(&mut hidden);
            elements.ssid = None;
            elements.ssid_bytes = Some(Vec::new());
            sink.update(&hidden, W0, 1, Some(100.0));
            let request = if reassoc {
                let mut pkt = reassoc_req(BSSID, client, None);
                pkt.base.ssid = Some("Real_Name".to_string());
                pkt
            } else {
                assoc_req(BSSID, client, None, Some("Real_Name"))
            };
            sink.update(&request, W0, 1, Some(100.0));
            assert!(ap_of(&sink, BSSID).ssid.is_none());
            sink.update(&assoc_resp(BSSID, client, Some(0), reassoc), W0, 1, Some(100.0));
            let ap = ap_of(&sink, BSSID);
            assert_eq!(ap.ssid.as_deref(), Some("Real_Name"));
            assert_eq!(ap.decloak_method.as_deref(), Some(request_label));
        }
    }

    #[test]
    fn no_decloak_on_rejected_or_late_assoc_resp() {
        for (status, response_time) in
            [(1u16, 100.0), (0, 100.0 + OfflineSink::ASSOC_RESPONSE_WINDOW_S + 0.01)]
        {
            let mut sink = OfflineSink::new();
            let client = "12:22:33:44:55:66";
            let mut hidden = beacon(BSSID);
            hidden.base.ssid = None;
            hidden.base.ssid_bytes = Some(Vec::new());
            let elements = elements_of(&mut hidden);
            elements.ssid = None;
            elements.ssid_bytes = Some(Vec::new());
            sink.update(&hidden, W0, 1, Some(100.0));
            sink.update(&assoc_req(BSSID, client, None, Some("Wrong_Guess")), W0, 1, Some(100.0));
            sink.update(
                &assoc_resp(BSSID, client, Some(status), false),
                W0,
                1,
                Some(response_time),
            );
            assert!(ap_of(&sink, BSSID).ssid.is_none());
        }
    }

    #[test]
    fn from_ds_client_is_receiver_not_addr3_origin() {
        let mut sink = OfflineSink::new();
        let client = "12:22:33:44:55:66";
        let upstream = "de:ad:be:ef:00:01";
        sink.update(&data_frame(BSSID, upstream, client, false, true), W0, 1, None);
        assert!(sink.clients.contains_key(&key(client)));
        assert!(!sink.clients.contains_key(&key(upstream)));
        assert_eq!(client_of(&sink, client).bssid, Some(bssid_key(BSSID)));
    }

    // ----- siblings -----

    #[test]
    fn siblings_last_byte_differs() {
        let mut sink = OfflineSink::new();
        let first = "aa:bb:cc:dd:ee:00";
        let second = "aa:bb:cc:dd:ee:02";
        let mut first_pkt = beacon(first);
        let elements = elements_of(&mut first_pkt);
        elements.ssid = Some("TestSSID".to_string());
        elements.channel = Some(44);
        first_pkt.base.ssid = Some("TestSSID".to_string());
        sink.update(&first_pkt, W0, 1, None);
        let mut second_pkt = beacon(second);
        second_pkt.base.ssid = None;
        second_pkt.base.ssid_bytes = Some(Vec::new());
        let elements = elements_of(&mut second_pkt);
        elements.ssid = None;
        elements.ssid_bytes = Some(Vec::new());
        elements.channel = Some(44);
        sink.update(&second_pkt, W0, 1, None);
        assert_eq!(ap_of(&sink, first).siblings, vec![bssid_key(second)]);
        assert_eq!(ap_of(&sink, second).siblings, vec![bssid_key(first)]);
    }

    #[test]
    fn siblings_first_byte_differs() {
        let mut sink = OfflineSink::new();
        let first = "00:bb:cc:dd:ee:ff";
        let second = "07:bb:cc:dd:ee:ff";
        let mut first_pkt = beacon(first);
        first_pkt.base.ssid = Some("TestSSID".to_string());
        let elements = elements_of(&mut first_pkt);
        elements.ssid = Some("TestSSID".to_string());
        elements.channel = Some(10);
        sink.update(&first_pkt, W0, 1, None);
        let mut second_pkt = beacon(second);
        second_pkt.base.ssid = None;
        second_pkt.base.ssid_bytes = Some(Vec::new());
        let elements = elements_of(&mut second_pkt);
        elements.ssid = None;
        elements.ssid_bytes = Some(Vec::new());
        elements.channel = Some(10);
        sink.update(&second_pkt, W0, 1, None);
        assert_eq!(ap_of(&sink, first).siblings, vec![bssid_key(second)]);
        assert_eq!(ap_of(&sink, second).siblings, vec![bssid_key(first)]);
    }

    #[test]
    fn siblings_different_channel_no_match() {
        let mut sink = OfflineSink::new();
        let first = "aa:bb:cc:dd:ee:00";
        let second = "aa:bb:cc:dd:ee:02";
        let mut first_pkt = beacon(first);
        let elements = elements_of(&mut first_pkt);
        elements.channel = Some(1);
        sink.update(&first_pkt, W0, 1, None);
        let mut second_pkt = beacon(second);
        let elements = elements_of(&mut second_pkt);
        elements.channel = Some(6);
        sink.update(&second_pkt, W0, 1, None);
        assert!(ap_of(&sink, first).siblings.is_empty());
        assert!(ap_of(&sink, second).siblings.is_empty());
    }

    #[test]
    fn siblings_two_bytes_two_bits_matches() {
        let mut sink = OfflineSink::new();
        let first = "02:bb:cc:00:ee:ff";
        let second = "00:bb:cc:01:ee:ff";
        let mut first_pkt = beacon(first);
        let elements = elements_of(&mut first_pkt);
        elements.channel = Some(11);
        sink.update(&first_pkt, W0, 1, None);
        let mut second_pkt = beacon(second);
        let elements = elements_of(&mut second_pkt);
        elements.channel = Some(11);
        sink.update(&second_pkt, W0, 1, None);
        assert_eq!(ap_of(&sink, first).siblings, vec![bssid_key(second)]);
    }

    #[test]
    fn siblings_one_byte_many_bits_matches() {
        let mut sink = OfflineSink::new();
        let first = "00:bb:cc:dd:ee:ff";
        let second = "3f:bb:cc:dd:ee:ff";
        let mut first_pkt = beacon(first);
        let elements = elements_of(&mut first_pkt);
        elements.channel = Some(2);
        sink.update(&first_pkt, W0, 1, None);
        let mut second_pkt = beacon(second);
        let elements = elements_of(&mut second_pkt);
        elements.channel = Some(2);
        sink.update(&second_pkt, W0, 1, None);
        assert_eq!(ap_of(&sink, first).siblings, vec![bssid_key(second)]);
    }

    #[test]
    fn siblings_too_divergent_no_match() {
        let mut sink = OfflineSink::new();
        let first = "aa:bb:cc:dd:ee:00";
        let second = "aa:bb:cc:dd:e9:03";
        let mut first_pkt = beacon(first);
        let elements = elements_of(&mut first_pkt);
        elements.channel = Some(44);
        sink.update(&first_pkt, W0, 1, None);
        let mut second_pkt = beacon(second);
        let elements = elements_of(&mut second_pkt);
        elements.channel = Some(44);
        sink.update(&second_pkt, W0, 1, None);
        assert!(ap_of(&sink, first).siblings.is_empty());
    }

    #[test]
    fn siblings_three_way_cluster() {
        let mut sink = OfflineSink::new();
        for bssid in ["aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:03", "aa:bb:cc:dd:ee:05"] {
            let mut pkt = beacon(bssid);
            let elements = elements_of(&mut pkt);
            elements.channel = Some(6);
            sink.update(&pkt, W0, 1, None);
        }
        let mut siblings = ap_of(&sink, "aa:bb:cc:dd:ee:02").siblings;
        siblings.sort();
        assert_eq!(siblings, vec![bssid_key("aa:bb:cc:dd:ee:03"), bssid_key("aa:bb:cc:dd:ee:05")]);
    }

    #[test]
    fn siblings_channel_change_drops_stale_link() {
        let mut sink = OfflineSink::new();
        let first = "aa:bb:cc:dd:ee:00";
        let second = "aa:bb:cc:dd:ee:02";
        let mut first_pkt = beacon(first);
        let elements = elements_of(&mut first_pkt);
        elements.channel = Some(44);
        sink.update(&first_pkt, W0, 1, None);
        let mut second_pkt = beacon(second);
        let elements = elements_of(&mut second_pkt);
        elements.channel = Some(44);
        sink.update(&second_pkt, W0, 1, None);
        assert!(!ap_of(&sink, first).siblings.is_empty());
        let mut roamed = beacon(second);
        let elements = elements_of(&mut roamed);
        elements.channel = Some(149);
        sink.update(&roamed, W0, 1, None);
        assert!(ap_of(&sink, first).siblings.is_empty());
        assert!(ap_of(&sink, second).siblings.is_empty());
    }

    // ----- forged / self MAC -----

    #[test]
    fn forged_mac_does_not_create_client_or_append_eapol() {
        let mut sink = OfflineSink::new();
        let mut beacon_pkt = beacon(BSSID);
        beacon_pkt.base.raw = vec![0u8; 36];
        let elements = elements_of(&mut beacon_pkt);
        elements.channel = Some(1);
        sink.update(&beacon_pkt, W0, 1, None);
        let forged = "02:aa:bb:cc:dd:ee";
        sink.register_forged_mac(forged);
        let pmkid = hex("ad2fad48da558cdfeb19cea25e2ce5af");
        let mut m1 = eapol(BSSID, BSSID, forged, 1);
        m1.base.raw = vec![0u8; 100];
        let fields = eapol_of(&mut m1);
        fields.nonce = Some(vec![0x01; 32]);
        fields.payload = vec![0u8; 121];
        fields.pmkid = Some(pmkid.clone());
        sink.update(&m1, W0, 1, None);
        assert!(!sink.clients.contains_key(&key(forged)));
        let hs = handshake_of(&sink, BSSID, forged);
        assert_eq!(hs.pmkid, Some(pmkid));
        assert!(hs.messages.is_empty());
    }

    #[test]
    fn forged_alias_funnels_to_own_macs() {
        let mut sink = OfflineSink::new();
        sink.register_forged_mac("aa:bb:cc:dd:ee:01");
        assert!(sink.own_macs.contains("aa:bb:cc:dd:ee:01"));
        assert_eq!(sink.forged_macs(), &sink.own_macs);
    }

    #[test]
    fn register_own_mac_keeps_it_out_of_clients() {
        let mut sink = OfflineSink::new();
        let mac = sink.register_own_mac_bytes(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(mac, "02:00:00:00:00:01");
        assert!(sink.own_macs.contains(&mac));
        assert!(!sink.clients.contains_key(&key(&mac)));
    }

    // ----- WEP / data frames / probes -----

    #[test]
    fn wep_ivs_tallied_onto_ap() {
        let mut sink = OfflineSink::new();
        let bssid = "12:22:33:44:55:66";
        let mut beacon_pkt = beacon(bssid);
        beacon_pkt.base.ssid = Some("WepAP".to_string());
        beacon_pkt.base.raw = vec![0u8; 36];
        let elements = elements_of(&mut beacon_pkt);
        elements.ssid = Some("WepAP".to_string());
        elements.encryption = "WEP".to_string();
        sink.update(&beacon_pkt, W0, 1, None);
        for iv in [vec![0x01, 0x02, 0x03], vec![0x01, 0x02, 0x03], vec![0x04, 0x05, 0x06]] {
            let mut pkt = wep_data(bssid, "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:01", iv);
            pkt.base.raw = vec![0u8; 40];
            sink.update(&pkt, W0, 1, None);
        }
        let ap = ap_of(&sink, bssid);
        assert!(ap.wep.is_some());
        assert_eq!(ap.wep.map(|stats| stats.unique_ivs), Some(2));
        assert_eq!(client_of(&sink, "aa:bb:cc:dd:ee:01").bssid, Some(bssid_key(bssid)));
    }

    #[test]
    fn wep_ivs_ignored_for_non_wep_ap() {
        let mut sink = OfflineSink::new();
        let bssid = "12:22:33:44:55:66";
        let mut beacon_pkt = beacon(bssid);
        beacon_pkt.base.raw = vec![0u8; 36];
        let elements = elements_of(&mut beacon_pkt);
        elements.encryption = "WPA2".to_string();
        sink.update(&beacon_pkt, W0, 1, None);
        let mut pkt =
            wep_data(bssid, "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:01", vec![0x01, 0x02, 0x03]);
        pkt.base.raw = vec![0u8; 40];
        sink.update(&pkt, W0, 1, None);
        assert!(ap_of(&sink, bssid).wep.is_none());
    }

    #[test]
    fn a_data_frame_registers_its_client_under_the_bssid() {
        let mut sink = OfflineSink::new();
        let sta = "8e:11:22:33:44:55";
        sink.update(&beacon(BSSID), W0, 1, None);
        sink.update(&data_frame(BSSID, sta, sta, true, false), W0, 1, None);
        assert!(sink.clients.contains_key(&key(sta)));
        assert_eq!(client_of(&sink, sta).bssid, Some(bssid_key(BSSID)));
    }

    #[test]
    fn a_data_frame_registers_its_client_before_the_ap_beacons() {
        let mut sink = OfflineSink::new();
        let sta = "8e:11:22:33:44:55";
        sink.update(&data_frame("3c:1f:6d:9a:22:41", sta, sta, true, false), W0, 1, None);
        assert!(sink.clients.contains_key(&key(sta)));
    }

    #[test]
    fn a_probe_request_registers_its_client() {
        let mut sink = OfflineSink::new();
        let sta = "8e:11:22:33:44:55";
        sink.update(&probe_req("3c:1f:6d:9a:22:41", sta, Some("Some_SSID")), W0, 1, None);
        assert!(sink.clients.contains_key(&key(sta)));
    }

    #[test]
    fn a_broadcast_probe_request_records_its_ssid() {
        let mut sink = OfflineSink::new();
        let sta = "8e:11:22:33:44:55";
        sink.update(&probe_req("ff:ff:ff:ff:ff:ff", sta, Some("Home_SSID")), W0, 1, None);
        sink.update(&probe_req("ff:ff:ff:ff:ff:ff", sta, Some("Cafe_SSID")), W0, 1, None);
        assert!(sink.probed_ssids.contains("Home_SSID"));
        assert!(sink.probed_ssids.contains("Cafe_SSID"));
        assert_eq!(sink.probed_ssids.len(), 2);
    }

    #[test]
    fn probed_ssids_ignore_empty_and_hidden() {
        let mut sink = OfflineSink::new();
        let sta = "8e:11:22:33:44:55";
        sink.update(&probe_req("ff:ff:ff:ff:ff:ff", sta, Some("")), W0, 1, None);
        sink.update(&probe_req("ff:ff:ff:ff:ff:ff", sta, None), W0, 1, None);
        sink.update(&beacon(BSSID), W0, 1, None);
        assert!(sink.probed_ssids.is_empty());
    }

    #[test]
    fn an_assoc_request_binds_to_an_ap_we_have_not_beaconed() {
        let mut sink = OfflineSink::new();
        let other = "3c:1f:6d:9a:22:41";
        let sta = "8e:11:22:33:44:55";
        sink.update(&assoc_req(other, sta, None, Some("Real_Net")), W0, 1, None);
        assert_eq!(client_of(&sink, sta).bssid, Some(bssid_key(other)));
    }

    #[test]
    fn to_ds_client_is_sender_not_addr3_da() {
        let mut sink = OfflineSink::new();
        let client = "12:22:33:44:55:66";
        let far_da = "de:ad:be:ef:00:02";
        sink.update(&data_frame(BSSID, client, far_da, true, false), W0, 1, None);
        assert!(sink.clients.contains_key(&key(client)));
        assert!(!sink.clients.contains_key(&key(far_da)));
        assert_eq!(client_of(&sink, client).bssid, Some(bssid_key(BSSID)));
    }

    #[test]
    fn group_mac_destination_is_not_a_client() {
        let mut sink = OfflineSink::new();
        let upstream = "de:ad:be:ef:00:01";
        for group in ["33:33:00:00:00:02", "01:00:5e:7f:ff:fa", "ff:ff:ff:ff:ff:ff"] {
            sink.update(&data_frame(BSSID, upstream, group, false, true), W0, 1, None);
        }
        assert!(sink.clients.is_empty());
    }

    // ----- PMKID classification gates -----

    #[test]
    fn transition_pmkid_only_classified_via_assoc() {
        for (client_akm, expect_crackable) in [(0x02u8, true), (0x08, false)] {
            let mut sink = OfflineSink::new();
            let client = "12:22:33:44:55:66";
            let mut beacon_pkt = beacon(BSSID);
            beacon_pkt.base.raw = vec![0u8; 36];
            let elements = elements_of(&mut beacon_pkt);
            elements.encryption = "WPA2/WPA3".to_string();
            elements.wpa = Some(WpaElement {
                pairwise_cipher: None,
                akms: Vec::new(),
                akm_suites: vec![0x02, 0x08],
                vendor_akm_offered: false,
            });
            sink.update(&beacon_pkt, W0, 1, None);
            sink.update(&assoc_req(BSSID, client, Some(client_akm), None), W0, 1, None);
            let mut m1 = eapol(BSSID, BSSID, client, 1);
            m1.base.raw = vec![0u8; 100];
            let fields = eapol_of(&mut m1);
            fields.nonce = Some(vec![0x01; 32]);
            fields.pmkid = Some(vec![0x07; 16]);
            sink.update(&m1, W0, 1, None);
            let hs = handshake_of(&sink, BSSID, client);
            assert_eq!(hs.pmkid, Some(vec![0x07; 16]));
            assert_eq!(hs.pmkid_akm, Some(client_akm));
            assert_eq!(pmkid_crackable(&hs), expect_crackable);
        }
    }

    #[test]
    fn pmkid_records_m1_key_descriptor_version() {
        let mut sink = OfflineSink::new();
        let client = "12:22:33:44:55:66";
        let mut beacon_pkt = beacon(BSSID);
        beacon_pkt.base.raw = vec![0u8; 36];
        let elements = elements_of(&mut beacon_pkt);
        elements.wpa = Some(WpaElement {
            pairwise_cipher: None,
            akms: Vec::new(),
            akm_suites: vec![0x02, 0x06],
            vendor_akm_offered: false,
        });
        sink.update(&beacon_pkt, W0, 1, None);
        let mut m1 = eapol(BSSID, BSSID, client, 1);
        m1.base.raw = vec![0u8; 100];
        let fields = eapol_of(&mut m1);
        fields.nonce = Some(vec![0x01; 32]);
        fields.key_info = Some(0x008B);
        fields.pmkid = Some(vec![0x07; 16]);
        sink.update(&m1, W0, 1, None);
        let hs = handshake_of(&sink, BSSID, client);
        assert_eq!(hs.pmkid_key_descriptor_version, Some(3));
        assert_eq!(crackable_pmkid_akm(&hs), Some(6));
    }

    #[test]
    fn vendor_akm_reaches_handshake_crack_gate() {
        let mut sink = OfflineSink::new();
        let client = "12:22:33:44:55:66";
        let mut beacon_pkt = beacon(BSSID);
        beacon_pkt.base.raw = vec![0u8; 36];
        let elements = elements_of(&mut beacon_pkt);
        elements.rsn = Some(RsnElement {
            group_cipher_suite: None,
            pairwise_cipher: None,
            pairwise_cipher_suites: Vec::new(),
            pairwise_cipher_count: 0,
            akms: vec!["Vendor".to_string()],
            akm_suites: Vec::new(),
            akm_suite_count: 0,
            vendor_akm_offered: true,
            pmf_capable: false,
            pmf_required: false,
            group_management_cipher_suite: None,
        });
        elements.rsn_element_raw = Some(vec![0x30, 0x02, 0x01, 0x00]);
        sink.update(&beacon_pkt, W0, 1, None);
        let mut m1 = eapol(BSSID, BSSID, client, 1);
        m1.base.raw = vec![0u8; 100];
        let fields = eapol_of(&mut m1);
        fields.nonce = Some(vec![0x01; 32]);
        sink.update(&m1, W0, 1, None);
        let mut m2 = eapol(BSSID, client, BSSID, 2);
        m2.base.raw = vec![0x01; 100];
        let fields = eapol_of(&mut m2);
        fields.nonce = Some(vec![0x02; 32]);
        fields.mic = Some(vec![0x03; 16]);
        sink.update(&m2, W0, 1, None);
        let hs = handshake_of(&sink, BSSID, client);
        assert!(hs.vendor_akm_offered);
        assert!(hs.rsn_ie_seen);
        assert!(crackable_pairs(&hs).is_empty());
        assert_eq!(withheld_capture_label(&hs), Some("Unsupported AKM"));
    }

    #[test]
    fn wpa1_akm_reaches_handshake_crack_gate() {
        for (encryption, akm_name, akm, verdict, label) in [
            ("WPA-EAP-TKIP", "EAP", 1u8, CrackVerdict::Uncrackable, Some("EAP/Enterprise")),
            ("WPA-PSK-TKIP", "PSK", 2, CrackVerdict::Crackable, None),
        ] {
            let mut sink = OfflineSink::new();
            let client = "12:22:33:44:55:66";
            let mut beacon_pkt = beacon(BSSID);
            beacon_pkt.base.raw = vec![0u8; 36];
            let elements = elements_of(&mut beacon_pkt);
            elements.encryption = encryption.to_string();
            elements.wpa = Some(WpaElement {
                pairwise_cipher: None,
                akms: vec![akm_name.to_string()],
                akm_suites: vec![akm],
                vendor_akm_offered: false,
            });
            sink.update(&beacon_pkt, W0, 1, None);
            let mut m1 = eapol(BSSID, BSSID, client, 1);
            m1.base.raw = vec![0u8; 100];
            let fields = eapol_of(&mut m1);
            fields.nonce = Some(vec![0x01; 32]);
            sink.update(&m1, W0, 1, None);
            let mut m2 = eapol(BSSID, client, BSSID, 2);
            m2.base.raw = vec![0x01; 100];
            let fields = eapol_of(&mut m2);
            fields.nonce = Some(vec![0x02; 32]);
            fields.mic = Some(vec![0x03; 16]);
            sink.update(&m2, W0, 1, None);
            let hs = handshake_of(&sink, BSSID, client);
            assert_eq!(hs.akm_offered, vec![akm]);
            assert!(!hs.rsn_ie_seen);
            assert_eq!(eapol_verdict(None, &hs), verdict);
            assert_eq!(uncrackable_label(None, &hs), label);
        }
    }

    #[test]
    fn real_client_creates_handshake_with_eapol_frames() {
        let mut sink = OfflineSink::new();
        let client = "12:22:33:44:55:66";
        let mut beacon_pkt = beacon(BSSID);
        beacon_pkt.base.raw = vec![0u8; 36];
        let elements = elements_of(&mut beacon_pkt);
        elements.channel = Some(1);
        sink.update(&beacon_pkt, W0, 1, None);
        let mut m1 = eapol(BSSID, BSSID, client, 1);
        m1.base.raw = vec![0u8; 100];
        let fields = eapol_of(&mut m1);
        fields.nonce = Some(vec![0x01; 32]);
        sink.update(&m1, W0, 1, None);
        assert!(sink.clients.contains_key(&key(client)));
        assert_eq!(handshake_of(&sink, BSSID, client).messages.len(), 1);
    }

    #[test]
    fn wpa3_and_pmf_flags_propagate_and_refresh() {
        let mut sink = OfflineSink::new();
        let mut first = beacon(BSSID);
        first.base.ssid = Some("SAE".to_string());
        let elements = elements_of(&mut first);
        elements.ssid = Some("SAE".to_string());
        elements.encryption = "WPA3".to_string();
        elements.wpa3 = true;
        elements.rsn = Some(pmf_rsn(true, true));
        sink.update(&first, W0, 1, None);
        let ap = ap_of(&sink, BSSID);
        assert!(ap.wpa3 && !ap.transition_mode && ap.pmf_capable && ap.pmf_required);
        let mut second = beacon(BSSID);
        second.base.ssid = Some("SAE".to_string());
        second.base.rssi = -42;
        let elements = elements_of(&mut second);
        elements.ssid = Some("SAE".to_string());
        elements.encryption = "WPA3".to_string();
        elements.wpa3 = true;
        elements.transition_mode = true;
        elements.rsn = Some(pmf_rsn(true, false));
        sink.update(&second, W0, 1, None);
        let ap = ap_of(&sink, BSSID);
        assert!(ap.transition_mode && !ap.pmf_required);
    }

    #[test]
    fn decloak_via_assoc_req_and_method_not_overwritten() {
        let mut sink = OfflineSink::new();
        let bssid = "12:22:33:44:55:66";
        let mut hidden = beacon(bssid);
        hidden.base.ssid = None;
        hidden.base.ssid_bytes = Some(Vec::new());
        let elements = elements_of(&mut hidden);
        elements.ssid = None;
        elements.ssid_bytes = Some(Vec::new());
        sink.update(&hidden, W0, 1, None);
        sink.update(&assoc_req(bssid, "aa:aa:aa:aa:aa:aa", None, Some("TestSSID")), W0, 1, None);
        sink.update(&assoc_resp(bssid, "aa:aa:aa:aa:aa:aa", Some(0), false), W0, 1, None);
        let ap = ap_of(&sink, bssid);
        assert_eq!(ap.ssid.as_deref(), Some("TestSSID"));
        assert_eq!(ap.decloak_method.as_deref(), Some("assoc_req"));
        sink.update(&probe_resp(bssid, Some("TestSSID")), W0, 1, None);
        // First method wins.
        assert_eq!(ap_of(&sink, bssid).decloak_method.as_deref(), Some("assoc_req"));
    }

    #[test]
    fn guessid_is_the_alphabetically_first_named_sibling() {
        let mut sink = OfflineSink::new();
        let hidden_bssid = bssid_key("aa:bb:cc:dd:ee:00");
        let mut hidden = AccessPoint::new(hidden_bssid);
        hidden.channel = Channel::new(6);
        hidden.siblings = vec![
            bssid_key("aa:bb:cc:dd:ee:01"),
            bssid_key("aa:bb:cc:dd:ee:02"),
            bssid_key("aa:bb:cc:dd:ee:03"),
        ];
        for (mac, ssid, beacons) in [
            ("aa:bb:cc:dd:ee:01", Some("Quiet"), 3u64),
            ("aa:bb:cc:dd:ee:02", Some("Loud"), 90),
            ("aa:bb:cc:dd:ee:03", None, 500),
        ] {
            let mut ap = AccessPoint::new(bssid_key(mac));
            ap.ssid = ssid.map(str::to_string);
            if let Some(ssid) = ssid {
                ap.ssid_bytes = Some(SsidBytes::new(ssid.as_bytes()));
                ap.finalize_ssid();
            }
            ap.beacons = beacons;
            sink.access_points.insert(ap.bssid, ap);
        }
        sink.access_points.insert(hidden_bssid, hidden.clone());
        assert_eq!(sink.guessid(&hidden), "Loud");
    }

    // ----- SAE commits (tests/wlan/test_sink_sae.py) -----

    const STATION: &str = "02:00:00:00:00:02";
    const CARD: &str = "wlan0";

    fn sae_beacon(sae_pwe: SaePwe) -> Packet {
        let mut pkt = beacon(BSSID);
        let elements = elements_of(&mut pkt);
        elements.encryption = "WPA3".to_string();
        elements.sae_pwe = sae_pwe;
        pkt
    }

    fn fixed_pattern(seed: u8, width: usize) -> Vec<u8> {
        (0..width).map(|index| if index % 2 == 0 { seed } else { seed ^ 0xff }).collect()
    }

    fn commit_frame(
        sender: &str,
        receiver: &str,
        scalar: u64,
        status: u16,
        group: SaeGroup,
    ) -> Vec<u8> {
        let sender_bytes = str_to_mac(sender).unwrap();
        let receiver_bytes = str_to_mac(receiver).unwrap();
        let bssid_bytes = str_to_mac(BSSID).unwrap();
        let mut frame =
            mac_header([0xb0, 0x00], &receiver_bytes, &sender_bytes, &bssid_bytes, [0, 0]);
        frame.extend_from_slice(&AUTH_SAE.to_le_bytes());
        frame.extend_from_slice(&AUTH_TR_SEQ_SAE_COMMIT.to_le_bytes());
        frame.extend_from_slice(&status.to_le_bytes());
        frame.extend_from_slice(&group.as_u16().to_le_bytes());
        let width = group.prime_length();
        let mut scalar_bytes = vec![0u8; width];
        scalar_bytes[width - 8..].copy_from_slice(&scalar.to_be_bytes());
        frame.extend_from_slice(&scalar_bytes);
        frame.extend_from_slice(&fixed_pattern(0x00, width));
        frame.extend_from_slice(&fixed_pattern(0xde, width));
        frame
    }

    fn feed_commit(sink: &mut OfflineSink, frame: &[u8]) {
        let parsed = WlanFrameParser::parse_80211_frame(frame, 0).expect("SAE commit parses");
        sink.update(&parsed, CARD, 1, None);
    }

    fn scalar_key(scalar: u64) -> String {
        format!("{scalar:064x}")
    }

    #[test]
    fn an_ap_commit_is_kept_keyed_by_its_scalar() {
        let mut sink = OfflineSink::new();
        sink.update(&sae_beacon(SaePwe::HuntAndPeckOnly), CARD, 1, None);
        feed_commit(&mut sink, &commit_frame(BSSID, STATION, 0x1234, 126, SaeGroup::P256));
        let ap = ap_of(&sink, BSSID);
        let keys: Vec<&String> = ap.sae_commits.keys().collect();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0], &scalar_key(0x1234));
        let commit = &ap.sae_commits[&scalar_key(0x1234)];
        assert_eq!(commit.method, SaeCommitStatus::HashToElement);
        assert_eq!(commit.group, SaeGroup::P256);
        assert_eq!(commit.sender, str_to_mac(BSSID).unwrap());
        assert_eq!(commit.receiver, str_to_mac(STATION).unwrap());
    }

    #[test]
    fn a_retransmitted_commit_collapses_onto_the_first() {
        let mut sink = OfflineSink::new();
        sink.update(&sae_beacon(SaePwe::HuntAndPeckOnly), CARD, 1, None);
        for _ in 0..3 {
            feed_commit(&mut sink, &commit_frame(BSSID, STATION, 0x1234, 126, SaeGroup::P256));
        }
        assert_eq!(ap_of(&sink, BSSID).sae_commits.len(), 1);
    }

    #[test]
    fn a_hunting_and_pecking_commit_is_kept_too() {
        let mut sink = OfflineSink::new();
        sink.update(&sae_beacon(SaePwe::HuntAndPeckOnly), CARD, 1, None);
        feed_commit(&mut sink, &commit_frame(BSSID, STATION, 0x4321, 0, SaeGroup::P256));
        assert_eq!(
            ap_of(&sink, BSSID).sae_commits[&scalar_key(0x4321)].method,
            SaeCommitStatus::HuntAndPeck
        );
    }

    #[test]
    fn a_commit_in_another_group_is_kept_too() {
        let mut sink = OfflineSink::new();
        sink.update(&sae_beacon(SaePwe::HuntAndPeckOnly), CARD, 1, None);
        feed_commit(&mut sink, &commit_frame(BSSID, STATION, 0x5678, 126, SaeGroup::P384));
        assert_eq!(ap_of(&sink, BSSID).sae_commits[&scalar_key(0x5678)].group, SaeGroup::P384);
    }

    #[test]
    fn a_stations_own_commit_is_ignored() {
        let mut sink = OfflineSink::new();
        sink.update(&sae_beacon(SaePwe::HuntAndPeckOnly), CARD, 1, None);
        let station_frame = commit_frame(STATION, BSSID, 0x9999, 126, SaeGroup::P256);
        feed_commit(&mut sink, &station_frame);
        assert!(ap_of(&sink, BSSID).sae_commits.is_empty());
    }

    #[test]
    fn commits_from_an_unknown_ap_are_dropped() {
        let mut sink = OfflineSink::new();
        feed_commit(&mut sink, &commit_frame(BSSID, STATION, 0x1234, 126, SaeGroup::P256));
        assert!(!sink.access_points.contains_key(&bssid_key(BSSID)));
    }

    #[test]
    fn the_stored_commits_are_capped() {
        let mut sink = OfflineSink::new();
        sink.update(&sae_beacon(SaePwe::HuntAndPeckOnly), CARD, 1, None);
        for scalar in 1..=(OfflineSink::SAE_COMMITS_MAX as u64 + 4) {
            feed_commit(&mut sink, &commit_frame(BSSID, STATION, scalar, 126, SaeGroup::P256));
        }
        assert_eq!(ap_of(&sink, BSSID).sae_commits.len(), OfflineSink::SAE_COMMITS_MAX);
    }

    #[test]
    fn only_a_frame_that_shows_h2e_updates_sae_pwe() {
        let mut sink = OfflineSink::new();
        sink.update(&sae_beacon(SaePwe::HuntAndPeckOnly), CARD, 1, None);
        assert_eq!(ap_of(&sink, BSSID).sae_pwe, SaePwe::HuntAndPeckOnly);
        for (advertised, expected) in [
            (SaePwe::Both, SaePwe::Both),
            (SaePwe::HuntAndPeckOnly, SaePwe::Both),
            (SaePwe::HashToElementOnly, SaePwe::HashToElementOnly),
        ] {
            sink.update(&sae_beacon(advertised), CARD, 1, None);
            assert_eq!(ap_of(&sink, BSSID).sae_pwe, expected);
        }
    }

    #[test]
    fn commit_statuses_to_and_from_the_ap_are_observed() {
        let mut sink = OfflineSink::new();
        sink.update(&sae_beacon(SaePwe::HuntAndPeckOnly), CARD, 1, None);
        feed_commit(&mut sink, &commit_frame(STATION, BSSID, 0x1111, 0, SaeGroup::P256));
        feed_commit(&mut sink, &commit_frame(BSSID, STATION, 0x2222, 127, SaeGroup::P256));
        let ap = ap_of(&sink, BSSID);
        assert!(ap.observed_sae_methods.contains(&SaeCommitStatus::HuntAndPeck));
        assert!(ap.observed_sae_methods.contains(&SaeCommitStatus::HashToElementPublicKey));
        assert_eq!(ap.observed_sae_methods.len(), 2);
    }

    #[test]
    fn commits_to_or_from_our_own_mac_are_not_observed() {
        let mut sink = OfflineSink::new();
        sink.update(&sae_beacon(SaePwe::HuntAndPeckOnly), CARD, 1, None);
        sink.register_own_mac(STATION);
        feed_commit(&mut sink, &commit_frame(BSSID, STATION, 0x3333, 126, SaeGroup::P256));
        assert!(ap_of(&sink, BSSID).observed_sae_methods.is_empty());
    }

    fn evil_twin_beacon(bssid: &str, ssid: &str, channel: u8) -> Vec<u8> {
        let bssid_bytes = str_to_mac(bssid).expect("bssid");
        let mut frame = vec![0x80, 0x00, 0x00, 0x00];
        frame.extend_from_slice(&[0xff; 6]);
        frame.extend_from_slice(&bssid_bytes);
        frame.extend_from_slice(&bssid_bytes);
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&[0u8; 8]);
        frame.extend_from_slice(&100u16.to_le_bytes());
        frame.extend_from_slice(&0x0411u16.to_le_bytes());
        frame.extend_from_slice(&ssid_ie(ssid.as_bytes()));
        frame.extend_from_slice(&rates_ie(i32::from(channel)));
        frame.extend_from_slice(&ds_param_ie(i32::from(channel)));
        frame.extend_from_slice(&generic_rsn_ie());
        frame
    }

    fn evil_twin_m2(bssid: &str, client: &str, replay: u64, snonce: &[u8]) -> Vec<u8> {
        let bssid_bytes = str_to_mac(bssid).expect("bssid");
        let client_bytes = str_to_mac(client).expect("client");
        let payload = eapol_key(0x010A, 0, replay, snonce, &generic_rsn_ie(), &[0x11; 16])
            .expect("m2 payload");
        let mut frame = data_header(true, &bssid_bytes, &client_bytes);
        frame.extend_from_slice(&LLC_SNAP_EAPOL);
        frame.extend_from_slice(&payload);
        frame
    }

    #[test]
    fn record_injected_m1_pairs_with_real_m2() {
        let mut sink = OfflineSink::new();
        let beacon = evil_twin_beacon(BSSID, "GL-Test", 11);
        let parsed = WlanFrameParser::parse_80211_frame(&beacon, -40).expect("beacon parses");
        sink.update(&parsed, "card0", 11, None);
        let ap = ap_of(&sink, BSSID);
        assert_eq!(ap.akm_suites, vec![2]);
        assert_eq!(ap.last_beacon_frame.as_deref(), Some(beacon.as_slice()));

        let m1 = eapol_m1(
            &str_to_mac(BSSID).expect("bssid"),
            &str_to_mac("02:aa:bb:cc:dd:ee").expect("client"),
            &[0xaa; 32],
            1,
        )
        .expect("m1");
        sink.record_injected_eapol(&m1);
        let m2 = evil_twin_m2(BSSID, "02:aa:bb:cc:dd:ee", 1, &[0x02; 32]);
        let parsed_m2 = WlanFrameParser::parse_80211_frame(&m2, -40).expect("m2 parses");
        sink.update(&parsed_m2, "card0", 11, None);

        let hs = handshake_of(&sink, BSSID, "02:aa:bb:cc:dd:ee");
        let msg_nums: BTreeSet<u8> = hs.messages.iter().map(|message| message.msg_num).collect();
        assert_eq!(msg_nums, BTreeSet::from([1, 2]));
        assert!(!crackable_pairs(&hs).is_empty());
    }

    #[test]
    fn m2_pairs_with_the_resent_m1_whose_replay_counter_it_echoes() {
        let mut sink = OfflineSink::new();
        let beacon = evil_twin_beacon(BSSID, "GL-Test", 11);
        let parsed = WlanFrameParser::parse_80211_frame(&beacon, -40).expect("beacon parses");
        sink.update(&parsed, "card0", 11, None);
        let bssid_bytes = str_to_mac(BSSID).expect("bssid");
        let client_bytes = str_to_mac("02:aa:bb:cc:dd:ee").expect("client");
        let anonce = [0xaa; 32];
        for replay in 1..=4 {
            let m1 = eapol_m1(&bssid_bytes, &client_bytes, &anonce, replay).expect("m1");
            sink.record_injected_eapol(&m1);
        }
        let m2 = evil_twin_m2(BSSID, "02:aa:bb:cc:dd:ee", 3, &[0x02; 32]);
        let parsed_m2 = WlanFrameParser::parse_80211_frame(&m2, -40).expect("m2 parses");
        sink.update(&parsed_m2, "card0", 11, None);

        let hs = handshake_of(&sink, BSSID, "02:aa:bb:cc:dd:ee");
        let pairs = crackable_pairs(&hs);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].anonce_frame.replay_hex, "0000000000000003");
    }

    #[test]
    fn record_injected_beacon_reuses_the_beacon_handler() {
        let mut sink = OfflineSink::new();
        let beacon = evil_twin_beacon(BSSID, "GL-Test", 11);
        let twin_bssid = str_to_mac("02:00:00:00:00:02").expect("twin bssid");
        let twin = beacon_clone(&beacon, 1, Some(&twin_bssid)).expect("clone");
        sink.record_injected_beacon(&twin, "card0", 1);
        let ap = ap_of(&sink, "02:00:00:00:00:02");
        assert_eq!(ap.ssid.as_deref(), Some("GL-Test"));
        assert_eq!(ap.channel.get(), 1);
        assert_eq!(ap.akm_suites, vec![2]);
        assert_eq!(ap.beacons, 1);
    }

    fn hex(value: &str) -> Vec<u8> {
        (0..value.len() / 2)
            .map(|index| u8::from_str_radix(&value[2 * index..2 * index + 2], 16).expect("hex"))
            .collect()
    }
}
