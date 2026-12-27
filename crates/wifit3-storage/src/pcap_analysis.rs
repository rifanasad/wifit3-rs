//! Handshake PCAP export and offline capture analysis, mirrored from the
//! analysis half of `persist/pcap.py`.
//!
//! `HandshakePcaps` writes one classic pcap per 4-way (beacon plus its frames)
//! and rewrites it as the handshake gains frames. `read_handshakes` turns saved
//! pcaps into crackable 4-ways, and `read_access_points` replays a capture
//! through [`OfflineSink`] to rebuild APs, handshakes and decloaked SSIDs with
//! the file's frame timestamps.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use wifit3_crypto::hc22000_format::{Hc22000Line, parse_hc22000};
use wifit3_protocol::packet::{Packet, PacketBody};
use wifit3_protocol::parser::WlanFrameParser;
use wifit3_protocol::wpa_psk::psk_matches;
use wifit3_types::models::{
    AccessPoint, CrackablePair, EapolHandshake, HandshakeMessage, handshake_messages, hc22000_line,
    messages_label,
};
use wifit3_types::newtypes::{Bssid, MacAddress, SsidBytes};

use crate::fresh_capture_path;
use crate::pcap::{PcapFrame, read_pcap, write_pcap};
use crate::sink::OfflineSink;

/// One 4-way of one client (one ANonce): its frames in arrival order and the
/// AP's beacon.
#[derive(Debug, Clone, PartialEq)]
pub struct FourWayHandshake {
    pub bssid: Bssid,
    pub client_mac: MacAddress,
    pub ssid: String,
    pub beacon: Vec<u8>,
    pub decloak_reveal_frame: Option<Vec<u8>>,
    pub messages: Vec<HandshakeMessage>,
    /// The crackable pair is M2+M3 / M3+M4 / M1+M4: the AP accepted the M2.
    pub authorized: bool,
    /// The pair's `WPA*02`/`04` line; `None` without an SSID.
    pub hashline: Option<Hc22000Line>,
}

impl FourWayHandshake {
    pub fn from_pair(
        hs: &EapolHandshake,
        pair: &CrackablePair,
        ssid: &str,
        ssid_bytes: &[u8],
        decloak_reveal_frame: Option<&[u8]>,
    ) -> Self {
        let second = pair.anonce_frame.msg_num.max(pair.mic_frame.msg_num);
        let hashline = if ssid_bytes.is_empty() {
            None
        } else {
            parse_hc22000(&hc22000_line(ssid_bytes, hs, pair))
        };
        Self {
            bssid: hs.bssid,
            client_mac: hs.client_mac,
            ssid: ssid.to_string(),
            beacon: hs.beacon_frame.clone().unwrap_or_default(),
            decloak_reveal_frame: decloak_reveal_frame.map(<[u8]>::to_vec),
            messages: handshake_messages(hs, pair),
            authorized: second > 2,
            hashline,
        }
    }

    pub fn first_seen(&self) -> f64 {
        self.messages.first().map_or(0.0, |message| message.timestamp)
    }

    pub fn messages_label(&self) -> String {
        messages_label(&self.messages)
    }

    /// True if the passphrase (or 64-hex raw PMK) cracks this 4-way.
    pub fn matches_psk(&self, psk: &str) -> bool {
        self.hashline.as_ref().is_some_and(|line| psk_matches(psk, line))
    }

    /// The beacon, then every frame, as a pcap at `path`; returns the frame count.
    pub fn write(&self, path: &Path) -> io::Result<usize> {
        let first_seen = self.first_seen();
        let mut records: Vec<(&[u8], f64)> = vec![(self.beacon.as_slice(), first_seen)];
        if let Some(reveal) = self.decloak_reveal_frame.as_deref() {
            records.push((reveal, first_seen));
        }
        records.extend(
            self.messages.iter().map(|message| (message.raw.as_slice(), message.timestamp)),
        );
        write_pcap(path, &records)
    }
}

/// One pcap per handshake: the beacon and every frame of its 4-way. Rewrites
/// the pcap when the handshake gains frames, for the handshakes written this
/// session.
#[derive(Debug, Clone, Default)]
pub struct HandshakePcaps {
    /// `(bssid, client_mac, anonce) -> (pcap_path, num_messages)`
    written: BTreeMap<(Bssid, MacAddress, Vec<u8>), (PathBuf, usize)>,
}

impl HandshakePcaps {
    pub fn new() -> Self {
        Self::default()
    }

    /// Writes or rewrites the client's handshakes that gained frames; returns
    /// the paths written. `captures_dir` replaces the baseline's global
    /// `Config.captures_dir`, and `now_epoch` the baseline `fresh_path` default.
    pub fn save(
        &mut self,
        ap: &AccessPoint,
        client_mac: &str,
        captures_dir: &Path,
        now_epoch: i64,
    ) -> Vec<PathBuf> {
        let Ok(client_key) = MacAddress::parse(client_mac) else {
            return Vec::new();
        };
        let Some(hs) = ap.handshakes.get(&client_key) else {
            return Vec::new();
        };
        let ssid = ap.ssid.as_deref().unwrap_or("");
        let ssid_bytes = ap.ssid_bytes.as_ref().map(SsidBytes::as_bytes).unwrap_or(&[]);
        let mut written = Vec::new();
        for (anonce, pair) in hs.valid_pairs_by_instance() {
            let handshake = FourWayHandshake::from_pair(
                hs,
                &pair,
                ssid,
                ssid_bytes,
                ap.decloak_reveal_frame.as_deref(),
            );
            let key = (ap.bssid, client_key, anonce);
            let path = match self.written.get(&key) {
                Some((path, frame_count)) => {
                    if handshake.messages.len() <= *frame_count {
                        continue;
                    }
                    path.clone()
                }
                None => fresh_capture_path(
                    captures_dir,
                    ap.ssid.as_deref(),
                    &ap.bssid.to_string(),
                    "_handshake.pcap",
                    now_epoch,
                ),
            };
            if handshake.write(&path).is_err() {
                continue;
            }
            self.written.insert(key, (path.clone(), handshake.messages.len()));
            written.push(path);
        }
        written
    }
}

/// Every 4-way of the AP in its pcaps, newest first. A frame in several pcaps
/// is read once: a pcap saved before one-pcap-per-handshake holds every earlier
/// frame of its client.
pub fn read_handshakes<P: AsRef<Path>>(
    bssid: &str,
    ssid: Option<&str>,
    paths: &[P],
) -> Vec<FourWayHandshake> {
    let Ok(bssid_key) = Bssid::parse(bssid) else {
        return Vec::new();
    };
    let target_bssid = bssid_key.to_string();
    let mut timestamps: Vec<PcapFrame> = Vec::new();
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    for path in paths {
        for (frame, timestamp) in read_pcap(path.as_ref()) {
            if seen.insert(frame.clone()) {
                timestamps.push((frame, timestamp));
            }
        }
    }
    let mut order: Vec<usize> = (0..timestamps.len()).collect();
    order.sort_by(|&left, &right| timestamps[left].1.total_cmp(&timestamps[right].1));

    let mut beacon: Option<Packet> = None;
    let mut reveal_packet: Option<Packet> = None;
    let mut by_client: Vec<(MacAddress, EapolHandshake)> = Vec::new();
    let mut client_index: BTreeMap<MacAddress, usize> = BTreeMap::new();
    for index in order {
        let (frame, timestamp) = &timestamps[index];
        let Some(packet) = WlanFrameParser::parse_80211_frame(frame, 0) else {
            continue;
        };
        if packet.base.bssid != target_bssid {
            continue;
        }
        match &packet.body {
            PacketBody::Beacon { .. } => beacon = Some(packet),
            PacketBody::ProbeResponse { .. } | PacketBody::AssocRequest { .. } => {
                if packet.base.ssid.as_deref().is_some_and(|value| !value.is_empty()) {
                    reveal_packet = Some(packet);
                }
            }
            PacketBody::Eapol(data)
                if data.replay_counter.as_ref().is_some_and(|replay| !replay.is_empty()) =>
            {
                let Some(client_mac) = packet.client_mac() else {
                    continue;
                };
                if client_mac.is_empty() {
                    continue;
                }
                let Ok(client_key) = MacAddress::parse(&client_mac) else {
                    continue;
                };
                let slot = match client_index.get(&client_key) {
                    Some(slot) => *slot,
                    None => {
                        let slot = by_client.len();
                        by_client.push((client_key, EapolHandshake::new(bssid_key, client_key)));
                        client_index.insert(client_key, slot);
                        slot
                    }
                };
                if let Ok(message) = HandshakeMessage::from_packet(&packet, data.akm, *timestamp) {
                    by_client[slot].1.messages.push(message);
                }
            }
            _ => {}
        }
    }
    let Some(beacon_packet) = beacon else {
        return Vec::new();
    };

    let mut decloak_reveal_frame: Option<Vec<u8>> = None;
    let resolved_ssid: String;
    let resolved_ssid_bytes: Vec<u8>;
    if beacon_packet.base.ssid.is_some() && beacon_packet.base.ssid_bytes.is_some() {
        resolved_ssid = beacon_packet.base.ssid.clone().unwrap_or_default();
        resolved_ssid_bytes = beacon_packet.base.ssid_bytes.clone().unwrap_or_default();
    } else if let Some(reveal) = reveal_packet
        .as_ref()
        .filter(|packet| packet.base.ssid.is_some() && packet.base.ssid_bytes.is_some())
    {
        resolved_ssid = reveal.base.ssid.clone().unwrap_or_default();
        resolved_ssid_bytes = reveal.base.ssid_bytes.clone().unwrap_or_default();
        decloak_reveal_frame = Some(reveal.base.raw.clone());
    } else {
        resolved_ssid = ssid.unwrap_or("").to_string();
        resolved_ssid_bytes = resolved_ssid.as_bytes().to_vec();
    }

    let beacon_raw = beacon_packet.base.raw.clone();
    let (beacon_akm_suites, beacon_vendor_akm_offered, beacon_rsn_ie_seen) =
        match &beacon_packet.body {
            PacketBody::Beacon { elements } => (
                elements.akm_suites(),
                elements.vendor_akm_offered(),
                elements.rsn_element_raw.is_some(),
            ),
            _ => (Vec::new(), false, false),
        };

    let mut handshakes = Vec::new();
    for (_, mut hs) in by_client {
        hs.beacon_frame = Some(beacon_raw.clone());
        hs.akm_offered = beacon_akm_suites.clone();
        hs.vendor_akm_offered = beacon_vendor_akm_offered;
        hs.rsn_ie_seen = beacon_rsn_ie_seen;
        for pair in hs.valid_pairs_by_instance().values() {
            handshakes.push(FourWayHandshake::from_pair(
                &hs,
                pair,
                &resolved_ssid,
                &resolved_ssid_bytes,
                decloak_reveal_frame.as_deref(),
            ));
        }
    }
    handshakes.sort_by(|left, right| right.first_seen().total_cmp(&left.first_seen()));
    handshakes
}

/// Every AP in the capture with its handshakes and PMKIDs, stamped with the
/// file's frame times. A hidden AP's SSID comes from the last probe response
/// or association request in the capture.
pub fn read_access_points(
    name: &str,
    frames: impl IntoIterator<Item = PcapFrame>,
) -> Vec<AccessPoint> {
    let mut sink = OfflineSink::new();
    let mut probe_response_by_bssid: BTreeMap<Bssid, Vec<u8>> = BTreeMap::new();
    let mut reveal_packet_by_bssid: BTreeMap<Bssid, Packet> = BTreeMap::new();
    for (frame, timestamp) in frames {
        let Some(packet) = WlanFrameParser::parse_80211_frame(&frame, 0) else {
            continue;
        };
        sink.update(&packet, name, 1, Some(timestamp));
        let Ok(bssid_key) = Bssid::parse(&packet.base.bssid) else {
            continue;
        };
        if matches!(packet.body, PacketBody::ProbeResponse { .. }) {
            probe_response_by_bssid.entry(bssid_key).or_insert_with(|| packet.base.raw.clone());
        }
        if matches!(packet.body, PacketBody::ProbeResponse { .. } | PacketBody::AssocRequest { .. })
            && packet.base.ssid.as_deref().is_some_and(|value| !value.is_empty())
        {
            reveal_packet_by_bssid.insert(bssid_key, packet);
        }
    }
    let mut access_points = sink.get_access_points();
    for ap in &mut access_points {
        if ap.is_hidden() {
            if let Some(packet) = reveal_packet_by_bssid.get(&ap.bssid) {
                sink.decloak(
                    ap,
                    packet.base.ssid.as_deref(),
                    packet.label(),
                    packet.base.ssid_bytes.as_deref(),
                    Some(packet.base.raw.as_slice()),
                );
            }
        }
        if let Some(probe_raw) = probe_response_by_bssid.get(&ap.bssid) {
            for handshake in ap.handshakes.values_mut() {
                if handshake.beacon_frame.as_ref().is_none_or(|frame| frame.is_empty()) {
                    handshake.beacon_frame = Some(probe_raw.clone());
                }
            }
        }
    }
    access_points
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use wifit3_crypto::hc22000_format::{pmkid_hashline, read_hc22000};
    use wifit3_protocol::eapol::{LLC_SNAP_EAPOL, data_header, eapol_key, set_mic};
    use wifit3_protocol::mac::{BROADCAST_MAC, mac_header};
    use wifit3_protocol::wpa::{KCK_LEN, derive_pmk, derive_ptk, eapol_mic};
    use wifit3_protocol::wpa_psk::psk_matches;
    use wifit3_types::models::HandshakeMessage;
    use wifit3_types::newtypes::MacAddress;

    use crate::pcap::read_pcap;
    use crate::save::save_handshake;

    const AP_BSSID: &str = "02:00:00:00:00:01";
    const CLIENT_MAC: &str = "02:00:00:00:00:02";
    const SSID: &str = "HomeNet";
    const PSK: &str = "correct horse";

    const RSN_IE_PSK: [u8; 22] = [
        0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01,
        0x00, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x00,
    ];

    fn aa() -> [u8; 6] {
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]
    }

    fn spa() -> [u8; 6] {
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x02]
    }

    fn hex(value: &str) -> Vec<u8> {
        (0..value.len() / 2)
            .map(|index| u8::from_str_radix(&value[2 * index..2 * index + 2], 16).expect("hex"))
            .collect()
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).expect("time").as_nanos();
        let mut path = std::env::temp_dir();
        path.push(format!("wifit3_batch7_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&path).expect("temp dir");
        path
    }

    fn cleanup(path: &Path) {
        let _ = fs::remove_dir_all(path);
    }

    fn handshake_pcaps_in(dir: &Path) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = fs::read_dir(dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with("_handshake.pcap"))
            })
            .collect();
        files.sort();
        files
    }

    // ----- raw frame builders (the baseline persist/test_pcap.py helpers) -----

    fn beacon_frame() -> Vec<u8> {
        let mut frame = mac_header([0x80, 0x00], &BROADCAST_MAC, &aa(), &aa(), [0, 0]);
        frame.extend_from_slice(&[0u8; 8]);
        frame.extend_from_slice(&hex("64001104"));
        frame.extend_from_slice(b"\x00\x07HomeNet");
        frame.extend_from_slice(&[0x01, 0x01, 0x82]);
        frame.extend_from_slice(&RSN_IE_PSK);
        frame
    }

    fn hidden_beacon_frame() -> Vec<u8> {
        let mut frame = mac_header([0x80, 0x00], &BROADCAST_MAC, &aa(), &aa(), [0, 0]);
        frame.extend_from_slice(&[0u8; 8]);
        frame.extend_from_slice(&hex("64001104"));
        frame.extend_from_slice(&[0x00, 0x00, 0x01, 0x01, 0x82]);
        frame.extend_from_slice(&RSN_IE_PSK);
        frame
    }

    fn beacon_with_ssid(ssid_bytes: &[u8]) -> Vec<u8> {
        let mut frame = mac_header([0x80, 0x00], &BROADCAST_MAC, &aa(), &aa(), [0, 0]);
        frame.extend_from_slice(&[0u8; 8]);
        frame.extend_from_slice(&hex("64001104"));
        frame.push(0x00);
        frame.push(u8::try_from(ssid_bytes.len()).expect("ssid len"));
        frame.extend_from_slice(ssid_bytes);
        frame.extend_from_slice(&[0x01, 0x01, 0x82]);
        frame.extend_from_slice(&RSN_IE_PSK);
        frame
    }

    fn probe_response_frame() -> Vec<u8> {
        let mut frame = mac_header([0x50, 0x00], &spa(), &aa(), &aa(), [0, 0]);
        frame.extend_from_slice(&[0u8; 8]);
        frame.extend_from_slice(&hex("64001104"));
        frame.extend_from_slice(b"\x00\x07HomeNet");
        frame.extend_from_slice(&[0x01, 0x01, 0x82]);
        frame.extend_from_slice(&RSN_IE_PSK);
        frame
    }

    fn assoc_request_frame() -> Vec<u8> {
        let mut frame = mac_header([0x00, 0x00], &aa(), &spa(), &aa(), [0, 0]);
        frame.extend_from_slice(&hex("11040a00"));
        frame.extend_from_slice(b"\x00\x07HomeNet");
        frame.extend_from_slice(&RSN_IE_PSK);
        frame
    }

    fn assoc_response_frame() -> Vec<u8> {
        let mut frame = mac_header([0x10, 0x00], &spa(), &aa(), &aa(), [0, 0]);
        frame.extend_from_slice(&hex("1104000001c0"));
        frame.extend_from_slice(&[0x01, 0x01, 0x82]);
        frame
    }

    fn prefixed(index: u64, prefix: u8) -> Vec<u8> {
        let mut value = vec![prefix];
        value.resize(32, 0);
        value[1..9].copy_from_slice(&index.to_be_bytes());
        value
    }

    /// The M1 and M2 of the `index`th association, whose MIC `pmk` makes.
    fn m1_m2(index: u64, timestamp: f64, pmk: &[u8]) -> Vec<(Vec<u8>, f64)> {
        let anonce = prefixed(index, 0xa0);
        let snonce = prefixed(index, 0x5b);
        let m1 = eapol_key(0x008a, 16, index, &anonce, &[], &[0u8; 16]).expect("m1");
        let m2_body = eapol_key(0x010a, 0, index, &snonce, &RSN_IE_PSK, &[0u8; 16]).expect("m2");
        let ptk = derive_ptk(pmk, &aa(), &spa(), &anonce, &snonce, KCK_LEN);
        let mic = eapol_mic(&ptk, &m2_body);
        let m2 = set_mic(&m2_body, &mic).expect("set_mic");
        let mut first = data_header(false, &aa(), &spa());
        first.extend_from_slice(&LLC_SNAP_EAPOL);
        first.extend_from_slice(&m1);
        let mut second = data_header(true, &aa(), &spa());
        second.extend_from_slice(&LLC_SNAP_EAPOL);
        second.extend_from_slice(&m2);
        vec![(first, timestamp), (second, timestamp + 0.005)]
    }

    fn pmkid_m1_frame(pmkid: &[u8]) -> Vec<u8> {
        let mut key_data = vec![0xdd, 0x14, 0x00, 0x0f, 0xac, 0x04];
        key_data.extend_from_slice(pmkid);
        let m1 = eapol_key(0x008a, 16, 1, &[0xa0; 32], &key_data, &[0u8; 16]).expect("m1");
        let mut frame = data_header(false, &aa(), &spa());
        frame.extend_from_slice(&LLC_SNAP_EAPOL);
        frame.extend_from_slice(&m1);
        frame
    }

    // ----- HandshakeMessage / AccessPoint builders (the `_message` / `_ap` helpers) -----

    fn message(msg_num: u8, replay: u64, nonce: Vec<u8>, ts: f64) -> HandshakeMessage {
        let mut raw = vec![msg_num, replay as u8];
        raw.extend_from_slice(&nonce[..1]);
        HandshakeMessage {
            raw,
            msg_num,
            replay_hex: hex_of(&replay.to_be_bytes()),
            nonce,
            mic: vec![0x11; 16],
            eapol_payload: vec![0u8; 120],
            timestamp: ts,
            akm: None,
            akm_selection_rejected: false,
            mdid: Vec::new(),
            r0khid: Vec::new(),
            r1khid: Vec::new(),
        }
    }

    fn ap_with(messages: Vec<HandshakeMessage>) -> AccessPoint {
        let bssid = Bssid::parse("aa:bb:cc:dd:ee:ff").expect("bssid");
        let client = MacAddress::parse("11:22:33:44:55:66").expect("client");
        let mut hs = EapolHandshake::with_beacon(bssid, client, b"BEACON".to_vec());
        for message in messages {
            hs.add_message(message);
        }
        let mut ap = AccessPoint::new(bssid);
        ap.ssid = Some("HomeNet".to_string());
        ap.handshakes.insert(client, hs);
        ap
    }

    fn frames_of(path: &Path) -> Vec<Vec<u8>> {
        read_pcap(path).into_iter().map(|(frame, _)| frame).collect()
    }

    // ----- HandshakePcaps -----

    #[test]
    fn handshake_pcaps_writes_the_beacon_and_the_4way() {
        let dir = temp_dir("hs_write");
        let m1 = message(1, 1, vec![0xaa; 32], 100.0);
        let m2 = message(2, 1, vec![0x22; 32], 100.01);
        let ap = ap_with(vec![m1.clone(), m2.clone()]);
        let mut pcaps = HandshakePcaps::new();
        let written = pcaps.save(&ap, "11:22:33:44:55:66", &dir, 1000);
        assert_eq!(written.len(), 1);
        assert_eq!(
            frames_of(&written[0]),
            vec![b"BEACON".to_vec(), m1.raw.clone(), m2.raw.clone()]
        );
        cleanup(&dir);
    }

    #[test]
    fn handshake_pcaps_rewrites_the_same_pcap_when_the_handshake_gains_frames() {
        let dir = temp_dir("hs_rewrite");
        let mut pcaps = HandshakePcaps::new();
        let mut ap = ap_with(vec![
            message(1, 1, vec![0xaa; 32], 100.0),
            message(2, 1, vec![0x22; 32], 100.01),
        ]);
        let first = pcaps.save(&ap, "11:22:33:44:55:66", &dir, 1000);
        let m3 = message(3, 2, vec![0xaa; 32], 100.02);
        let client = MacAddress::parse("11:22:33:44:55:66").expect("client");
        ap.handshakes.get_mut(&client).expect("hs").add_message(m3.clone());
        let written = pcaps.save(&ap, "11:22:33:44:55:66", &dir, 1000);
        assert_eq!(written, first);
        assert_eq!(frames_of(&first[0]).pop(), Some(m3.raw));
        cleanup(&dir);
    }

    #[test]
    fn handshake_pcaps_skips_a_handshake_with_no_new_frames() {
        let dir = temp_dir("hs_skip");
        let mut pcaps = HandshakePcaps::new();
        let ap = ap_with(vec![
            message(1, 1, vec![0xaa; 32], 100.0),
            message(2, 1, vec![0x22; 32], 100.01),
        ]);
        pcaps.save(&ap, "11:22:33:44:55:66", &dir, 1000);
        let pcap = handshake_pcaps_in(&dir).remove(0);
        fs::remove_file(&pcap).expect("remove pcap");
        assert!(pcaps.save(&ap, "11:22:33:44:55:66", &dir, 1000).is_empty());
        assert!(handshake_pcaps_in(&dir).is_empty());
        cleanup(&dir);
    }

    #[test]
    fn handshake_pcaps_one_pcap_per_handshake() {
        let dir = temp_dir("hs_per");
        let ap = ap_with(vec![
            message(1, 1, vec![0xaa; 32], 100.0),
            message(2, 1, vec![0x22; 32], 100.01),
            message(1, 1, vec![0xbb; 32], 120.0),
            message(2, 1, vec![0x33; 32], 120.01),
        ]);
        let mut pcaps = HandshakePcaps::new();
        pcaps.save(&ap, "11:22:33:44:55:66", &dir, 1000);
        assert_eq!(handshake_pcaps_in(&dir).len(), 2);
        cleanup(&dir);
    }

    // ----- read_handshakes -----

    #[test]
    fn read_handshakes_reads_each_4way_once_from_cumulative_pcaps() {
        let dir = temp_dir("rh_cumulative");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let first = m1_m2(1, 1000.0, &pmk);
        let second = m1_m2(2, 1060.0, &pmk);
        let old_path = dir.join("old.pcap");
        let new_path = dir.join("new.pcap");
        let mut old_records = vec![(beacon_frame(), 1000.0)];
        old_records.extend_from_slice(&first);
        crate::pcap::write_pcap(&old_path, &old_records).expect("write");
        let mut new_records = vec![(beacon_frame(), 1000.0)];
        new_records.extend_from_slice(&first);
        new_records.extend_from_slice(&second);
        crate::pcap::write_pcap(&new_path, &new_records).expect("write");
        let handshakes = read_handshakes(AP_BSSID, None, &[old_path, new_path]);
        assert_eq!(handshakes.len(), 2);
        assert_eq!(handshakes[0].first_seen(), 1060.0);
        assert_eq!(handshakes[1].first_seen(), 1000.0);
        assert_eq!(handshakes[0].messages_label(), "M1+M2");
        assert_eq!(handshakes[1].messages_label(), "M1+M2");
        cleanup(&dir);
    }

    #[test]
    fn read_handshakes_pairs_frames_out_of_order_across_files_by_time() {
        let dir = temp_dir("rh_outoforder");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let pair = m1_m2(1, 1000.0, &pmk);
        let a_path = dir.join("a.pcap");
        let b_path = dir.join("b.pcap");
        crate::pcap::write_pcap(&a_path, &[(beacon_frame(), 999.0), pair[1].clone()])
            .expect("write");
        crate::pcap::write_pcap(&b_path, &[(beacon_frame(), 999.0), pair[0].clone()])
            .expect("write");
        let handshakes = read_handshakes(AP_BSSID, None, &[a_path, b_path]);
        assert_eq!(handshakes.len(), 1);
        assert_eq!(handshakes[0].messages.len(), 2);
        assert_eq!(handshakes[0].messages[0].raw, pair[0].0);
        assert_eq!(handshakes[0].messages[1].raw, pair[1].0);
        cleanup(&dir);
    }

    #[test]
    fn read_handshakes_keeps_every_4way_of_300_eapol_frames() {
        let dir = temp_dir("rh_300");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let mut records = vec![(beacon_frame(), 999.0)];
        for index in 1..=150u64 {
            records.extend_from_slice(&m1_m2(index, 1000.0 + 10.0 * index as f64, &pmk));
        }
        let path = dir.join("a.pcap");
        crate::pcap::write_pcap(&path, &records).expect("write");
        assert_eq!(read_handshakes(AP_BSSID, None, &[path]).len(), 150);
        cleanup(&dir);
    }

    #[test]
    fn read_handshakes_without_a_beacon_is_empty() {
        let dir = temp_dir("rh_nobeacon");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let path = dir.join("a.pcap");
        crate::pcap::write_pcap(&path, &m1_m2(1, 1000.0, &pmk)).expect("write");
        assert!(read_handshakes(AP_BSSID, Some(SSID), &[path]).is_empty());
        cleanup(&dir);
    }

    #[test]
    fn read_handshakes_keeps_the_beacon_when_a_probe_response_comes_later() {
        let dir = temp_dir("rh_probe_later");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let mut probe_response = beacon_frame();
        probe_response[0] = 0x50;
        probe_response[1] = 0x00;
        let mut records = vec![(beacon_frame(), 999.0)];
        records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
        records.push((probe_response, 1001.0));
        let path = dir.join("a.pcap");
        crate::pcap::write_pcap(&path, &records).expect("write");
        let handshakes = read_handshakes(AP_BSSID, None, &[path]);
        assert_eq!(handshakes.len(), 1);
        assert_eq!(handshakes[0].beacon, beacon_frame());
        cleanup(&dir);
    }

    #[test]
    fn read_handshakes_of_a_hidden_beacon_use_the_callers_ssid() {
        let dir = temp_dir("rh_hidden");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let mut records = vec![(hidden_beacon_frame(), 999.0)];
        records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
        let path = dir.join("a.pcap");
        crate::pcap::write_pcap(&path, &records).expect("write");
        let handshakes = read_handshakes(AP_BSSID, Some(SSID), &[path]);
        assert_eq!(handshakes.len(), 1);
        assert_eq!(handshakes[0].ssid, SSID);
        assert_eq!(
            handshakes[0].hashline.as_ref().expect("hashline").essid,
            hex_of(SSID.as_bytes())
        );
        cleanup(&dir);
    }

    #[test]
    fn four_way_handshake_write_round_trips_through_read_pcap() {
        let dir = temp_dir("fw_roundtrip");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let mut records = vec![(beacon_frame(), 999.0)];
        records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
        let source = dir.join("a.pcap");
        crate::pcap::write_pcap(&source, &records).expect("write");
        let handshakes = read_handshakes(AP_BSSID, None, &[source]);
        assert_eq!(handshakes.len(), 1);
        let target = dir.join("b.pcap");
        assert_eq!(handshakes[0].write(&target).expect("write"), 3);
        let frames = frames_of(&target);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0], handshakes[0].beacon);
        assert_eq!(frames[1], handshakes[0].messages[0].raw);
        assert_eq!(frames[2], handshakes[0].messages[1].raw);
        cleanup(&dir);
    }

    #[test]
    fn four_way_handshake_matches_psk() {
        let dir = temp_dir("fw_psk");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let mut records = vec![(beacon_frame(), 999.0)];
        records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
        let path = dir.join("a.pcap");
        crate::pcap::write_pcap(&path, &records).expect("write");
        let handshakes = read_handshakes(AP_BSSID, None, &[path]);
        assert_eq!(handshakes.len(), 1);
        assert_eq!(handshakes[0].ssid, SSID);
        assert!(handshakes[0].matches_psk(PSK));
        assert!(!handshakes[0].matches_psk("wrong horse"));
        cleanup(&dir);
    }

    // ----- read_access_points -----

    #[test]
    fn read_access_points_stamps_messages_and_last_seen_with_frame_times() {
        let dir = temp_dir("rap_times");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let mut records = vec![(beacon_frame(), 999.0)];
        records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
        records.push((beacon_frame(), 1001.0));
        let path = dir.join("a.pcap");
        crate::pcap::write_pcap(&path, &records).expect("write");
        let mut access_points = read_access_points("a.pcap", read_pcap(&path));
        assert_eq!(access_points.len(), 1);
        let ap = access_points.remove(0);
        assert_eq!(ap.bssid.to_string(), AP_BSSID);
        assert_eq!(ap.ssid.as_deref(), Some(SSID));
        assert_eq!(ap.last_seen, 1001.0);
        let client = MacAddress::parse(CLIENT_MAC).expect("client");
        let hs = ap.handshakes.get(&client).expect("handshake");
        assert_eq!(hs.messages.len(), 2);
        assert!((hs.messages[0].timestamp - 1000.0).abs() < 1e-6);
        assert!((hs.messages[1].timestamp - 1000.005).abs() < 1e-6);
        cleanup(&dir);
    }

    #[test]
    fn read_access_points_uses_a_probe_response_as_the_beacon_of_an_ap_without_beacons() {
        let dir = temp_dir("rap_probe_beacon");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let mut records = vec![(probe_response_frame(), 999.0)];
        records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
        let path = dir.join("a.pcap");
        crate::pcap::write_pcap(&path, &records).expect("write");
        let mut access_points = read_access_points("a.pcap", read_pcap(&path));
        assert_eq!(access_points.len(), 1);
        let ap = access_points.remove(0);
        let client = MacAddress::parse(CLIENT_MAC).expect("client");
        let hs = ap.handshakes.get(&client).expect("handshake");
        assert_eq!(hs.beacon_frame, Some(probe_response_frame()));
        let pairs = hs.valid_pairs_by_instance();
        assert_eq!(pairs.len(), 1);
        let pair = pairs.values().next().expect("pair");
        let ssid = ap.ssid.clone().unwrap_or_default();
        let ssid_bytes =
            ap.ssid_bytes.as_ref().map(|bytes| bytes.as_bytes().to_vec()).unwrap_or_default();
        let handshake = FourWayHandshake::from_pair(hs, pair, &ssid, &ssid_bytes, None);
        assert!(handshake.matches_psk(PSK));
        cleanup(&dir);
    }

    #[test]
    fn read_access_points_decloaks_a_hidden_ap() {
        for naming_frames in
            [vec![probe_response_frame()], vec![assoc_request_frame(), assoc_response_frame()]]
        {
            let dir = temp_dir("rap_decloak");
            let pmk = derive_pmk(PSK, SSID.as_bytes());
            let mut records = vec![(hidden_beacon_frame(), 999.0)];
            for frame in &naming_frames {
                records.push((frame.clone(), 999.5));
            }
            records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
            let path = dir.join("a.pcap");
            crate::pcap::write_pcap(&path, &records).expect("write");
            let access_points = read_access_points("a.pcap", read_pcap(&path));
            assert_eq!(access_points.len(), 1);
            assert_eq!(access_points[0].ssid.as_deref(), Some(SSID));
            cleanup(&dir);
        }
    }

    #[test]
    fn read_access_points_leaves_a_hidden_ap_without_an_ssid() {
        let dir = temp_dir("rap_hidden");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let mut records = vec![(hidden_beacon_frame(), 999.0)];
        records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
        let path = dir.join("a.pcap");
        crate::pcap::write_pcap(&path, &records).expect("write");
        let mut access_points = read_access_points("a.pcap", read_pcap(&path));
        assert_eq!(access_points.len(), 1);
        let ap = access_points.remove(0);
        assert!(ap.ssid.is_none());
        let client = MacAddress::parse(CLIENT_MAC).expect("client");
        let hs = ap.handshakes.get(&client).expect("handshake");
        assert!(!hs.valid_pairs_by_instance().is_empty());
        cleanup(&dir);
    }

    #[test]
    fn read_access_points_reads_a_pmkid_from_a_file_without_m2() {
        let dir = temp_dir("rap_pmkid");
        let pmkid: Vec<u8> = (0..16u8).collect();
        let records = vec![(beacon_frame(), 999.0), (pmkid_m1_frame(&pmkid), 1000.0)];
        let path = dir.join("a.pcap");
        crate::pcap::write_pcap(&path, &records).expect("write");
        let mut access_points = read_access_points("a.pcap", read_pcap(&path));
        assert_eq!(access_points.len(), 1);
        let ap = access_points.remove(0);
        let client = MacAddress::parse(CLIENT_MAC).expect("client");
        let hs = ap.handshakes.get(&client).expect("handshake");
        assert_eq!(hs.pmkid, Some(pmkid));
        let ssid_bytes = ap.ssid_bytes.as_ref().map(SsidBytes::as_bytes).unwrap_or(&[]);
        assert!(pmkid_hashline(ssid_bytes, hs).is_some());
        cleanup(&dir);
    }

    // ----- non-ASCII SSID bytes (the baseline's parametrized UTF-8/Latin-1/GBK cases) -----

    #[test]
    fn save_handshake_writes_the_ssid_bytes_as_the_essid() {
        let cases: Vec<(&[u8], &str, &str)> = vec![
            (b"Caf\xc3\xa9", "Café", "Caf__02-00-00-00-00-01.hc22000"),
            (b"Caf\xe9", "Caf", "Caf_02-00-00-00-00-01.hc22000"),
            (
                b"\xd6\xd0\xce\xc4",
                "\\xd6\\xd0\\xce\\xc4",
                "_xd6_xd0_xce_xc4_02-00-00-00-00-01.hc22000",
            ),
        ];
        for (ssid_bytes, ssid, filename) in cases {
            let dir = temp_dir("save_hs_nonascii");
            let pmk = derive_pmk(PSK, ssid_bytes);
            let mut records = vec![(beacon_with_ssid(ssid_bytes), 999.0)];
            records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
            let path = dir.join("a.pcap");
            crate::pcap::write_pcap(&path, &records).expect("write");
            let mut access_points = read_access_points("a.pcap", read_pcap(&path));
            assert_eq!(access_points.len(), 1);
            let ap = &mut access_points[0];
            assert_eq!(ap.ssid.as_deref(), Some(ssid));
            let result = save_handshake(&dir, ap, CLIENT_MAC).expect("save").expect("result");
            assert_eq!(result.path.file_name().expect("file name"), filename);
            let lines = read_hc22000(&result.path);
            assert_eq!(lines.len(), 1);
            let line = &lines[0].1;
            assert_eq!(line.essid, hex_of(ssid_bytes));
            assert!(psk_matches(PSK, line));
            assert_eq!(line.ssid(), ssid);
            cleanup(&dir);
        }
    }

    #[test]
    fn read_handshakes_hashes_the_ssid_bytes() {
        let cases: Vec<(&[u8], &str)> = vec![
            (b"Caf\xc3\xa9", "Café"),
            (b"Caf\xe9", "Caf"),
            (b"\xd6\xd0\xce\xc4", "\\xd6\\xd0\\xce\\xc4"),
        ];
        for (ssid_bytes, ssid) in cases {
            let dir = temp_dir("rh_nonascii");
            let pmk = derive_pmk(PSK, ssid_bytes);
            let mut records = vec![(beacon_with_ssid(ssid_bytes), 999.0)];
            records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
            let path = dir.join("a.pcap");
            crate::pcap::write_pcap(&path, &records).expect("write");
            let handshakes = read_handshakes(AP_BSSID, None, &[path]);
            assert_eq!(handshakes.len(), 1);
            assert_eq!(handshakes[0].ssid, ssid);
            assert!(handshakes[0].matches_psk(PSK));
            cleanup(&dir);
        }
    }
}
