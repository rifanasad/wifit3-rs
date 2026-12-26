use std::collections::BTreeMap;

use super::*;
use crate::models::access_point::{AccessPoint, credential_name};
use crate::models::handshake_crack::{
    CrackVerdict, crackable_pairs, describe, eapol_verdict, hc22000_line, withheld_capture_label,
};
use crate::models::identity::{canonical_vendor, clean_text};
use crate::newtypes::{Bssid, MacAddress};

fn eapol(msg_num: u8, replay: u64) -> HandshakeMessage {
    let mut replay_bytes = [0u8; 8];
    replay_bytes.copy_from_slice(&replay.to_be_bytes());
    HandshakeMessage {
        raw: vec![msg_num, (replay & 0xff) as u8],
        msg_num,
        replay_hex: replay_bytes.iter().map(|b| format!("{b:02x}")).collect(),
        nonce: vec![msg_num; 32],
        mic: vec![0x11; 16],
        eapol_payload: vec![0u8; 120],
        timestamp: 0.0,
        akm: None,
        akm_selection_rejected: false,
        mdid: Vec::new(),
        r0khid: Vec::new(),
        r1khid: Vec::new(),
    }
}

fn handshake() -> EapolHandshake {
    let bssid = Bssid::parse("00:11:22:33:44:55").expect("bssid");
    let client = MacAddress::parse("AA:BB:CC:DD:EE:FF").expect("client");
    EapolHandshake::with_beacon(bssid, client, b"beacon".to_vec())
}

#[test]
fn tool_result_reads_as_one_line() {
    let result = ToolResult {
        status: ToolStatus::Running,
        value: Some("Running (4.13%)".to_string()),
        percent: Some(4.13),
        detail: "rockyou.txt".to_string(),
        keys: Vec::new(),
        actions: JobAction::STOP | JobAction::SKIP,
    };
    assert_eq!(
        result.to_string(),
        "status=RUNNING, value=Running (4.13%), percent=4.13, detail=rockyou.txt, \
         keys=(), actions=STOP|SKIP"
    );
}

#[test]
fn access_point_defaults_and_hidden() {
    let bssid = Bssid::parse("00:11:22:33:44:55").expect("bssid");
    let mut ap = AccessPoint::new(bssid).with_ssid(Some("Test_WiFi"));
    ap.signal_by_card.insert("wlan0".to_string(), -50);
    assert_eq!(ap.signal(), -50);
    assert_eq!(ap.beacons, 0);
    assert!(!ap.wpa3);
    assert!(!ap.pmf_capable);
    assert!(!ap.is_hidden());
    assert_eq!(ap.ssid_displayable.as_deref(), Some("Test_WiFi"));

    let hidden = AccessPoint::new(bssid);
    assert!(hidden.is_hidden());
    let empty = AccessPoint::new(bssid).with_ssid(Some(""));
    assert!(empty.is_hidden());
}

#[test]
fn access_point_wps_pbc_and_akm_helpers() {
    let bssid = Bssid::parse("00:11:22:33:44:55").expect("bssid");
    let mut ap = AccessPoint::new(bssid);
    ap.wps = true;
    assert!(!ap.wps_pbc_active());
    ap.wps_selected_registrar = true;
    ap.wps_device_password_id = Some(0x0004);
    assert!(ap.wps_pbc_active());
    ap.wps_device_password_id = Some(0x0000);
    assert!(!ap.wps_pbc_active());

    let mut enterprise = AccessPoint::new(bssid);
    enterprise.akm_suites = vec![1];
    assert!(eap_only(&enterprise) && no_passphrase(&enterprise));
    enterprise.vendor_akm_offered = true;
    assert!(!eap_only(&enterprise) && !no_passphrase(&enterprise));
    let mut owe = AccessPoint::new(bssid);
    owe.akm_suites = vec![18];
    assert!(!eap_only(&owe) && no_passphrase(&owe));
    assert_eq!(credential_name(CaptureType::WpsPin), Some("WPS PIN"));
}

#[test]
fn identity_priority_clean_and_canonical_vendor() {
    let mut identity = ApIdentity::new();
    assert_eq!(identity.summary(), "");
    identity.set(IdSource::Oui, IdKey::Manufacturer, Some("TP-Link"));
    identity.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("D-Link"));
    identity.set(IdSource::WscBeacon, IdKey::ModelName, Some("DIR-882"));
    assert_eq!(identity.manufacturer(), Some("D-Link"));
    assert_eq!(identity.summary(), "D-Link DIR-882");
    identity.set(IdSource::WscM1, IdKey::Manufacturer, Some("Netgear"));
    identity.set(IdSource::WscM1, IdKey::ModelName, Some("RAX10"));
    assert_eq!(identity.manufacturer(), Some("Netgear"));
    assert_eq!(identity.summary(), "Netgear RAX10");
    identity.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("Late Beacon"));
    assert_eq!(identity.manufacturer(), Some("Netgear"));
    assert_eq!(identity.get_source_value(IdKey::Manufacturer, IdSource::Oui), Some("TP-Link"));

    for dummy in ["12345", "none", "NONE", "???", "   ", "Wi-Fi Protected Setup Router"] {
        assert_eq!(clean_text(Some(dummy)), None);
    }
    assert_eq!(clean_text(Some("  RT-AC66U \0")).as_deref(), Some("RT-AC66U "));
    assert_eq!(clean_text(Some("  RT-AC66U ")).as_deref(), Some("RT-AC66U"));
    assert_eq!(canonical_vendor(Some("ASUSTeK Computer Inc.")), Some("ASUS".to_string()));
    assert_eq!(canonical_vendor(Some("Routerboard.com")), Some("MikroTik".to_string()));
    assert_eq!(canonical_vendor(Some("Hewlett-Packard Company")), Some("HP".to_string()));
    assert_eq!(canonical_vendor(Some("Custom Vendor LLC")), Some("Custom Vendor LLC".into()));
}

#[test]
fn identity_model_fallback_and_odm_override() {
    let mut identity = ApIdentity::new();
    identity.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("ASUSTeK Computer Inc."));
    identity.set(IdSource::WscBeacon, IdKey::ModelName, Some("Wi-Fi Protected Setup Router"));
    identity.set(IdSource::WscBeacon, IdKey::DeviceName, Some("RT-AC66U"));
    assert_eq!(identity.manufacturer(), Some("ASUS"));
    assert_eq!(identity.model_name(), None);
    assert_eq!(identity.model(), Some("RT-AC66U"));
    assert_eq!(identity.model_source(), Some(IdSource::WscBeacon));
    assert_eq!(identity.summary(), "ASUS RT-AC66U");

    let mut odm = ApIdentity::new();
    odm.set(IdSource::Oui, IdKey::Manufacturer, Some("Jensen Scandinavia AS"));
    odm.set(IdSource::WscBeacon, IdKey::Manufacturer, Some("Ralink Technology, Corp."));
    odm.set(IdSource::WscBeacon, IdKey::ModelName, Some("Ralink Wireless Access Point"));
    odm.set(IdSource::WscBeacon, IdKey::DeviceName, Some("Air:Link 5000AC"));
    assert_eq!(odm.manufacturer(), Some("Jensen"));
    assert_eq!(odm.manufacturer_source(), Some(IdSource::Oui));
    assert_eq!(odm.summary(), "Jensen Air:Link 5000AC");

    let attrs = IdentityAttrs {
        manufacturer: Some("HP".to_string()),
        model_name: Some("LaserJet Pro".to_string()),
        device_type: Some("printer".to_string()),
        ..IdentityAttrs::default()
    };
    assert!(ApIdentity::try_new(None, &attrs).is_err());
    let built = ApIdentity::try_new(Some(IdSource::WscBeacon), &attrs).expect("identity");
    assert_eq!(built.summary(), "HP LaserJet Pro (printer)");
}

#[test]
fn device_id_description_and_products() {
    let product = ProductName::new("TP-Link", "Archer T9UH");
    let device =
        UsbDeviceIdentity::from_raw(0x2357, 0x0106, "RTL8814AU").with_products(vec![product]);
    assert_eq!(device.description(), "RTL8814AU (TP-Link Archer T9UH)");
    let shared = UsbDeviceIdentity::from_raw(0x0e8d, 0x7961, "MT7921AU").with_products(vec![
        ProductName::new("ALFA", "AWUS036AXML"),
        ProductName::new("Panda", "PAU0F"),
    ]);
    assert_eq!(shared.description(), "MT7921AU (ALFA AWUS036AXML / Panda PAU0F)");
    let bare = UsbDeviceIdentity::from_raw(0x04f2, 0xaff7, "RTL8188CUS")
        .with_products(vec![ProductName::new("Chicony", "RTL8188CUS")]);
    assert_eq!(bare.description(), "RTL8188CUS (Chicony)");
    assert_eq!(UsbDeviceIdentity::from_raw(0x0bda, 0xb812, "RTL8822BU").description(), "RTL8822BU");
    assert_eq!(
        bare.with_location(1, 4).instance_key(),
        (crate::UsbVid::new(0x04f2), crate::UsbPid::new(0xaff7), Some(1), Some(4))
    );
}

#[test]
fn job_record_roundtrip_and_legacy_field() {
    let mut record = JobRecord::new(
        "job-1",
        "hashcat",
        "/captures/a.hc22000",
        "/captures/a.hc22000",
        ToolStatus::Running,
        "12%",
    );
    record.display_name = "Hashcat (ASUS)".to_string();
    record.percent = Some(12.5);
    record.config.insert("wordlist".to_string(), JobValue::from("/words.txt"));
    let saved = record.to_record();
    assert!(!saved.contains_key("actions"));
    assert_eq!(saved.get("status").and_then(JobValue::as_str), Some("RUNNING"));
    let restored = JobRecord::from_record(&saved).expect("restore");
    assert_eq!(restored.job_id, "job-1");
    assert_eq!(restored.percent, Some(12.5));
    assert_eq!(restored.config.get("wordlist").and_then(JobValue::as_str), Some("/words.txt"));

    let mut legacy = BTreeMap::new();
    legacy.insert("job_id".to_string(), JobValue::from("old"));
    legacy.insert("tool_name".to_string(), JobValue::from("cpu_crack"));
    legacy.insert("capture_path".to_string(), JobValue::from("/cap"));
    legacy.insert("status".to_string(), JobValue::from("SUCCESS"));
    legacy.insert("progress_msg".to_string(), JobValue::from("100%"));
    legacy.insert("automatic".to_string(), JobValue::from(true));
    legacy.insert("config".to_string(), JobValue::Null);
    let migrated = JobRecord::from_record(&legacy).expect("migrate");
    assert_eq!(migrated.hashlines_path, "/cap");
    assert!(migrated.auto_crack);
    assert!(migrated.config.is_empty());
}

struct FixturePacket {
    raw: Vec<u8>,
    msg_num: u8,
    replay: Option<Vec<u8>>,
    nonce: Vec<u8>,
    mic: Vec<u8>,
    payload: Vec<u8>,
    rejected: bool,
    mdid: Vec<u8>,
    r0khid: Vec<u8>,
    r1khid: Vec<u8>,
}

impl EapolPacketView for FixturePacket {
    fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    fn msg_num(&self) -> u8 {
        self.msg_num
    }

    fn replay_counter(&self) -> Option<&[u8]> {
        self.replay.as_deref()
    }

    fn nonce_bytes(&self) -> &[u8] {
        &self.nonce
    }

    fn mic_bytes(&self) -> &[u8] {
        &self.mic
    }

    fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }

    fn akm_selection_rejected_flag(&self) -> bool {
        self.rejected
    }

    fn mdid_bytes(&self) -> &[u8] {
        &self.mdid
    }

    fn r0khid_bytes(&self) -> &[u8] {
        &self.r0khid
    }

    fn r1khid_bytes(&self) -> &[u8] {
        &self.r1khid
    }
}

#[test]
fn handshake_index_tracks_direct_fixture_mutations() {
    let mut hs = handshake();
    let message = eapol(1, 5);
    assert!(!hs.has_message(&message.raw));
    hs.messages.push(message.clone());
    assert!(hs.has_message(&message.raw));
    assert!(!hs.add_message(message));
    assert_eq!(hs.total_messages(), 1);
}

#[test]
fn handshake_message_from_packet_copies_every_field() {
    let packet = FixturePacket {
        raw: b"frame".to_vec(),
        msg_num: 2,
        replay: Some(vec![0, 0, 0, 0, 0, 0, 0, 5]),
        nonce: vec![0x22; 32],
        mic: vec![0x11; 16],
        payload: b"payload".to_vec(),
        rejected: true,
        mdid: b"md".to_vec(),
        r0khid: b"r0".to_vec(),
        r1khid: b"r1".to_vec(),
    };
    let message = HandshakeMessage::from_packet(&packet, Some(2), 100.25).expect("message");
    assert_eq!(message.raw, b"frame".to_vec());
    assert_eq!(message.msg_num, 2);
    assert_eq!(message.replay_hex, "0000000000000005");
    assert_eq!(message.nonce, vec![0x22; 32]);
    assert_eq!(message.mic, vec![0x11; 16]);
    assert_eq!(message.eapol_payload, b"payload".to_vec());
    assert_eq!(message.timestamp, 100.25);
    assert_eq!(message.akm, Some(2));
    assert!(message.akm_selection_rejected);
    assert_eq!(message.mdid, b"md".to_vec());
    assert_eq!(message.r0khid, b"r0".to_vec());
    assert_eq!(message.r1khid, b"r1".to_vec());
}

#[test]
fn handshake_message_from_packet_requires_replay_counter() {
    let packet = FixturePacket {
        raw: Vec::new(),
        msg_num: 0,
        replay: None,
        nonce: Vec::new(),
        mic: Vec::new(),
        payload: Vec::new(),
        rejected: false,
        mdid: Vec::new(),
        r0khid: Vec::new(),
        r1khid: Vec::new(),
    };
    let error = HandshakeMessage::from_packet(&packet, None, 0.0).expect_err("missing replay");
    assert!(matches!(
        error,
        crate::error::Wifit3Error::Message(message)
            if message == "EAPOL frame has no replay counter"
    ));
}

#[test]
fn handshake_add_deduplicates_and_bounds_history() {
    let mut hs = handshake();
    let donor = eapol(1, 5);
    let keystone = eapol(2, 5);
    assert!(hs.add_message(donor.clone()));
    assert!(!hs.add_message(donor.clone()));
    assert!(hs.add_message(keystone.clone()));

    for index in 0..(MAX_MESSAGES + 50) as u32 {
        let mut raw = b"junk".to_vec();
        raw.extend_from_slice(&index.to_be_bytes());
        let message = HandshakeMessage {
            raw,
            msg_num: 0,
            replay_hex: format!("{index:016x}"),
            nonce: Vec::new(),
            mic: Vec::new(),
            eapol_payload: Vec::new(),
            timestamp: 0.0,
            akm: None,
            akm_selection_rejected: false,
            mdid: Vec::new(),
            r0khid: Vec::new(),
            r1khid: Vec::new(),
        };
        hs.add_message(message);
    }
    assert!(hs.total_messages() >= RETAINED_MESSAGES);
    assert!(hs.total_messages() <= MAX_MESSAGES);
    assert!(hs.messages.contains(&donor));
    assert!(hs.messages.contains(&keystone));
    assert!(hs.is_complete());
    let mut newest = b"junk".to_vec();
    newest.extend_from_slice(&((MAX_MESSAGES + 49) as u32).to_be_bytes());
    assert!(hs.has_message(&newest));
    assert!(!hs.has_message(b"junk\0\0\0\0"));
}

#[test]
fn handshake_prune_keeps_best_pair() {
    let frame = |msg_num: u8, replay: u64, nonce: u64| HandshakeMessage {
        raw: {
            let mut raw = vec![msg_num];
            raw.extend_from_slice(&replay.to_be_bytes());
            raw
        },
        msg_num,
        replay_hex: format!("{replay:016x}"),
        nonce: nonce.to_be_bytes().repeat(4).into_iter().take(32).collect(),
        mic: vec![0x11; 16],
        eapol_payload: vec![0u8; 120],
        timestamp: 0.0,
        akm: None,
        akm_selection_rejected: false,
        mdid: Vec::new(),
        r0khid: Vec::new(),
        r1khid: Vec::new(),
    };
    let mut hs = handshake();
    hs.add_message(frame(1, 1000, 1));
    hs.add_message(frame(2, 1000, 2));
    let best = hs.find_valid_pair().expect("pair");
    for instance in 2..(MAX_COMPLETE_INSTANCES as u64 + 10) {
        hs.add_message(frame(1, instance * 1000, instance * 2 + 1));
        hs.add_message(frame(2, instance * 1000 + 1, instance * 2 + 2));
    }
    for index in 0..MAX_MESSAGES as u64 {
        hs.add_message(frame(0, 1_000_000_000 + index, 0));
    }
    assert!(hs.total_messages() <= MAX_MESSAGES);
    assert_eq!(hs.find_valid_pair().expect("best"), best);
}

#[test]
fn handshake_is_complete_requires_beacon_and_pair() {
    let bssid = Bssid::parse("00:11:22:33:44:55").expect("bssid");
    let client = MacAddress::parse("AA:BB:CC:DD:EE:FF").expect("client");
    let mut hs = EapolHandshake::new(bssid, client);
    assert!(!hs.is_complete());
    hs.beacon_frame = Some(b"fake_beacon".to_vec());
    assert!(!hs.is_complete());
    hs.messages.push(eapol(1, 5));
    assert!(!hs.is_complete());
    hs.messages.push(eapol(2, 5));
    assert!(hs.is_complete());
}

#[test]
fn crack_pairing_and_akm_gating() {
    let mut hs = handshake();
    hs.messages.push(eapol(1, 5));
    hs.messages.push(eapol(2, 5));
    let pairs = crackable_pairs(&hs);
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0].pair_byte, 0x00);
    assert_eq!(pairs[0].mic_frame.msg_num, 2);
    let line = hc22000_line(b"TestNet", &hs, &pairs[0]);
    assert!(line.starts_with("WPA*02*"));
    assert_eq!(line.split('*').count(), 9);

    let mut sae = handshake();
    sae.akm_offered = vec![8];
    sae.messages.push(eapol(1, 5));
    sae.messages.push(eapol(2, 5));
    assert_eq!(eapol_verdict(sae.messages[1].akm, &sae), CrackVerdict::Uncrackable);
    assert!(crackable_pairs(&sae).is_empty());
    assert_eq!(withheld_capture_label(&sae), Some("SAE"));
}

#[test]
fn crack_ft_psk_requires_identifiers() {
    let mut hs = handshake();
    let mut m1 = eapol(1, 5);
    m1.mic = vec![0; 16];
    let mut m2 = eapol(2, 5);
    m2.akm = Some(4);
    m2.eapol_payload[5] = 0;
    m2.eapol_payload[6] = 3;
    hs.messages.push(m1);
    hs.messages.push(m2);
    hs.akm_offered = vec![4];
    assert!(crackable_pairs(&hs).is_empty());
    assert_eq!(withheld_capture_label(&hs), Some("FT"));

    let mut m2_with_ids = eapol(2, 5);
    m2_with_ids.akm = Some(4);
    m2_with_ids.eapol_payload[5] = 0;
    m2_with_ids.eapol_payload[6] = 3;
    m2_with_ids.mdid = vec![0x12, 0x34];
    m2_with_ids.r0khid = b"r0kh.example.test".to_vec();
    m2_with_ids.r1khid = vec![2, 0, 0, 0, 0, 1];
    let mut ft = handshake();
    let mut ft_m1 = eapol(1, 5);
    ft_m1.mic = vec![0; 16];
    ft.messages.push(ft_m1);
    ft.messages.push(m2_with_ids);
    ft.akm_offered = vec![4];
    let pairs = crackable_pairs(&ft);
    assert_eq!(pairs.len(), 1);
    assert_eq!(withheld_capture_label(&ft), None);
    let line = hc22000_line(b"FTNet", &ft, &pairs[0]);
    let fields: Vec<&str> = line.split('*').collect();
    assert_eq!(fields[1], "04");
    assert_eq!(fields[8], "80");
    assert_eq!(&fields[9..], &["1234", "72306b682e6578616d706c652e74657374", "020000000001"]);
    let info = describe(&ft.messages[1]);
    assert!(info.useful());
}
