//! EvilTwinCampaign integration tests (mirror tests/campaigns/test_eviltwin_campaign.py).

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use wifit3_audit::eviltwin::{
    EvilTwinCampaign, EvilTwinInput, PuntMode, csa_target_channel, default_punt_modes,
};
use wifit3_audit::{Campaign, CampaignContext};
use wifit3_protocol::ap::{beacon_clone, eapol_m1};
use wifit3_protocol::eapol::{LLC_SNAP_EAPOL, data_header, eapol_key};
use wifit3_protocol::ie::{ds_param_ie, generic_rsn_ie, rates_ie, ssid_ie};
use wifit3_protocol::mac::{BROADCAST_MAC, mac_header, str_to_mac};
use wifit3_protocol::parser::WlanFrameParser;
use wifit3_storage::sink::OfflineSink;
use wifit3_types::dot11::AKM_PSK;
use wifit3_types::models::{AccessPoint, EapolHandshake, HandshakeMessage, crackable_pairs};
use wifit3_types::newtypes::{Bssid, Channel, MacAddress, SsidBytes};
use wifit3_wireless::radio::{LeaseSpec, RadioArray, RadioInterface, RadioLease, RxCallback};

const BSSID: &str = "94:83:c4:8c:3f:78";
const CLIENT: &str = "02:aa:bb:cc:dd:ee";
const SSID: &str = "GL-Test";

fn beacon_bytes() -> Vec<u8> {
    let bssid = str_to_mac(BSSID).expect("bssid");
    let mut out = mac_header([0x80, 0x00], &BROADCAST_MAC, &bssid, &bssid, [0, 0]);
    out.extend_from_slice(&0u64.to_le_bytes()); // TSF
    out.extend_from_slice(&100u16.to_le_bytes()); // interval
    out.extend_from_slice(&0x0411u16.to_le_bytes()); // cap (ESS+Privacy)
    out.extend_from_slice(&ssid_ie(SSID.as_bytes()));
    out.extend_from_slice(&rates_ie(11));
    out.extend_from_slice(&ds_param_ie(11));
    out.extend_from_slice(&generic_rsn_ie());
    out
}

fn target() -> AccessPoint {
    let mut ap = AccessPoint::new(Bssid::parse(BSSID).expect("bssid"));
    ap.ssid = Some(SSID.to_string());
    ap.ssid_bytes = Some(SsidBytes::new(SSID.as_bytes()));
    ap.channel = Channel::new(11);
    ap.last_beacon_frame = Some(beacon_bytes());
    ap.akm_suites = vec![AKM_PSK];
    ap.rsn_valid = true;
    ap
}

#[derive(Clone, Default)]
struct FakeIface {
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    channel: Arc<AtomicUsize>,
    fake_mac_arms: Arc<AtomicUsize>,
    fake_mac_clears: Arc<AtomicUsize>,
}

impl FakeIface {
    fn new(channel: u8) -> Self {
        Self { channel: Arc::new(AtomicUsize::new(channel as usize)), ..Default::default() }
    }
    fn sent(&self) -> Vec<Vec<u8>> {
        self.sent.lock().unwrap().clone()
    }
    fn current_channel(&self) -> u8 {
        self.channel.load(Ordering::SeqCst) as u8
    }
    fn arms(&self) -> usize {
        self.fake_mac_arms.load(Ordering::SeqCst)
    }
    fn clears(&self) -> usize {
        self.fake_mac_clears.load(Ordering::SeqCst)
    }
}

impl RadioInterface for FakeIface {
    fn name(&self) -> &str {
        "card0"
    }
    fn current_channel(&self) -> Channel {
        Channel::new(self.channel.load(Ordering::SeqCst) as u8)
    }
    fn set_channel(&mut self, channel: Channel) -> io::Result<()> {
        self.channel.store(channel.get() as usize, Ordering::SeqCst);
        Ok(())
    }
    fn send_no_wait(&mut self, frame: &[u8]) -> io::Result<()> {
        self.sent.lock().unwrap().push(frame.to_vec());
        Ok(())
    }
    fn send_until_ack(&mut self, _frame: &[u8], _max_retries: usize) -> io::Result<bool> {
        Ok(true)
    }
    fn enable_rx_acks(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn disable_rx_acks(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn register_rx_callback(&mut self, _callback: RxCallback) -> u64 {
        0
    }
    fn unregister_rx_callback(&mut self, _id: u64) {}
    fn set_fake_mac(
        &mut self,
        _mac: [u8; 6],
        _bssid: Option<[u8; 6]>,
    ) -> io::Result<Option<String>> {
        self.fake_mac_arms.fetch_add(1, Ordering::SeqCst);
        Ok(Some("00:11:22:33:44:55".to_string()))
    }
    fn clear_fake_mac(&mut self) -> io::Result<()> {
        self.fake_mac_clears.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Default)]
struct FakeArray {
    access_points: Arc<Mutex<BTreeMap<String, AccessPoint>>>,
    clients: Arc<Mutex<Vec<(String, wifit3_types::models::Client)>>>,
    seeded_m1: Arc<Mutex<Vec<Vec<u8>>>>,
    injected_beacons: Arc<Mutex<Vec<Vec<u8>>>>,
    evil_twins: Arc<Mutex<Vec<String>>>,
}

impl RadioArray for FakeArray {
    fn wait_until(
        &self,
        condition: &mut dyn FnMut() -> bool,
        _timeout: Duration,
        _poll: Duration,
    ) -> bool {
        condition()
    }
    fn lease(&self, _spec: LeaseSpec) -> io::Result<Box<dyn RadioLease + Send>> {
        Err(io::Error::other("no lease in test"))
    }
    fn access_point(&self, bssid: &str) -> Option<AccessPoint> {
        self.access_points.lock().unwrap().get(bssid).cloned()
    }
    fn clients(&self) -> Vec<(String, wifit3_types::models::Client)> {
        self.clients.lock().unwrap().clone()
    }
    fn forged_macs(&self) -> Vec<String> {
        Vec::new()
    }
    fn guessid(&self, _ap: &AccessPoint) -> String {
        String::new()
    }
    fn decloak(
        &self,
        _ap: &AccessPoint,
        _ssid: &str,
        _method: &str,
        _reveal_frame: Option<Vec<u8>>,
    ) {
    }
    fn record_injected_eapol(&self, frame: &[u8]) {
        self.seeded_m1.lock().unwrap().push(frame.to_vec());
    }
    fn record_injected_beacon(&self, frame: &[u8], _card_id: &str, _channel_hint: Channel) {
        self.injected_beacons.lock().unwrap().push(frame.to_vec());
    }
    fn mark_evil_twin(&self, bssid: &str) {
        self.evil_twins.lock().unwrap().push(bssid.to_string());
    }
    fn set_handshake_pmkid_akm(&self, _bssid: &str, _client_mac: &str, _akm: u8) {}
}

fn shared(iface: FakeIface) -> wifit3_audit::eviltwin::SharedIface {
    wifit3_audit::eviltwin::SharedIface::new(Box::new(iface))
}

fn input(twin: FakeIface, punt: FakeIface, modes: Vec<PuntMode>, bssid: &str) -> EvilTwinInput {
    EvilTwinInput {
        twin_iface: shared(twin),
        punt_iface: shared(punt),
        twin_channel: 1,
        twin_bssid: bssid.to_string(),
        punt_modes: modes,
        csa_channel: None,
        punt_period_sec: Some(0.05),
        punt_once: false,
    }
}

fn crackable_hs() -> EapolHandshake {
    let mut hs = EapolHandshake::new(
        Bssid::parse(BSSID).expect("bssid"),
        MacAddress::parse(CLIENT).expect("client"),
    );
    hs.beacon_frame = Some(beacon_bytes());
    hs.akm_offered = vec![AKM_PSK];
    hs.messages.push(HandshakeMessage {
        raw: Vec::new(),
        msg_num: 1,
        replay_hex: "0000000000000005".to_string(),
        nonce: vec![0xaa; 32],
        mic: vec![0u8; 16],
        eapol_payload: vec![0u8; 120],
        timestamp: 1.0,
        akm: None,
        akm_selection_rejected: false,
        mdid: Vec::new(),
        r0khid: Vec::new(),
        r1khid: Vec::new(),
    });
    hs.messages.push(HandshakeMessage {
        raw: Vec::new(),
        msg_num: 2,
        replay_hex: "0000000000000005".to_string(),
        nonce: vec![0x02; 32],
        mic: vec![0x11; 16],
        eapol_payload: vec![0u8; 120],
        timestamp: 1.1,
        akm: Some(AKM_PSK),
        akm_selection_rejected: false,
        mdid: Vec::new(),
        r0khid: Vec::new(),
        r1khid: Vec::new(),
    });
    hs
}

#[test]
fn visible_and_ineligible() {
    assert!(EvilTwinCampaign::visible(&target()));
    let mut no_ssid = target();
    no_ssid.ssid = None;
    assert!(!EvilTwinCampaign::visible(&no_ssid));
    let mut no_akm = target();
    no_akm.akm_suites = Vec::new();
    assert!(!EvilTwinCampaign::visible(&no_akm));

    // Enterprise/OWE/unknown AKMs: visible but disabled.
    for akm_suites in
        [vec![1u8], vec![1, 5, 12], vec![14], vec![23], vec![22], vec![18], vec![31], vec![20]]
    {
        let mut ap = target();
        ap.akm_suites = akm_suites;
        assert!(EvilTwinCampaign::visible(&ap));
        assert_eq!(
            EvilTwinCampaign::ineligible_reason(&ap),
            Some("Needs a PSK or SAE network".to_string())
        );
    }
    for akm_suites in [vec![1, 2], vec![8], vec![24]] {
        let mut ap = target();
        ap.akm_suites = akm_suites;
        assert_eq!(EvilTwinCampaign::ineligible_reason(&ap), None);
    }
    let mut no_beacon = target();
    no_beacon.last_beacon_frame = None;
    assert_eq!(
        EvilTwinCampaign::ineligible_reason(&no_beacon),
        Some("no beacon captured yet".to_string())
    );
}

#[test]
fn default_punt_modes_matrix() {
    let all_modes = vec![PuntMode::Deauth, PuntMode::Csa, PuntMode::Btm];
    // DISABLED / OPTIONAL -> all three.
    for (capable, required) in [(false, false), (true, false)] {
        let mut ap = AccessPoint::new(Bssid::parse(BSSID).expect("bssid"));
        ap.pmf_capable = capable;
        ap.pmf_required = required;
        assert_eq!(default_punt_modes(&ap), all_modes);
    }
    // REQUIRED / INVALID -> CSA only.
    for (capable, required) in [(true, true), (false, true)] {
        let mut ap = AccessPoint::new(Bssid::parse(BSSID).expect("bssid"));
        ap.pmf_capable = capable;
        ap.pmf_required = required;
        assert_eq!(default_punt_modes(&ap), vec![PuntMode::Csa]);
    }
}

#[test]
fn csa_target_channel_cases() {
    assert_eq!(csa_target_channel(1, None), 6);
    assert_eq!(csa_target_channel(11, None), 1);
    assert_eq!(csa_target_channel(36, None), 40);
    assert_eq!(csa_target_channel(56, None), 36);
    assert_eq!(csa_target_channel(100, None), 36);
    assert_eq!(csa_target_channel(11, Some(1)), 1);
    assert_eq!(csa_target_channel(11, Some(11)), 1);
}

#[test]
fn own_bssid_marks_twin_and_keys_capture_on_it() {
    let array = Arc::new(FakeArray::default());
    let own_bssid = "94:83:c4:8c:3f:79";
    let own_b = str_to_mac(own_bssid).expect("own bssid");

    // Seed the twin AP entry with an empty handshake map.
    let mut twin_ap = AccessPoint::new(Bssid::parse(own_bssid).expect("twin bssid"));
    twin_ap.ssid = Some(SSID.to_string());
    twin_ap.ssid_bytes = Some(SsidBytes::new(SSID.as_bytes()));
    array.access_points.lock().unwrap().insert(own_bssid.to_string(), twin_ap);

    let twin = FakeIface::new(1);
    let punt = FakeIface::new(11);
    let mut campaign = EvilTwinCampaign::new(
        Arc::clone(&array) as Arc<dyn RadioArray + Send + Sync>,
        target(),
        input(twin.clone(), punt.clone(), vec![PuntMode::Csa], own_bssid),
    )
    .expect("campaign");

    assert!(!campaign.same_bssid());
    assert_eq!(campaign.twin_bssid(), own_bssid);

    // Verify twin beacon Addr2/Addr3 rewritten.
    let twin_beacon = campaign.twin_beacon();
    assert_eq!(&twin_beacon[10..16], &own_b);
    assert_eq!(&twin_beacon[16..22], &own_b);

    // Inject a crackable handshake on the twin entry AFTER loop start (so it's "new").
    let array_clone = Arc::clone(&array);
    let own_bssid_clone = own_bssid.to_string();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        let hs = crackable_hs();
        array_clone
            .access_points
            .lock()
            .unwrap()
            .get_mut(&own_bssid_clone)
            .unwrap()
            .handshakes
            .insert(MacAddress::parse(CLIENT).expect("client"), hs);
    });

    let stop = Arc::new(AtomicBool::new(false));
    let mut cx = CampaignContext::new(Arc::clone(&stop), Box::new(|_| {}));
    campaign.loop_body(&mut cx).expect("loop");
    campaign.teardown().expect("teardown");

    assert!(campaign.captured);
    assert!(array.evil_twins.lock().unwrap().contains(&own_bssid.to_string()));
    assert_eq!(array.injected_beacons.lock().unwrap().len(), 1);
}

#[test]
fn arms_punts_and_tears_down() {
    let array = Arc::new(FakeArray::default());
    // Seed target AP with empty handshakes (nothing crackable yet).
    let mut target_ap = target();
    target_ap.handshakes = BTreeMap::new();
    array.access_points.lock().unwrap().insert(BSSID.to_string(), target_ap);

    let twin = FakeIface::new(1);
    let punt = FakeIface::new(11);
    let mut campaign = EvilTwinCampaign::new(
        Arc::clone(&array) as Arc<dyn RadioArray + Send + Sync>,
        target(),
        input(twin.clone(), punt.clone(), vec![PuntMode::Deauth, PuntMode::Csa], BSSID),
    )
    .expect("campaign");

    let stop = Arc::new(AtomicBool::new(false));
    let mut cx = CampaignContext::new(Arc::clone(&stop), Box::new(|_| {}));

    // Run loop briefly then stop.
    std::thread::spawn({
        let stop = Arc::clone(&stop);
        move || {
            std::thread::sleep(Duration::from_millis(50));
            stop.store(true, Ordering::SeqCst);
        }
    });
    campaign.loop_body(&mut cx).expect("loop");
    campaign.teardown().expect("teardown");

    assert!(!campaign.captured);
    // Twin armed, channel restored, beaconed.
    assert!(twin.arms() >= 1);
    assert_eq!(twin.current_channel(), 11);
    assert!(!twin.sent().is_empty());
    // Punt ran on target channel.
    assert_eq!(punt.current_channel(), 11);
    assert!(!punt.sent().is_empty());
    // Torn down once.
    assert_eq!(twin.clears(), 1);
    // Same BSSID: no injected beacons (target's record used).
    assert!(array.injected_beacons.lock().unwrap().is_empty());
}

#[test]
fn stops_on_crackable_handshake_captured_after_start() {
    let array = Arc::new(FakeArray::default());
    let mut target_ap = target();
    target_ap.handshakes = BTreeMap::new();
    array.access_points.lock().unwrap().insert(BSSID.to_string(), target_ap);

    let twin = FakeIface::new(1);
    let punt = FakeIface::new(11);
    let mut campaign = EvilTwinCampaign::new(
        Arc::clone(&array) as Arc<dyn RadioArray + Send + Sync>,
        target(),
        input(twin.clone(), punt.clone(), vec![PuntMode::Deauth, PuntMode::Csa], BSSID),
    )
    .expect("campaign");

    // Inject crackable handshake after a brief delay.
    let array_clone = Arc::clone(&array);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        let hs = crackable_hs();
        array_clone
            .access_points
            .lock()
            .unwrap()
            .get_mut(BSSID)
            .unwrap()
            .handshakes
            .insert(MacAddress::parse(CLIENT).expect("client"), hs);
    });

    let stop = Arc::new(AtomicBool::new(false));
    let mut cx = CampaignContext::new(stop, Box::new(|_| {}));
    campaign.loop_body(&mut cx).expect("loop");
    campaign.teardown().expect("teardown");

    assert!(campaign.captured);
}

#[test]
fn record_injected_m1_pairs_with_real_m2() {
    let mut sink = OfflineSink::new();
    let beacon = beacon_bytes();
    let parsed = WlanFrameParser::parse_80211_frame(&beacon, -40).expect("beacon");
    sink.update(&parsed, "card0", 11, None);

    let ap = sink.access_points.get(&Bssid::parse(BSSID).expect("bssid")).expect("ap");
    assert_eq!(ap.akm_suites, vec![AKM_PSK]);
    assert_eq!(ap.last_beacon_frame.as_ref(), Some(&beacon));

    let bssid_bytes = str_to_mac(BSSID).expect("bssid");
    let client_bytes = str_to_mac(CLIENT).expect("client");
    let m1 = eapol_m1(&bssid_bytes, &client_bytes, &[0xaa; 32], 1).expect("m1");
    sink.record_injected_eapol(&m1);

    // Build and inject M2 (MIC must be non-zero for crackable_pairs).
    let mic: Vec<u8> = (0..16u8).collect();
    let m2_payload =
        eapol_key(0x010A, 0, 1, &[0x02; 32], &generic_rsn_ie(), &mic).expect("m2 payload");
    let m2 = data_header(true, &bssid_bytes, &client_bytes);
    let mut m2_frame = m2;
    m2_frame.extend_from_slice(&LLC_SNAP_EAPOL);
    m2_frame.extend_from_slice(&m2_payload);
    let parsed_m2 = WlanFrameParser::parse_80211_frame(&m2_frame, -40).expect("m2");
    sink.update(&parsed_m2, "card0", 11, None);

    let client_mac = MacAddress::parse(CLIENT).expect("client");
    let hs = sink
        .access_points
        .get(&Bssid::parse(BSSID).expect("bssid"))
        .and_then(|ap| ap.handshakes.get(&client_mac))
        .expect("handshake");

    let msg_nums: std::collections::BTreeSet<u8> = hs.messages.iter().map(|m| m.msg_num).collect();
    assert_eq!(msg_nums, [1, 2].into_iter().collect());
    assert!(!crackable_pairs(hs).is_empty());
}

#[test]
fn record_injected_beacon_reuses_the_beacon_handler() {
    let mut sink = OfflineSink::new();
    let beacon = beacon_bytes();
    let twin_b = str_to_mac("02:00:00:00:00:02").expect("twin b");
    let twin = beacon_clone(&beacon, 1, Some(&twin_b)).expect("clone");
    sink.record_injected_beacon(&twin, "card0", 1);

    let twin_bssid = Bssid::parse("02:00:00:00:00:02").expect("twin bssid");
    let ap = sink.access_points.get(&twin_bssid).expect("twin ap");
    assert_eq!(ap.ssid.as_deref(), Some(SSID));
    assert_eq!(ap.channel.get(), 1);
    assert_eq!(ap.akm_suites, vec![AKM_PSK]);
    assert_eq!(ap.beacons, 1);
}

#[test]
fn m2_pairs_with_resent_m1_replay_counter() {
    let mut sink = OfflineSink::new();
    let beacon = beacon_bytes();
    let parsed = WlanFrameParser::parse_80211_frame(&beacon, -40).expect("beacon");
    sink.update(&parsed, "card0", 11, None);

    let bssid_bytes = str_to_mac(BSSID).expect("bssid");
    let client_bytes = str_to_mac(CLIENT).expect("client");
    let anonce = [0xaa; 32];

    // Record M1 replays 1-4.
    for replay in 1..=4 {
        let m1 = eapol_m1(&bssid_bytes, &client_bytes, &anonce, replay).expect("m1");
        sink.record_injected_eapol(&m1);
    }

    // M2 echoing replay 3 (MIC non-zero).
    let mic: Vec<u8> = (0..16u8).collect();
    let m2_payload = eapol_key(0x010A, 0, 3, &[0x02; 32], &generic_rsn_ie(), &mic).expect("m2");
    let mut m2_frame = data_header(true, &bssid_bytes, &client_bytes);
    m2_frame.extend_from_slice(&LLC_SNAP_EAPOL);
    m2_frame.extend_from_slice(&m2_payload);
    let parsed_m2 = WlanFrameParser::parse_80211_frame(&m2_frame, -40).expect("m2");
    sink.update(&parsed_m2, "card0", 11, None);

    let client_mac = MacAddress::parse(CLIENT).expect("client");
    let hs = sink
        .access_points
        .get(&Bssid::parse(BSSID).expect("bssid"))
        .and_then(|ap| ap.handshakes.get(&client_mac))
        .expect("handshake");

    let pairs = crackable_pairs(hs);
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0].anonce_frame.replay_hex, "0000000000000003");
}
