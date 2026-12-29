//! Broadcom `wps_monitor` vs hostapd first-fragment differential
//! (`campaigns/probe/broadcom_wps.py`, from qkaiser/broadcom-wps
//! `broadcom_fingerprint.py`).
//!
//! Associates as a WPS Enrollee, waits for WSC_START, then sends one first
//! fragment that declares a total length of 0 and carries no payload.
//! EAP-Failure or a reason-0 deauth means `wps_monitor`; WSC_FRAG_ACK means
//! hostapd.
//!
//! Typed differences: the baseline's separate `send` callback and recv-only
//! transport collapse into [`ProbePeer`], so the production side can borrow
//! the leased interface once per send without aliasing the RX queue; the
//! baseline's `async` waits become blocking calls on the probe thread.

use std::io;
use std::time::{Duration, Instant};

use wifit3_protocol::deauth::build_client_leaving;
use wifit3_protocol::wsc::{
    EAP_FAILURE, EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS, EAP_TYPE_EXPANDED, ENROLLEE_IDENTITY,
    ParsedEap, WPS_REQ_ENROLLEE, WSC_ACK, WSC_DONE, WSC_FLAG_LENGTH_FIELD, WSC_FLAG_MORE_FRAGMENTS,
    WSC_FRAG_ACK, WSC_MSG, WSC_NACK, WSC_START, build_data_frame, eap_identity_response,
    eap_wsc_response_with_flags, eapol_start, parse_rx_frame, wps_assoc_ie,
};
use wifit3_types::models::AccessPoint;
use wifit3_wireless::radio::{LeaseSpec, RadioArray, RadioInterface};
use wifit3_wireless::station::{AssociationBuilder, WlanTransport};

/// Upstream `DEFAULT_RESPONSE_TIMEOUT`.
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
/// Upstream `RETRANSMIT_INTERVAL`.
pub const RETRANSMIT_INTERVAL: Duration = Duration::from_secs(1);
pub const FRAME_DEAUTH: u8 = 0xC0;
pub const FRAME_DISASSOC: u8 = 0xA0;
/// Association rounds before giving up (the baseline `Association.associate()` default).
const ASSOC_ATTEMPTS: usize = 5;

const LEAVE_FRAME_NAMES: &[(u8, &str)] = &[(FRAME_DEAUTH, "deauth"), (FRAME_DISASSOC, "disassoc")];
const EAP_CODE_NAMES: &[(u8, &str)] = &[
    (EAP_REQUEST, "EAP-Request"),
    (EAP_RESPONSE, "EAP-Response"),
    (EAP_SUCCESS, "EAP-Success"),
    (EAP_FAILURE, "EAP-Failure"),
];
const WSC_OPCODE_NAMES: &[(u8, &str)] = &[
    (WSC_START, "WSC_START"),
    (WSC_ACK, "WSC_ACK"),
    (WSC_NACK, "WSC_NACK"),
    (WSC_MSG, "WSC_MSG"),
    (WSC_DONE, "WSC_DONE"),
    (WSC_FRAG_ACK, "WSC_FRAG_ACK"),
];

fn lookup(table: &[(u8, &'static str)], value: u8) -> Option<&'static str> {
    table.iter().find_map(|(key, name)| (*key == value).then_some(*name))
}

/// Which WPS implementation the AP's first-fragment reply identifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WpsImplementation {
    BroadcomWpsMonitor,
    Hostapd,
    Inconclusive,
}

impl WpsImplementation {
    /// The baseline enum member name, for log lines.
    pub const fn name(self) -> &'static str {
        match self {
            Self::BroadcomWpsMonitor => "BROADCOM_WPS_MONITOR",
            Self::Hostapd => "HOSTAPD",
            Self::Inconclusive => "INCONCLUSIVE",
        }
    }
}

/// The next EAP frame or deauth/disassoc observed from the AP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApEvent {
    pub eap: Option<ParsedEap>,
    /// [`FRAME_DEAUTH`] / [`FRAME_DISASSOC`], or 0 when the event is EAP.
    pub leave_frame: u8,
    pub leave_reason: u16,
}

impl ApEvent {
    pub fn describe(&self) -> String {
        if self.leave_frame != 0 {
            let frame = lookup(LEAVE_FRAME_NAMES, self.leave_frame)
                .map(str::to_string)
                .unwrap_or_else(|| format!("frame 0x{:02x}", self.leave_frame));
            return format!("{frame} reason {}", self.leave_reason);
        }
        match &self.eap {
            Some(eap) => describe_eap(eap),
            None => String::new(),
        }
    }
}

/// The send/recv peer the probe drives: `send_1x` wraps one 802.1X payload
/// into a ToDS data frame (the baseline's `send` callback) and `recv` returns
/// the next AP→us frame (the baseline's transport `recv`).
pub trait ProbePeer {
    fn send_1x(&mut self, payload_1x: &[u8]) -> io::Result<()>;
    fn recv(&mut self, timeout: Duration) -> Option<Vec<u8>>;
}

/// EAP-Response WSC_MSG with Length + More Fragments set, a declared total of
/// 0 and no payload.
pub fn zero_length_first_fragment(eap_id: u8) -> Vec<u8> {
    eap_wsc_response_with_flags(
        eap_id,
        WSC_MSG,
        WSC_FLAG_LENGTH_FIELD | WSC_FLAG_MORE_FRAGMENTS,
        &[0, 0],
    )
}

/// Human description of a parsed EAP frame (the baseline `describe_eap`).
pub fn describe_eap(eap: &ParsedEap) -> String {
    let code = lookup(EAP_CODE_NAMES, eap.eap_code)
        .map(str::to_string)
        .unwrap_or_else(|| format!("EAP code {}", eap.eap_code));
    if eap.eap_type == EAP_TYPE_EXPANDED {
        let opcode = lookup(WSC_OPCODE_NAMES, eap.wsc_opcode)
            .map(str::to_string)
            .unwrap_or_else(|| format!("op-code 0x{:02x}", eap.wsc_opcode));
        return format!("{code}/{opcode} (id {})", eap.eap_id);
    }
    if eap.eap_type != 0 {
        return format!("{code} type {} (id {})", eap.eap_type, eap.eap_id);
    }
    format!("{code} (id {})", eap.eap_id)
}

/// The next EAP frame or deauth/disassoc from the AP within `timeout`;
/// `None` on silence.
pub fn next_event(peer: &mut dyn ProbePeer, timeout: Duration) -> Option<ApEvent> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let frame = peer.recv(remaining)?;
        if let Some(&first) = frame.first() {
            if (first == FRAME_DEAUTH || first == FRAME_DISASSOC) && frame.len() >= 26 {
                return Some(ApEvent {
                    eap: None,
                    leave_frame: first,
                    leave_reason: u16::from_le_bytes([frame[24], frame[25]]),
                });
            }
        }
        if let Some(parsed) = parse_rx_frame(&frame) {
            return Some(ApEvent { eap: Some(parsed), leave_frame: 0, leave_reason: 0 });
        }
    }
}

/// Upstream `_start_wps`: returns the Identity Request id, the WSC_START id,
/// and the event that ended WPS entry early, if any.
pub fn enter_wps(peer: &mut dyn ProbePeer) -> (Option<u8>, Option<u8>, Option<ApEvent>) {
    let mut last = eapol_start();
    let _ = peer.send_1x(&last);
    let mut identity_id = None;
    let deadline = Instant::now() + RESPONSE_TIMEOUT;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout = RETRANSMIT_INTERVAL.min(remaining);
        let event = next_event(peer, timeout);
        let Some(event) = event else {
            if Instant::now() < deadline {
                let _ = peer.send_1x(&last);
            }
            continue;
        };
        let ended =
            event.leave_frame != 0 || event.eap.as_ref().is_some_and(|eap| eap.is_eap_failure);
        if ended {
            return (identity_id, None, Some(event));
        }
        let eap_id = match event.eap.as_ref() {
            Some(eap) => eap.eap_id,
            None => continue,
        };
        let eap = event.eap.as_ref().expect("checked above");
        if eap.is_identity_request {
            identity_id = Some(eap_id);
            last = eap_identity_response(eap_id, ENROLLEE_IDENTITY);
            let _ = peer.send_1x(&last);
        } else if eap.eap_code == EAP_REQUEST && eap.wsc_opcode == WSC_START {
            return (identity_id, Some(eap_id), None);
        }
    }
    (identity_id, None, None)
}

/// Upstream `probe_first_fragment`: returns the implementation classification
/// and the AP's response description.
pub fn send_fragment(peer: &mut dyn ProbePeer, eap_id: u8) -> (WpsImplementation, String) {
    let fragment = zero_length_first_fragment(eap_id);
    let deadline = Instant::now() + RESPONSE_TIMEOUT;
    while Instant::now() < deadline {
        let _ = peer.send_1x(&fragment);
        let remaining = deadline.saturating_duration_since(Instant::now());
        let event = next_event(peer, RETRANSMIT_INTERVAL.min(remaining));
        let Some(event) = event else {
            continue;
        };
        if event.leave_frame != 0 {
            if event.leave_frame == FRAME_DEAUTH && event.leave_reason == 0 {
                return (WpsImplementation::BroadcomWpsMonitor, event.describe());
            }
            return (WpsImplementation::Inconclusive, event.describe());
        }
        let Some(eap) = event.eap.as_ref() else {
            continue;
        };
        if eap.is_identity_request || (eap.eap_code == EAP_REQUEST && eap.wsc_opcode == WSC_START) {
            continue; // retransmit of an earlier request
        }
        if eap.is_eap_failure {
            return (WpsImplementation::BroadcomWpsMonitor, event.describe());
        }
        if eap.eap_code == EAP_REQUEST && eap.wsc_opcode == WSC_FRAG_ACK {
            return (WpsImplementation::Hostapd, event.describe());
        }
        return (WpsImplementation::Inconclusive, event.describe());
    }
    (
        WpsImplementation::Inconclusive,
        format!("no response in {:.0}s", RESPONSE_TIMEOUT.as_secs_f64()),
    )
}

struct DataPeer<'a> {
    transport: &'a WlanTransport,
    iface: &'a mut dyn RadioInterface,
    bssid: [u8; 6],
    our_mac: [u8; 6],
}

impl ProbePeer for DataPeer<'_> {
    fn send_1x(&mut self, payload_1x: &[u8]) -> io::Result<()> {
        let frame = build_data_frame(&self.bssid, &self.our_mac, &self.bssid, payload_1x);
        self.transport.send_no_wait(self.iface, &frame)
    }

    fn recv(&mut self, timeout: Duration) -> Option<Vec<u8>> {
        self.transport.recv(timeout)
    }
}

/// Associate as a WPS Enrollee and classify the AP's reply to a zero-length
/// first fragment.
pub fn probe_wps_implementation(
    array: &dyn RadioArray,
    ap: &AccessPoint,
    association_builder: &mut AssociationBuilder,
) -> WpsImplementation {
    let bssid = ap.bssid.bytes();
    let mut lease = match array.lease(LeaseSpec {
        channel: ap.channel,
        bssid: Some(ap.bssid),
        enable_rx_acks: false,
        active_monitor: true,
    }) {
        Ok(lease) => lease,
        Err(error) => {
            tracing::info!("broadcom-wps: lease failed ({error})");
            return WpsImplementation::Inconclusive;
        }
    };
    let Some(our_mac) = lease.active_monitor_mac() else {
        tracing::info!("broadcom-wps: lease has no active-monitor MAC");
        return WpsImplementation::Inconclusive;
    };
    let mut transport = WlanTransport::new(bssid, our_mac);
    let mut association = (association_builder)(lease.interface(), our_mac);
    association.set_assoc_trailer_ies(&wps_assoc_ie(WPS_REQ_ENROLLEE, false));
    association.start();
    transport.start(lease.interface());

    let mut implementation = WpsImplementation::Inconclusive;
    if association.associate(ASSOC_ATTEMPTS) {
        let mut peer = DataPeer { transport: &transport, iface: lease.interface(), bssid, our_mac };
        let (identity_id, wsc_start_id, early) = enter_wps(&mut peer);
        if let Some(event) = early {
            tracing::info!("broadcom-wps: AP ended WPS entry with {}", event.describe());
        } else {
            let fragment_id = wsc_start_id.or(identity_id);
            if let Some(fragment_id) = fragment_id {
                let (result, response) = send_fragment(&mut peer, fragment_id);
                let start_label =
                    wsc_start_id.map_or_else(|| "None".to_string(), |eap_id| eap_id.to_string());
                tracing::info!(
                    "broadcom-wps: {} (WSC_START id {}, AP response {})",
                    result.name(),
                    start_label,
                    response
                );
                implementation = result;
            } else {
                tracing::info!("broadcom-wps: no Identity Request to take an EAP id from");
            }
        }
    } else {
        tracing::info!("broadcom-wps: no association ({:?})", association.fail_reason());
    }

    let _ = lease.interface().send_no_wait(&build_client_leaving(&bssid, &our_mac, true));
    transport.stop(lease.interface());
    association.stop();
    implementation
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use wifit3_protocol::eapol::LLC_SNAP_EAPOL;
    use wifit3_protocol::packet::{Packet, PacketBase, PacketBody};
    use wifit3_protocol::wsc::{
        EAP_REQUEST, EAP_TYPE_EXPANDED, EAP_TYPE_IDENTITY, WFA_VENDOR_ID,
        WFA_VENDOR_TYPE_SIMPLECONFIG, WSC_MSG,
    };
    use wifit3_types::newtypes::{Bssid, Channel};
    use wifit3_wireless::radio::{RadioInterface, RadioLease, RxCallback};
    use wifit3_wireless::station::{AssocState, Association};

    const BSSID: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const STA: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    const BSSID_STR: &str = "02:00:00:00:00:01";
    const STA_STR: &str = "02:aa:bb:cc:dd:ee";

    fn eapol_frame(eap: &[u8]) -> Vec<u8> {
        let mut out = vec![0x08, 0x02, 0x00, 0x00];
        out.extend_from_slice(&STA);
        out.extend_from_slice(&BSSID);
        out.extend_from_slice(&BSSID);
        out.extend_from_slice(&[0x00, 0x00]);
        out.extend_from_slice(&LLC_SNAP_EAPOL);
        let dot1x_len = u16::try_from(eap.len()).expect("eap len");
        out.extend_from_slice(&[0x01, 0x00]);
        out.extend_from_slice(&dot1x_len.to_be_bytes());
        out.extend_from_slice(eap);
        out
    }

    fn eap_packet(code: u8, eap_id: u8, body: &[u8]) -> Vec<u8> {
        let len = u16::try_from(4 + body.len()).expect("eap len");
        let mut out = vec![code, eap_id];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn wsc_request(eap_id: u8, opcode: u8) -> Vec<u8> {
        let mut expanded = vec![EAP_TYPE_EXPANDED];
        expanded.extend_from_slice(&WFA_VENDOR_ID);
        expanded.extend_from_slice(&WFA_VENDOR_TYPE_SIMPLECONFIG);
        expanded.extend_from_slice(&[opcode, 0x00]);
        eapol_frame(&eap_packet(EAP_REQUEST, eap_id, &expanded))
    }

    fn identity_request(eap_id: u8) -> Vec<u8> {
        eapol_frame(&eap_packet(EAP_REQUEST, eap_id, &[EAP_TYPE_IDENTITY]))
    }

    fn eap_failure(eap_id: u8) -> Vec<u8> {
        eapol_frame(&eap_packet(EAP_FAILURE, eap_id, &[]))
    }

    fn deauth(reason: u16) -> Vec<u8> {
        let mut out = vec![FRAME_DEAUTH, 0, 0, 0];
        out.extend_from_slice(&STA);
        out.extend_from_slice(&BSSID);
        out.extend_from_slice(&BSSID);
        out.extend_from_slice(&[0x00, 0x00]);
        out.extend_from_slice(&reason.to_le_bytes());
        out
    }

    struct ScriptedPeer {
        replies: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
    }

    impl ScriptedPeer {
        fn new(replies: Vec<Vec<u8>>) -> Self {
            Self { replies: replies.into(), sent: Vec::new() }
        }
    }

    impl ProbePeer for ScriptedPeer {
        fn send_1x(&mut self, payload_1x: &[u8]) -> io::Result<()> {
            self.sent.push(payload_1x.to_vec());
            Ok(())
        }
        fn recv(&mut self, _timeout: Duration) -> Option<Vec<u8>> {
            self.replies.pop_front()
        }
    }

    #[test]
    fn zero_length_first_fragment_sets_length_and_more_fragments_with_no_payload() {
        let fragment = zero_length_first_fragment(7);
        let eap = &fragment[4..];
        assert_eq!(&eap[..2], &[EAP_RESPONSE, 7]);
        assert_eq!(eap[12], WSC_MSG);
        assert_eq!(eap[13], WSC_FLAG_LENGTH_FIELD | WSC_FLAG_MORE_FRAGMENTS);
        assert_eq!(&eap[14..], &[0, 0]);
    }

    #[test]
    fn enter_wps_answers_identity_as_enrollee_and_returns_wsc_start_id() {
        let mut peer = ScriptedPeer::new(vec![identity_request(1), wsc_request(2, WSC_START)]);
        let (identity_id, wsc_start_id, early) = enter_wps(&mut peer);
        assert_eq!((identity_id, wsc_start_id), (Some(1), Some(2)));
        assert!(early.is_none());
        assert_eq!(peer.sent[1], eap_identity_response(1, ENROLLEE_IDENTITY));
    }

    #[test]
    fn eap_failure_after_fragment_is_broadcom_wps_monitor() {
        let mut peer = ScriptedPeer::new(vec![eap_failure(2)]);
        let (implementation, _) = send_fragment(&mut peer, 2);
        assert_eq!(implementation, WpsImplementation::BroadcomWpsMonitor);
    }

    #[test]
    fn reason_0_deauth_after_fragment_is_broadcom_wps_monitor() {
        let mut peer = ScriptedPeer::new(vec![deauth(0)]);
        let (implementation, response) = send_fragment(&mut peer, 2);
        assert_eq!(implementation, WpsImplementation::BroadcomWpsMonitor);
        assert_eq!(response, "deauth reason 0");
    }

    #[test]
    fn frag_ack_after_fragment_is_hostapd() {
        let mut peer = ScriptedPeer::new(vec![wsc_request(3, WSC_FRAG_ACK)]);
        let (implementation, _) = send_fragment(&mut peer, 2);
        assert_eq!(implementation, WpsImplementation::Hostapd);
    }

    #[test]
    fn other_deauth_reason_after_fragment_is_inconclusive() {
        let mut peer = ScriptedPeer::new(vec![deauth(7)]);
        let (implementation, response) = send_fragment(&mut peer, 2);
        assert_eq!(implementation, WpsImplementation::Inconclusive);
        assert_eq!(response, "deauth reason 7");
    }

    #[test]
    fn retransmitted_wsc_start_is_skipped_before_the_classifying_reply() {
        let mut peer = ScriptedPeer::new(vec![wsc_request(2, WSC_START), eap_failure(2)]);
        let (implementation, _) = send_fragment(&mut peer, 2);
        assert_eq!(implementation, WpsImplementation::BroadcomWpsMonitor);
        assert_eq!(peer.sent, vec![zero_length_first_fragment(2), zero_length_first_fragment(2)]);
    }

    // ----- full probe wiring -----------------------------------------------------

    #[derive(Default)]
    struct IfaceLog {
        plain_sends: Vec<Vec<u8>>,
        callback_ids: Vec<u64>,
        unregistered: Vec<u64>,
    }

    #[derive(Clone)]
    struct FakeIface {
        log: Arc<Mutex<IfaceLog>>,
        initial_frames: Vec<Vec<u8>>,
        next_id: u64,
    }

    impl FakeIface {
        fn new(initial_frames: Vec<Vec<u8>>) -> Self {
            Self { log: Arc::default(), initial_frames, next_id: 1 }
        }
    }

    impl RadioInterface for FakeIface {
        fn current_channel(&self) -> Channel {
            Channel::new(1)
        }
        fn set_channel(&mut self, _channel: Channel) -> io::Result<()> {
            Ok(())
        }
        fn send_no_wait(&mut self, frame: &[u8]) -> io::Result<()> {
            self.log.lock().unwrap().plain_sends.push(frame.to_vec());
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
        fn register_rx_callback(&mut self, callback: RxCallback) -> u64 {
            let id = self.next_id;
            self.next_id += 1;
            self.log.lock().unwrap().callback_ids.push(id);
            for raw in &self.initial_frames {
                callback(Packet {
                    base: PacketBase {
                        type_label: "eapol".to_string(),
                        type_id: 2,
                        subtype_id: 0,
                        bssid: BSSID_STR.to_string(),
                        source: BSSID_STR.to_string(),
                        dest: STA_STR.to_string(),
                        to_ds: false,
                        from_ds: true,
                        rssi: -40,
                        raw: raw.clone(),
                        ssid: None,
                        ssid_bytes: None,
                    },
                    body: PacketBody::Data,
                });
            }
            id
        }
        fn unregister_rx_callback(&mut self, id: u64) {
            self.log.lock().unwrap().unregistered.push(id);
        }
    }

    struct FakeLease {
        iface: FakeIface,
    }

    impl RadioLease for FakeLease {
        fn interface(&mut self) -> &mut dyn RadioInterface {
            &mut self.iface
        }
        fn active_monitor_mac(&self) -> Option<[u8; 6]> {
            Some(STA)
        }
        fn set_random_mac(&mut self) -> io::Result<[u8; 6]> {
            Ok(STA)
        }
    }

    struct FakeArray {
        iface: FakeIface,
        leased: Arc<Mutex<Vec<LeaseSpec>>>,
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
        fn lease(&self, spec: LeaseSpec) -> io::Result<Box<dyn RadioLease + Send>> {
            self.leased.lock().unwrap().push(spec);
            Ok(Box::new(FakeLease { iface: self.iface.clone() }))
        }
        fn access_point(&self, _bssid: &str) -> Option<AccessPoint> {
            None
        }
        fn clients(&self) -> Vec<(String, wifit3_types::models::Client)> {
            Vec::new()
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
        fn set_handshake_pmkid_akm(&self, _bssid: &str, _client_mac: &str, _akm: u8) {}
    }

    #[derive(Clone, Default)]
    struct AssocLog {
        trailer: Arc<Mutex<Vec<u8>>>,
        attempts: Arc<Mutex<usize>>,
    }

    struct ScriptedAssociation {
        log: AssocLog,
    }

    impl Association for ScriptedAssociation {
        fn start(&mut self) {}
        fn stop(&mut self) {}
        fn set_assoc_trailer_ies(&mut self, ies: &[u8]) {
            *self.log.trailer.lock().unwrap() = ies.to_vec();
        }
        fn authenticate(&mut self) -> bool {
            true
        }
        fn auth_status(&self) -> Option<u16> {
            Some(0)
        }
        fn associate(&mut self, attempts: usize) -> bool {
            *self.log.attempts.lock().unwrap() = attempts;
            true
        }
        fn fail_reason(&self) -> Option<String> {
            None
        }
        fn associate_as(&mut self, _ssid_bytes: &[u8]) -> Option<u16> {
            Some(0)
        }
        fn state(&self) -> AssocState {
            AssocState::Associated
        }
        fn assoc_req_frame(&self, _ssid_bytes: &[u8]) -> Vec<u8> {
            Vec::new()
        }
    }

    #[test]
    fn probe_wps_implementation_classifies_from_scripted_air_exchange() {
        let iface =
            FakeIface::new(vec![identity_request(1), wsc_request(2, WSC_START), eap_failure(2)]);
        let leased = Arc::default();
        let array = FakeArray { iface: iface.clone(), leased: Arc::clone(&leased) };
        let mut ap = AccessPoint::new(Bssid::parse(BSSID_STR).expect("bssid"));
        ap.channel = Channel::new(1);
        ap.wps = true;
        let log = AssocLog::default();
        let captured = log.clone();
        let mut builder: AssociationBuilder =
            Box::new(move |_iface: &mut dyn RadioInterface, _mac: [u8; 6]| {
                Box::new(ScriptedAssociation { log: captured.clone() }) as Box<dyn Association>
            });

        let implementation = probe_wps_implementation(&array, &ap, &mut builder);

        assert_eq!(implementation, WpsImplementation::BroadcomWpsMonitor);
        assert_eq!(*log.trailer.lock().unwrap(), wps_assoc_ie(WPS_REQ_ENROLLEE, false));
        assert_eq!(*log.attempts.lock().unwrap(), 5);
        let specs = leased.lock().unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].bssid, Some(ap.bssid));
        assert!(specs[0].active_monitor);
        let iface_log = iface.log.lock().unwrap();
        assert_eq!(iface_log.callback_ids.len(), 1);
        assert_eq!(iface_log.unregistered, iface_log.callback_ids);
        assert_eq!(iface_log.plain_sends.len(), 4);
        assert_eq!(iface_log.plain_sends.last().expect("leaving")[0], FRAME_DEAUTH);
    }
}
