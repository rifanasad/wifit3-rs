//! WPS M1 identity probe (`campaigns/probe/wps_m1.py`): associate with the
//! WPS registrar vendor IE as an enrollee, answer the AP's EAP Identity
//! Request, and trigger an M1 by NACKing it; M1's manufacturer/model
//! attributes feed `ap.identity`.
//!
//! Typed differences: the baseline's `async` waits become blocking
//! [`WpsTransport`] calls on the probe thread; the auth/assoc exchange is the
//! injectable [`AssociationBuilder`] boundary, and the baseline's
//! `auth_timeout`/`assoc_timeout` kwargs are owned by the builder.

use std::collections::BTreeMap;
use std::thread;
use std::time::{Duration, Instant};

use wifit3_crypto::dh::os_random;
use wifit3_protocol::deauth::build_client_leaving;
use wifit3_protocol::wsc::{
    ATTR_ENROLLEE_NONCE, ENROLLEE_IDENTITY, WPS_M1, WPS_REQ_REGISTRAR, WSC_NACK,
    apply_wsc_identity, build_data_frame, build_wsc_nack, eap_identity_response, eap_wsc_response,
    eapol_start, parse_rx_frame, wps_assoc_ie,
};
use wifit3_types::models::{AccessPoint, IdSource};
use wifit3_wireless::radio::{LeaseSpec, RadioArray};
use wifit3_wireless::station::{AssociationBuilder, LiveTransport, WlanTransport, WpsTransport};

use crate::probe::base::{BaseApProbe, ProbeResult};

/// How long to wait for the AP's reply to our NACK before giving up on it.
const NACK_REPLY_TIMEOUT: Duration = Duration::from_millis(500);
/// How long the leased card settles on the AP's channel before associating.
const SETTLE: Duration = Duration::from_millis(100);
/// Association rounds before giving up (the baseline's `associate(attempts=2)`).
const ASSOC_ATTEMPTS: usize = 2;
/// EAPOL-Start resend interval while waiting for the AP (`resend_interval`).
const RESEND_INTERVAL: Duration = Duration::from_millis(350);
/// Maximum EAPOL-Start resends (`max_resends`).
const MAX_RESENDS: usize = 8;
/// Total wait for an M1 (`total_timeout`).
const TOTAL_TIMEOUT: Duration = Duration::from_millis(3500);

/// WPS M1 identity probe via Open Association.
#[derive(Debug, Clone, Copy, Default)]
pub struct WpsM1Probe;

impl WpsM1Probe {
    /// The probe's registry name.
    pub const NAME: &'static str = "wps_m1";
}

/// Trigger an M1 with the default resend knobs.
pub fn trigger_m1(
    transport: &mut dyn WpsTransport,
    bssid: &[u8; 6],
    our_mac: &[u8; 6],
) -> Option<BTreeMap<u16, Vec<u8>>> {
    trigger_m1_with(transport, bssid, our_mac, RESEND_INTERVAL, MAX_RESENDS, TOTAL_TIMEOUT)
}

/// Answer the AP's Identity Request and NACK its M1 so the AP replies with
/// M1 (or repeats it), returning M1's parsed attributes. `None` when the AP
/// never sent M1 before `total_timeout`.
pub fn trigger_m1_with(
    transport: &mut dyn WpsTransport,
    bssid: &[u8; 6],
    our_mac: &[u8; 6],
    resend_interval: Duration,
    max_resends: usize,
    total_timeout: Duration,
) -> Option<BTreeMap<u16, Vec<u8>>> {
    let deadline = Instant::now() + total_timeout;
    let start = build_data_frame(bssid, our_mac, bssid, &eapol_start());
    let _ = transport.send_no_wait(&start);
    let mut last = start;
    let mut last_send = Instant::now();
    let mut resends = 0usize;

    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let slice_timeout = resend_interval.min(remaining);
        if slice_timeout.is_zero() {
            break;
        }
        let frame = transport.recv(slice_timeout);
        let now = Instant::now();
        let Some(frame) = frame else {
            if resends < max_resends {
                let _ = transport.send_no_wait(&last);
                last_send = now;
                resends += 1;
            }
            continue;
        };
        let Some(parsed) = parse_rx_frame(&frame) else {
            if now.duration_since(last_send) >= resend_interval && resends < max_resends {
                let _ = transport.send_no_wait(&last);
                last_send = now;
                resends += 1;
            }
            continue;
        };
        if parsed.is_identity_request {
            last = build_data_frame(
                bssid,
                our_mac,
                bssid,
                &eap_identity_response(parsed.eap_id, ENROLLEE_IDENTITY),
            );
            let _ = transport.send_no_wait(&last);
            last_send = now;
            resends = 0;
        } else if parsed.wsc_msg_type == WPS_M1 {
            let nonce_e =
                parsed.attrs.get(&ATTR_ENROLLEE_NONCE).cloned().unwrap_or_else(|| vec![0u8; 16]);
            let nonce_r = os_random(16).unwrap_or_else(|_| vec![0u8; 16]);
            let nack = build_data_frame(
                bssid,
                our_mac,
                bssid,
                &eap_wsc_response(parsed.eap_id, WSC_NACK, &build_wsc_nack(&nonce_e, &nonce_r, 0)),
            );
            let _ = transport.send_no_wait(&nack);
            let nack_deadline = Instant::now() + NACK_REPLY_TIMEOUT;
            while Instant::now() < nack_deadline {
                let remaining = nack_deadline.saturating_duration_since(Instant::now());
                let Some(reply) = transport.recv(remaining) else {
                    break;
                };
                let Some(reply_parsed) = parse_rx_frame(&reply) else {
                    continue;
                };
                if reply_parsed.is_eap_failure {
                    break;
                }
                if reply_parsed.wsc_msg_type == WPS_M1 {
                    let _ = transport.send_no_wait(&nack);
                }
            }
            return Some(parsed.attrs);
        }
    }
    None
}

impl BaseApProbe for WpsM1Probe {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn can_probe(&self, ap: &AccessPoint) -> bool {
        ap.wps
    }

    fn probe(
        &self,
        array: &dyn RadioArray,
        ap: &mut AccessPoint,
        association_builder: &mut AssociationBuilder,
    ) -> ProbeResult {
        let bssid = ap.bssid.bytes();
        let mut lease = match array.lease(LeaseSpec {
            channel: ap.channel,
            bssid: Some(ap.bssid),
            enable_rx_acks: false,
            active_monitor: true,
        }) {
            Ok(lease) => lease,
            Err(error) => {
                return ProbeResult {
                    ok: false,
                    detail: format!("lease failed: {error}"),
                    ..ProbeResult::default()
                };
            }
        };
        let Some(our_mac) = lease.active_monitor_mac() else {
            return ProbeResult {
                ok: false,
                detail: "lease has no active-monitor MAC".to_string(),
                ..ProbeResult::default()
            };
        };
        thread::sleep(SETTLE);

        let trailer = wps_assoc_ie(WPS_REQ_REGISTRAR, ap.wps_version.as_deref() == Some("2.0"));
        let mut association = (association_builder)(lease.interface(), our_mac);
        association.set_assoc_trailer_ies(&trailer);
        association.start();
        let associated = association.associate(ASSOC_ATTEMPTS);
        let association_failure = if associated {
            None
        } else {
            Some(association.fail_reason().unwrap_or_else(|| "no association response".to_string()))
        };

        let mut transport = WlanTransport::new(bssid, our_mac);
        let mut attrs = None;
        if associated {
            transport.start(lease.interface());
            let mut live = LiveTransport::new(&transport, lease.interface());
            attrs = trigger_m1(&mut live, &bssid, &our_mac);
        }
        transport.stop(lease.interface());
        association.stop();
        let _ = lease.interface().send_no_wait(&build_client_leaving(&bssid, &our_mac, true));
        drop(lease);

        if let Some(detail) = association_failure {
            return ProbeResult { ok: false, detail, ..ProbeResult::default() };
        }
        let Some(attrs) = attrs else {
            return ProbeResult {
                ok: false,
                detail: "no WPS M1 response".to_string(),
                ..ProbeResult::default()
            };
        };
        if attrs.is_empty() || !apply_wsc_identity(&mut ap.identity, IdSource::WscM1, &attrs) {
            return ProbeResult {
                ok: false,
                detail: "no WPS M1 response".to_string(),
                ..ProbeResult::default()
            };
        }
        ProbeResult {
            ok: true,
            source: IdSource::WscM1.label().to_string(),
            detail: String::new(),
            vendor: ap.identity.manufacturer().map(str::to_string),
            model: ap.identity.model().map(str::to_string),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io;
    use std::sync::{Arc, Mutex};

    use wifit3_protocol::eapol::LLC_SNAP_EAPOL;
    use wifit3_protocol::packet::{Packet, PacketBase, PacketBody};
    use wifit3_protocol::wsc::{
        ATTR_MANUFACTURER, ATTR_MSG_TYPE, ATTR_VERSION, EAP_FAILURE, EAP_REQUEST, EAP_RESPONSE,
        EAP_TYPE_EXPANDED, WFA_VENDOR_ID, WFA_VENDOR_TYPE_SIMPLECONFIG, WPS_M1, WPS_VERSION,
        WSC_MSG, WSC_NACK,
    };
    use wifit3_types::newtypes::{Bssid, Channel, SsidBytes};
    use wifit3_wireless::radio::{RadioInterface, RadioLease, RxCallback};
    use wifit3_wireless::station::{AssocState, Association};

    const BSSID: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    const OUR_MAC: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    const BSSID_STR: &str = "11:22:33:44:55:66";
    const OUR_MAC_STR: &str = "aa:bb:cc:dd:ee:ff";

    fn ap_frame(eap: &[u8]) -> Vec<u8> {
        let mut out = vec![0x08, 0x02, 0x00, 0x00];
        out.extend_from_slice(&OUR_MAC);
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

    fn tlv(attr: u16, value: &[u8]) -> Vec<u8> {
        let mut out = attr.to_be_bytes().to_vec();
        out.extend_from_slice(&u16::try_from(value.len()).expect("tlv len").to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    fn m1_frame() -> Vec<u8> {
        let mut attrs = tlv(ATTR_VERSION, &[WPS_VERSION]);
        attrs.extend_from_slice(&tlv(ATTR_MSG_TYPE, &[WPS_M1]));
        attrs.extend_from_slice(&tlv(ATTR_ENROLLEE_NONCE, &(0u8..16).collect::<Vec<_>>()));
        attrs.extend_from_slice(&tlv(ATTR_MANUFACTURER, b"Acme"));
        let mut expanded = vec![EAP_TYPE_EXPANDED];
        expanded.extend_from_slice(&WFA_VENDOR_ID);
        expanded.extend_from_slice(&WFA_VENDOR_TYPE_SIMPLECONFIG);
        expanded.extend_from_slice(&[WSC_MSG, 0x00]);
        expanded.extend_from_slice(&attrs);
        ap_frame(&eap_packet(EAP_REQUEST, 7, &expanded))
    }

    fn eap_failure_frame(eap_id: u8) -> Vec<u8> {
        ap_frame(&eap_packet(EAP_FAILURE, eap_id, &[]))
    }

    struct SilentTransport {
        sent: Vec<Vec<u8>>,
    }

    impl WpsTransport for SilentTransport {
        fn send_until_ack(&mut self, _frame: &[u8], _max_retries: usize) -> io::Result<bool> {
            Ok(false)
        }
        fn send_no_wait(&mut self, frame: &[u8]) -> io::Result<()> {
            self.sent.push(frame.to_vec());
            Ok(())
        }
        fn recv(&mut self, _timeout: Duration) -> Option<Vec<u8>> {
            thread::sleep(Duration::from_millis(10));
            None
        }
    }

    struct ApTransport {
        sent: Vec<Vec<u8>>,
        replies: VecDeque<Vec<u8>>,
    }

    impl WpsTransport for ApTransport {
        fn send_until_ack(&mut self, _frame: &[u8], _max_retries: usize) -> io::Result<bool> {
            Ok(false)
        }
        fn send_no_wait(&mut self, frame: &[u8]) -> io::Result<()> {
            self.sent.push(frame.to_vec());
            Ok(())
        }
        fn recv(&mut self, _timeout: Duration) -> Option<Vec<u8>> {
            self.replies.pop_front()
        }
    }

    #[test]
    fn trigger_m1_times_out_cleanly() {
        let mut transport = SilentTransport { sent: Vec::new() };
        let result = trigger_m1_with(
            &mut transport,
            &BSSID,
            &OUR_MAC,
            Duration::from_millis(20),
            2,
            Duration::from_millis(80),
        );
        assert!(result.is_none());
        assert!(transport.sent.len() >= 2);
    }

    #[test]
    fn trigger_m1_nacks_m1_and_waits_for_eap_failure() {
        let mut transport = ApTransport {
            sent: Vec::new(),
            replies: VecDeque::from([m1_frame(), eap_failure_frame(7)]),
        };
        let attrs = trigger_m1(&mut transport, &BSSID, &OUR_MAC).expect("m1 attrs");
        assert_eq!(attrs.get(&ATTR_MANUFACTURER).map(Vec::as_slice), Some(b"Acme".as_slice()));
        let nack = parse_rx_frame(transport.sent.last().expect("nack sent")).expect("parsed nack");
        assert_eq!(nack.eap_code, EAP_RESPONSE);
        assert_eq!(nack.eap_id, 7);
        assert_eq!(nack.wsc_opcode, WSC_NACK);
        assert_eq!(
            nack.attrs.get(&ATTR_ENROLLEE_NONCE).map(Vec::as_slice),
            Some((0u8..16).collect::<Vec<_>>().as_slice())
        );
        assert!(transport.replies.is_empty());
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
        callbacks: Arc<Mutex<Vec<(u64, RxCallback)>>>,
        initial_frames: Vec<Vec<u8>>,
        next_id: u64,
    }

    impl FakeIface {
        fn new(initial_frames: Vec<Vec<u8>>) -> Self {
            Self { log: Arc::default(), callbacks: Arc::default(), initial_frames, next_id: 1 }
        }
    }

    impl RadioInterface for FakeIface {
        fn current_channel(&self) -> Channel {
            Channel::new(6)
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
            self.callbacks.lock().unwrap().push((id, Arc::clone(&callback)));
            for raw in &self.initial_frames {
                callback(fake_packet(raw.clone()));
            }
            id
        }
        fn unregister_rx_callback(&mut self, id: u64) {
            self.log.lock().unwrap().unregistered.push(id);
            self.callbacks.lock().unwrap().retain(|(sub_id, _)| *sub_id != id);
        }
    }

    fn fake_packet(raw: Vec<u8>) -> Packet {
        Packet {
            base: PacketBase {
                type_label: "eapol".to_string(),
                type_id: 2,
                subtype_id: 0,
                bssid: BSSID_STR.to_string(),
                source: BSSID_STR.to_string(),
                dest: OUR_MAC_STR.to_string(),
                to_ds: false,
                from_ds: true,
                rssi: -40,
                raw,
                ssid: None,
                ssid_bytes: None,
            },
            body: PacketBody::Data,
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
            Some(OUR_MAC)
        }
        fn set_random_mac(&mut self) -> io::Result<[u8; 6]> {
            Ok(OUR_MAC)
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
        started: Arc<Mutex<usize>>,
        stopped: Arc<Mutex<usize>>,
        associated: bool,
        fail_reason: Option<String>,
    }

    struct ScriptedAssociation {
        log: AssocLog,
    }

    impl Association for ScriptedAssociation {
        fn start(&mut self) {
            *self.log.started.lock().unwrap() += 1;
        }
        fn stop(&mut self) {
            *self.log.stopped.lock().unwrap() += 1;
        }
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
            self.log.associated
        }
        fn fail_reason(&self) -> Option<String> {
            self.log.fail_reason.clone()
        }
        fn associate_as(&mut self, _ssid_bytes: &[u8]) -> Option<u16> {
            Some(0)
        }
        fn state(&self) -> AssocState {
            if self.log.associated { AssocState::Associated } else { AssocState::Unauthenticated }
        }
        fn assoc_req_frame(&self, _ssid_bytes: &[u8]) -> Vec<u8> {
            Vec::new()
        }
    }

    fn builder_for(log: AssocLog) -> AssociationBuilder {
        Box::new(move |_iface: &mut dyn RadioInterface, _mac: [u8; 6]| {
            Box::new(ScriptedAssociation { log: log.clone() }) as Box<dyn Association>
        })
    }

    #[test]
    fn wps_m1_probe_records_identity_and_cleans_up() {
        let reply = eap_failure_frame(7);
        let iface = FakeIface::new(vec![m1_frame(), reply]);
        let leased = Arc::default();
        let array = FakeArray { iface: iface.clone(), leased: Arc::clone(&leased) };
        let mut ap = AccessPoint::new(Bssid::parse(BSSID_STR).expect("bssid"));
        ap.ssid = Some("TestNet".to_string());
        ap.ssid_bytes = Some(SsidBytes::new(b"TestNet"));
        ap.channel = Channel::new(6);
        ap.wps = true;
        ap.wps_version = Some("2.0".to_string());
        let log = AssocLog { associated: true, ..AssocLog::default() };
        let mut builder = builder_for(log.clone());

        let result = WpsM1Probe.probe(&array, &mut ap, &mut builder);

        assert!(result.ok, "probe failed: {}", result.detail);
        assert_eq!(result.source, "WSC M1");
        assert_eq!(result.vendor.as_deref(), Some("Acme"));
        assert_eq!(ap.identity.manufacturer(), Some("Acme"));
        assert_eq!(*log.trailer.lock().unwrap(), wps_assoc_ie(WPS_REQ_REGISTRAR, true));
        assert_eq!(*log.attempts.lock().unwrap(), 2);
        assert_eq!(*log.started.lock().unwrap(), 1);
        assert_eq!(*log.stopped.lock().unwrap(), 1);
        let specs = leased.lock().unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].channel, Channel::new(6));
        assert_eq!(specs[0].bssid, Some(ap.bssid));
        assert!(!specs[0].enable_rx_acks);
        assert!(specs[0].active_monitor);
        let iface_log = iface.log.lock().unwrap();
        assert_eq!(iface_log.callback_ids.len(), 1);
        assert_eq!(iface_log.unregistered, iface_log.callback_ids.clone());
        let leaving = iface_log.plain_sends.last().expect("leaving deauth");
        assert_eq!(leaving[0], 0xc0);
        assert_eq!(leaving[24..26], [3, 0]);
    }

    #[test]
    fn wps_m1_probe_reports_association_failure() {
        let iface = FakeIface::new(Vec::new());
        let array = FakeArray { iface: iface.clone(), leased: Arc::default() };
        let mut ap = AccessPoint::new(Bssid::parse(BSSID_STR).expect("bssid"));
        ap.ssid = Some("TestNet".to_string());
        ap.ssid_bytes = Some(SsidBytes::new(b"TestNet"));
        ap.wps = true;
        let log = AssocLog {
            associated: false,
            fail_reason: Some("Assoc rejected (status 15: rejected)".to_string()),
            ..AssocLog::default()
        };
        let mut builder = builder_for(log);

        let result = WpsM1Probe.probe(&array, &mut ap, &mut builder);

        assert!(!result.ok);
        assert_eq!(result.detail, "Assoc rejected (status 15: rejected)");
        let iface_log = iface.log.lock().unwrap();
        assert!(iface_log.callback_ids.is_empty());
        assert_eq!(iface_log.plain_sends.len(), 1);
        assert_eq!(iface_log.plain_sends[0][0], 0xc0);
    }
}
