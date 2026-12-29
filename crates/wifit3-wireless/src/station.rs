//! The 802.11 state-machine boundary campaigns drive (`wlan/station.py`,
//! the campaign-facing slice): open-system Authentication + Association
//! Request against one AP, with the reply-wait the exchange needs.
//!
//! Same plan §16 Phase 9 split as [`crate::radio`]: the campaign state
//! machines are engine-pure and drive this trait, while the real exchange
//! (frame builders, RX matching, timeouts over a live interface) lands with
//! Phase 6 behind hardware sign-off. The baseline's `Association` is a
//! concrete class the campaigns construct directly; here the campaign takes
//! an injectable builder so the exchange stays a boundary (and the baseline's
//! own tests inject a fake the same way — `tests/campaigns/test_decloak.py`).
//!
//! Typed difference: the baseline's `async` waits become blocking calls on
//! the campaign's worker thread; `authenticate`/`associate_as` return the
//! same observable verdicts (`bool` / `Option<status code>`).
//!
//! The `WlanTransport` half of `wlan/station.py` is ported over the
//! [`RadioInterface`] boundary: RX callbacks feed a bounded frame queue (only
//! AP→us frames: Addr1 is our MAC, Addr2 the BSSID), while [`WpsTransport`]
//! is the blocking send/recv surface the WSC exchanges drive.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use wifit3_protocol::packet::Packet;

use crate::radio::{RadioInterface, RxCallback};

/// Where a station stands with one AP (802.11-2020 11.3). `Authenticated`
/// means the 802.11 open-system exchange succeeded, not 802.1X authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssocState {
    Unauthenticated,
    Authenticated,
    Associated,
}

/// Builds the auth/assoc exchange for one leased interface (the baseline's
/// `Association(iface, ...)` constructor call, injected so the exchange stays
/// a boundary until Phase 6; the baseline's tests inject a fake the same way).
/// The builder closes over the AP-specific parameters (trailer IEs, beacon
/// frame, stop predicate); the caller supplies the interface + our MAC.
pub type AssociationBuilder =
    Box<dyn FnMut(&mut dyn RadioInterface, [u8; 6]) -> Box<dyn Association> + Send>;

/// One open-system auth + association session against a single AP.
pub trait Association: Send {
    /// Begin listening for this session's replies.
    fn start(&mut self);

    /// Stop listening (the baseline's `association.stop()` in `finally`).
    fn stop(&mut self);

    /// Set the trailing IEs the Association Request carries (the baseline's
    /// `assoc_trailer_ies` constructor kwarg): a forced RSN IE for the verify
    /// exchange, a WPS vendor IE for registrar/PIN exchanges. Default no-op
    /// — the injected boundary's builder owns its per-campaign parameters.
    fn set_assoc_trailer_ies(&mut self, _ies: &[u8]) {}

    /// Run the open-system Authentication exchange; true when the AP replied
    /// status 0.
    fn authenticate(&mut self) -> bool;

    /// The last Authentication status code, when a reply arrived at all.
    fn auth_status(&self) -> Option<u16>;

    /// Open-auth + assoc as one exchange. Returns true once the AP accepts us
    /// (status 0); an explicit Auth or Assoc reject ends it, silence and
    /// deauths retry up to `attempts` (the baseline's `Association.associate`).
    fn associate(&mut self, attempts: usize) -> bool;

    /// Why the last `associate` failed, or `None` while it succeeded (or has
    /// not run).
    fn fail_reason(&self) -> Option<String>;

    /// Associate under `ssid_bytes` (the raw SSID element payload — the
    /// baseline's Association carries bytes, so a non-UTF-8 SSID survives to
    /// the air); `Some(0)` when the AP accepted, `Some(code)` on a refusal,
    /// `None` when no reply arrived.
    fn associate_as(&mut self, ssid_bytes: &[u8]) -> Option<u16>;

    /// The current state of this session.
    fn state(&self) -> AssocState;

    /// The Association Request frame `associate_as` sends for `ssid_bytes`
    /// (the baseline's `assoc_req_frame`, surfaced for the decloak reveal
    /// record).
    fn assoc_req_frame(&self, ssid_bytes: &[u8]) -> Vec<u8>;
}

/// The blocking send/recv surface the WSC exchanges drive (the baseline's
/// `WpsTransport` Protocol): `WlanTransport` plus a live interface implements
/// it via [`LiveTransport`], and tests provide scripted doubles.
pub trait WpsTransport {
    /// Inject with retry until the frame is ACKed (baseline `max_retries`).
    fn send_until_ack(&mut self, frame: &[u8], max_retries: usize) -> io::Result<bool>;
    /// Fire-and-forget injection (never waits for an ACK).
    fn send_no_wait(&mut self, frame: &[u8]) -> io::Result<()>;
    /// Wait up to `timeout` for the next AP→us frame.
    fn recv(&mut self, timeout: Duration) -> Option<Vec<u8>>;
}

/// RX queue behind the callback; the condvar wakes [`WlanTransport::recv`].
struct FrameQueue {
    frames: Mutex<VecDeque<Vec<u8>>>,
    ready: Condvar,
}

/// Send/recv/drain over a live `RadioInterface` (the blocking `WlanTransport`).
///
/// The transport carries no interface reference: start/stop/send take the
/// interface the campaign's lease exposes, while the RX callback owns only the
/// shared queue. RX keeps AP→us frames exclusively (Addr1 == our MAC, Addr2 ==
/// BSSID), so a caller never trips over its own echoed TX or unrelated traffic.
pub struct WlanTransport {
    bssid: [u8; 6],
    our_mac: [u8; 6],
    frames: Arc<FrameQueue>,
    callback_id: Option<u64>,
}

impl WlanTransport {
    /// Bounded RX queue length (drops the oldest frame on overflow).
    pub const RX_QUEUE_SIZE: usize = 64;

    pub fn new(bssid: [u8; 6], our_mac: [u8; 6]) -> Self {
        Self {
            bssid,
            our_mac,
            frames: Arc::new(FrameQueue {
                frames: Mutex::new(VecDeque::new()),
                ready: Condvar::new(),
            }),
            callback_id: None,
        }
    }

    /// True between a successful `start` and `stop`.
    pub fn is_active(&self) -> bool {
        self.callback_id.is_some()
    }

    /// Subscribe to the interface's RX stream. Idempotent, like the baseline.
    pub fn start(&mut self, iface: &mut dyn RadioInterface) {
        if self.callback_id.is_some() {
            return;
        }
        let frames = Arc::clone(&self.frames);
        let bssid = self.bssid;
        let our_mac = self.our_mac;
        let callback: RxCallback = Arc::new(move |packet: Packet| {
            let frame = &packet.base.raw;
            if frame.len() < 24 {
                return;
            }
            if &frame[4..10] != our_mac.as_slice() || &frame[10..16] != bssid.as_slice() {
                return;
            }
            let mut queue = frames.frames.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if queue.len() >= Self::RX_QUEUE_SIZE {
                queue.pop_front();
            }
            queue.push_back(frame.clone());
            frames.ready.notify_all();
        });
        self.callback_id = Some(iface.register_rx_callback(callback));
    }

    /// Unsubscribe from the RX stream. Idempotent, like the baseline.
    pub fn stop(&mut self, iface: &mut dyn RadioInterface) {
        if let Some(id) = self.callback_id.take() {
            iface.unregister_rx_callback(id);
        }
    }

    pub fn send_until_ack(
        &self,
        iface: &mut dyn RadioInterface,
        frame: &[u8],
        max_retries: usize,
    ) -> io::Result<bool> {
        iface.send_until_ack(frame, max_retries)
    }

    pub fn send_no_wait(&self, iface: &mut dyn RadioInterface, frame: &[u8]) -> io::Result<()> {
        iface.send_no_wait(frame)
    }

    /// Pop the next queued frame, or `None` once `timeout` elapses.
    pub fn recv(&self, timeout: Duration) -> Option<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        let mut queue = self.frames.frames.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if let Some(frame) = queue.pop_front() {
                return Some(frame);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let wait = deadline.saturating_duration_since(now);
            let (guard, status) = self
                .frames
                .ready
                .wait_timeout(queue, wait)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue = guard;
            if status.timed_out() && queue.is_empty() {
                return None;
            }
        }
    }

    /// Drop any queued frames.
    pub fn drain(&self) {
        self.frames.frames.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clear();
    }
}

/// A started [`WlanTransport`] paired with the live interface it sends through:
/// the blocking [`WpsTransport`] the WSC exchanges take.
pub struct LiveTransport<'a> {
    transport: &'a WlanTransport,
    iface: &'a mut dyn RadioInterface,
}

impl<'a> LiveTransport<'a> {
    pub fn new(transport: &'a WlanTransport, iface: &'a mut dyn RadioInterface) -> Self {
        Self { transport, iface }
    }
}

impl WpsTransport for LiveTransport<'_> {
    fn send_until_ack(&mut self, frame: &[u8], max_retries: usize) -> io::Result<bool> {
        self.transport.send_until_ack(self.iface, frame, max_retries)
    }

    fn send_no_wait(&mut self, frame: &[u8]) -> io::Result<()> {
        self.transport.send_no_wait(self.iface, frame)
    }

    fn recv(&mut self, timeout: Duration) -> Option<Vec<u8>> {
        self.transport.recv(timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    use wifit3_protocol::packet::{PacketBase, PacketBody};
    use wifit3_types::newtypes::Channel;

    const BSSID: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const OUR_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

    struct TestIface {
        subs: Vec<(u64, RxCallback)>,
        next_id: u64,
        plain_sends: Vec<Vec<u8>>,
        acked_sends: Vec<(Vec<u8>, usize)>,
    }

    impl TestIface {
        fn new() -> Self {
            Self { subs: Vec::new(), next_id: 0, plain_sends: Vec::new(), acked_sends: Vec::new() }
        }

        fn emit_raw(&self, raw: Vec<u8>) {
            let packet = Packet {
                base: PacketBase {
                    type_label: "data".to_string(),
                    type_id: 2,
                    subtype_id: 0,
                    bssid: "02:00:00:00:00:01".to_string(),
                    source: "02:00:00:00:00:01".to_string(),
                    dest: "02:aa:bb:cc:dd:ee".to_string(),
                    to_ds: false,
                    from_ds: true,
                    rssi: -40,
                    raw,
                    ssid: None,
                    ssid_bytes: None,
                },
                body: PacketBody::Data,
            };
            for (_, callback) in &self.subs {
                callback(packet.clone());
            }
        }
    }

    impl RadioInterface for TestIface {
        fn current_channel(&self) -> Channel {
            Channel::new(1)
        }
        fn set_channel(&mut self, _channel: Channel) -> io::Result<()> {
            Ok(())
        }
        fn send_no_wait(&mut self, frame: &[u8]) -> io::Result<()> {
            self.plain_sends.push(frame.to_vec());
            Ok(())
        }
        fn send_until_ack(&mut self, frame: &[u8], max_retries: usize) -> io::Result<bool> {
            self.acked_sends.push((frame.to_vec(), max_retries));
            Ok(true)
        }
        fn enable_rx_acks(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn disable_rx_acks(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn register_rx_callback(&mut self, callback: RxCallback) -> u64 {
            self.next_id += 1;
            self.subs.push((self.next_id, callback));
            self.next_id
        }
        fn unregister_rx_callback(&mut self, id: u64) {
            self.subs.retain(|(sub_id, _)| *sub_id != id);
        }
    }

    fn ap_frame(tag: u8) -> Vec<u8> {
        let mut frame = vec![0u8; 25];
        frame[4..10].copy_from_slice(&OUR_MAC);
        frame[10..16].copy_from_slice(&BSSID);
        frame[24] = tag;
        frame
    }

    #[test]
    fn transport_keeps_only_ap_to_us_frames_and_unregisters() {
        let mut iface = TestIface::new();
        let mut transport = WlanTransport::new(BSSID, OUR_MAC);
        transport.start(&mut iface);
        transport.start(&mut iface);
        assert_eq!(iface.subs.len(), 1);
        assert!(transport.is_active());

        let good = ap_frame(1);
        iface.emit_raw(good.clone());
        let mut wrong_dest = ap_frame(2);
        wrong_dest[4] ^= 0xff;
        iface.emit_raw(wrong_dest);
        let mut wrong_src = ap_frame(3);
        wrong_src[10] ^= 0xff;
        iface.emit_raw(wrong_src);
        iface.emit_raw(vec![0u8; 23]);
        iface.emit_raw(ap_frame(4));

        assert_eq!(transport.recv(Duration::from_millis(1)), Some(good));
        assert_eq!(transport.recv(Duration::from_millis(1)), Some(ap_frame(4)));
        assert_eq!(transport.recv(Duration::from_millis(1)), None);

        transport.stop(&mut iface);
        transport.stop(&mut iface);
        assert!(iface.subs.is_empty());
        assert!(!transport.is_active());
        iface.emit_raw(ap_frame(5));
        assert_eq!(transport.recv(Duration::from_millis(1)), None);
    }

    #[test]
    fn transport_drops_the_oldest_frame_when_the_queue_is_full() {
        let mut iface = TestIface::new();
        let mut transport = WlanTransport::new(BSSID, OUR_MAC);
        transport.start(&mut iface);
        for tag in 0..=WlanTransport::RX_QUEUE_SIZE as u8 {
            iface.emit_raw(ap_frame(tag));
        }
        let mut tags = Vec::new();
        while let Some(frame) = transport.recv(Duration::from_millis(0)) {
            tags.push(frame[24]);
        }
        assert_eq!(tags.len(), WlanTransport::RX_QUEUE_SIZE);
        assert_eq!(tags[0], 1);
        assert_eq!(*tags.last().expect("last"), WlanTransport::RX_QUEUE_SIZE as u8);

        iface.emit_raw(ap_frame(9));
        transport.drain();
        assert_eq!(transport.recv(Duration::from_millis(1)), None);
        let unique: HashSet<u8> = tags.into_iter().collect();
        assert_eq!(unique.len(), WlanTransport::RX_QUEUE_SIZE);
    }

    #[test]
    fn live_transport_forwards_sends_and_acked_rounds() {
        let mut iface = TestIface::new();
        let mut transport = WlanTransport::new(BSSID, OUR_MAC);
        transport.start(&mut iface);
        {
            let mut live = LiveTransport::new(&transport, &mut iface);
            live.send_no_wait(&[1, 2, 3]).expect("plain send");
            assert!(live.send_until_ack(&[4, 5], 3).expect("acked send"));
        }
        iface.emit_raw(ap_frame(6));
        assert_eq!(transport.recv(Duration::from_millis(1)), Some(ap_frame(6)));
        assert_eq!(iface.plain_sends, vec![vec![1, 2, 3]]);
        assert_eq!(iface.acked_sends, vec![(vec![4, 5], 3)]);
    }
}
