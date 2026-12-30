//! The radio boundary campaigns run against (`wlan/array.py` +
//! `wlan/interface.py`, the campaign-facing slice).
//!
//! Plan §16 Phase 9 ports the campaign state machines "at the workflow
//! boundary": the state machines are engine-pure and drive this interface,
//! while the real multi-card implementation (leases, channel plans, the packet
//! pipeline, AP/client registries) lands with Phase 6 behind hardware sign-off.
//! The baseline's async surface (`async with lease as iface`, awaited TX) becomes
//! blocking calls on the campaign's own worker thread — a campaign owns its
//! lease exactly as the baseline's context manager did, and release is the
//! lease's `Drop` (typed difference: context manager → Drop).
//!
//! Every [`RadioArray`] method takes `&self`: the baseline's WlanArray mutates
//! through single-threaded event-loop callbacks while campaigns alias it
//! freely; the real implementation keeps that aliasing with interior
//! mutability instead of borrow-checker friction.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use wifit3_protocol::packet::Packet;
use wifit3_types::models::{AccessPoint, Client};
use wifit3_types::newtypes::{Bssid, Channel};

/// An RX subscriber: the baseline's `iface.register_rx_callback` takes a
/// bound method the interface calls on its event loop; here it is a shared
/// closure the Phase 6 RX thread calls with each parsed frame.
pub type RxCallback = Arc<dyn Fn(Packet) + Send + Sync>;

/// What a campaign asks the array for before it owns a card (the baseline's
/// `array.lease(...)` keyword surface).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseSpec {
    /// The channel the card must be tuned to.
    pub channel: Channel,
    /// The BSS to associate/monitor, when the campaign needs one.
    pub bssid: Option<Bssid>,
    /// Arm TX-ACK detection for the lease's duration.
    pub enable_rx_acks: bool,
    /// Fake-MAC monitor mode (the baseline's `active_monitor`); a channel-only
    /// lease for pure TX is `false`.
    pub active_monitor: bool,
}

/// One card leased to a campaign: the frame-TX surface campaigns use.
pub trait RadioInterface {
    /// The card's interface name (the baseline's `iface.name`); used as the
    /// card id when folding this card's injected frames into the sink.
    fn name(&self) -> &str {
        ""
    }
    /// The channel the card is currently tuned to.
    fn current_channel(&self) -> Channel;
    /// Re-tune the card (the baseline's `await iface.set_channel(...)`).
    fn set_channel(&mut self, channel: Channel) -> io::Result<()>;
    /// Fire-and-forget injection (never waits for an ACK).
    fn send_no_wait(&mut self, frame: &[u8]) -> io::Result<()>;
    /// Inject with slow retry until the frame is ACKed, resending up to
    /// `max_retries` times on silence (the baseline's `max_resends`); true
    /// when it landed. Needs [`RadioInterface::enable_rx_acks`] armed first.
    fn send_until_ack(&mut self, frame: &[u8], max_retries: usize) -> io::Result<bool>;
    /// Arm TX-ACK detection.
    fn enable_rx_acks(&mut self) -> io::Result<()>;
    /// Disarm TX-ACK detection.
    fn disable_rx_acks(&mut self) -> io::Result<()>;
    /// Treelog warning (rich markup) if this card can't HW-ACK a spoofed
    /// MAC, else `None` (the baseline's `iface.active_monitor_warning()`);
    /// the default answers `None` — cards without active-monitor support
    /// inherit it, and the real implementation overrides per chipset.
    fn active_monitor_warning(&self) -> Option<String> {
        None
    }
    /// How many of our frames to this MAC the card has ACKed since the lease
    /// armed TX-ACK detection (the baseline's `iface.acks_seen(our_mac)`): a
    /// campaign reads it to tell a silent (out-of-range) AP from one that
    /// hears us. The default answers `0`; the Phase 6 engine overrides it.
    fn acks_seen(&self, _mac: &[u8]) -> usize {
        0
    }
    /// Subscribe to received frames (the baseline's
    /// `iface.register_rx_callback`); returns the opaque id
    /// [`RadioInterface::unregister_rx_callback`] takes.
    fn register_rx_callback(&mut self, callback: RxCallback) -> u64;
    /// Unsubscribe by the id [`RadioInterface::register_rx_callback`]
    /// returned (the baseline unregisters by function identity).
    fn unregister_rx_callback(&mut self, id: u64);

    /// Enter active monitor so the card HW-ACKs frames addressed to `mac` (and
    /// `bssid`); returns the MAC it will ACK as, or `None` when the card has no
    /// active-monitor support (the baseline's `set_fake_mac`). The default
    /// answers `None` — cards/fakes without spoofing inherit it.
    fn set_fake_mac(
        &mut self,
        _mac: [u8; 6],
        _bssid: Option<[u8; 6]>,
    ) -> io::Result<Option<String>> {
        Ok(None)
    }

    /// Leave active monitor and stop HW-ACKing the forged MAC (the baseline's
    /// `clear_fake_mac`). The default is a no-op.
    fn clear_fake_mac(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A leased card + its monitor identity. Dropped ⇒ released (the baseline's
/// `async with` exit).
pub trait RadioLease {
    /// The leased interface.
    fn interface(&mut self) -> &mut dyn RadioInterface;
    /// The fake MAC the card monitors with, when the lease is an active-monitor
    /// lease.
    fn active_monitor_mac(&self) -> Option<[u8; 6]>;
    /// On a spoofable card, re-enter active monitor as a random MAC (the
    /// baseline's `lease.set_random_mac()`); returns the active-monitor MAC.
    /// A card without spoofing keeps its current MAC (the baseline returns the
    /// unchanged monitor MAC); `Err` means the lease never armed one.
    fn set_random_mac(&mut self) -> io::Result<[u8; 6]>;

    /// Replace any earlier active-monitor MAC with `mac` and register it as
    /// own (the baseline's `lease.enter_active_monitor(mac)`); returns the
    /// active-monitor MAC afterwards, if the lease armed one. The default
    /// answers the current MAC unchanged — cards/leases without active-monitor
    /// support inherit it.
    fn enter_active_monitor(&mut self, _mac: [u8; 6]) -> io::Result<Option<[u8; 6]>> {
        Ok(self.active_monitor_mac())
    }
}

/// The live radio array: the session's AP/client registries, forged MACs and
/// lease broker (the baseline's `WlanArray`, campaign-facing slice).
pub trait RadioArray {
    /// Block until `condition` holds or `timeout` elapses (the baseline's
    /// `await array.wait_until(...)`); true when the condition held.
    fn wait_until(
        &self,
        condition: &mut dyn FnMut() -> bool,
        timeout: Duration,
        poll: Duration,
    ) -> bool;

    /// Lease a card for `spec`.
    fn lease(&self, spec: LeaseSpec) -> io::Result<Box<dyn RadioLease + Send>>;

    /// The live view of one AP (captures and handshakes as the sink has
    /// recorded them), keyed by the BSSID string.
    fn access_point(&self, bssid: &str) -> Option<AccessPoint>;

    /// The client table in observation order: MAC string → client.
    fn clients(&self) -> Vec<(String, Client)>;

    /// The MACs this session has forged; a campaign never deauths its own.
    fn forged_macs(&self) -> Vec<String>;

    /// The alphabetically first named sibling SSID seen for this AP (the
    /// baseline's `array.guessid`); empty when no sibling has a name.
    fn guessid(&self, ap: &AccessPoint) -> String;

    /// Record that this AP revealed `ssid` (the baseline's `array.decloak`,
    /// which persists it through the sink); `method` is `"probe"` or `"assoc"`,
    /// `reveal_frame` the frame that proved it.
    fn decloak(&self, ap: &AccessPoint, ssid: &str, method: &str, reveal_frame: Option<Vec<u8>>);

    /// The next received frame matching `predicate` within `timeout` (the
    /// baseline's `array.next_frame` → `sink.next_frame`): the RX-stream wait
    /// the verify campaigns drive. The default answers `None` — campaigns and
    /// test fakes that never wait on the RX stream inherit it; the real
    /// Phase 6 array overrides it with the sink's frame queue.
    fn next_frame(
        &self,
        _predicate: &dyn Fn(&Packet) -> bool,
        _timeout: Duration,
    ) -> Option<Packet> {
        None
    }

    /// Fold an injected EAPOL frame (our own M1) into the sink, bypassing the
    /// array's own-frame RX filter, so a client's M2 pairs with it (the
    /// baseline's `array.record_injected_eapol`).
    fn record_injected_eapol(&self, _frame: &[u8]) {}

    /// Fold an injected beacon (our own twin) into the sink with `card_id` and
    /// `channel_hint` (the baseline's `array.record_injected_beacon`).
    fn record_injected_beacon(&self, _frame: &[u8], _card_id: &str, _channel_hint: Channel) {}

    /// Drop this BSSID's beacons/probe responses on `channel` (the baseline's
    /// `array.ignore_stray_beacons`).
    fn ignore_stray_beacons(&self, _bssid: &str, _channel: Channel) {}

    /// Stop ignoring this BSSID's stray beacons (the baseline's
    /// `array.stop_ignoring_stray_beacons`).
    fn stop_ignoring_stray_beacons(&self, _bssid: &str) {}

    /// Hide this BSSID's AP from the user's AP list: it is our own twin (the
    /// baseline's `array.mark_evil_twin`).
    fn mark_evil_twin(&self, _bssid: &str) {}

    /// Label a recorded handshake's PMKID with its AKM (the baseline's
    /// `hs.pmkid_akm = AKM_PSK`): the save path writes the WPA*01 hashline
    /// from it. The PMKID harvester negotiates a single PSK AKM in its Assoc,
    /// so an unlabeled PMKID is PSK.
    fn set_handshake_pmkid_akm(&self, bssid: &str, client_mac: &str, akm: u8);
}
