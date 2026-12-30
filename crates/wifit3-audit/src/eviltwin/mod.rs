//! EvilTwin: downgrade a WPA3/SAE transition-mode client onto a WPA2-PSK twin so
//! it re-associates with PSK (a crackable M2) instead of SAE
//! (`campaigns/eviltwin/`).
//!
//! The family is three pieces:
//! - [`Punter`](punter::Punter): injects the eviction frames (broadcast deauth,
//!   CSA beacon, per-client BTM) that push clients off the real AP.
//! - [`FakeAP`](fake_ap::FakeAP): the WPA2 twin's beacon + probe/auth/assoc
//!   responder + per-client M1 craft/inject state machine.
//! - [`EvilTwinCampaign`](campaign::EvilTwinCampaign): arms the twin, punts the
//!   target channel, auto-stops on a crackable handshake, tears down.
//!
//! Typed differences from the baseline (plan §41.9):
//! - asyncio tasks become std threads with a cancellable sleep seam
//!   ([`Cancel`] + [`Clock`]); ADR-0002 forbids an async runtime. The beacon
//!   loop, the per-client M1 resend sequence and the fire-and-forget TX batches
//!   each run on their own thread and are reaped on [`FakeAP::stop`].
//! - the baseline aliases one interface object across the responder, the punter
//!   and teardown; here a [`SharedIface`] (`Arc<Mutex<Box<dyn RadioInterface>>>`)
//!   is the shared handle, so TX serialises on the card exactly as the single
//!   event loop did.
//! - `os.urandom(32)` ANonce becomes `wifit3_crypto::dh::os_random`.
//! - the campaign holds the radio array as `Arc<dyn RadioArray + Send + Sync>`
//!   (not `Box<... + Send>`) because [`FakeAP`]'s `record_m1` seam is invoked
//!   from both the RX thread and the M1 threads, so the captured array handle
//!   must be `Sync`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wifit3_wireless::radio::{RadioInterface, RxCallback};

pub mod campaign;
pub mod fake_ap;
pub mod punter;

pub use campaign::{EvilTwinCampaign, EvilTwinInput, default_punt_modes};
pub use fake_ap::{ClientPhase, ClientProgress, FakeAP, FakeApStats};
pub use punter::{ALL_PUNT_MODES, BURST_SIZE, FRAME_GAP, PuntMode, Punter};

/// The decoy-channel resolver shared with the deauth campaign's CSA path
/// (`campaigns/eviltwin/campaign.py::csa_target_channel`, already ported to
/// [`crate::csa`]). Re-exported so the EvilTwin surface matches the baseline's
/// `from wifit3.campaigns.eviltwin import csa_target_channel`.
pub use crate::csa::csa_target_channel;

/// One radio interface shared by the FakeAP responder, the punter and the
/// campaign's teardown. The baseline hands the same object to all three; here it
/// is an `Arc<Mutex<...>>` so every TX/RX-hook call serialises on the card (the
/// single event loop's implicit mutual exclusion) instead of aliasing `&mut`.
#[derive(Clone)]
pub struct SharedIface {
    inner: Arc<Mutex<Box<dyn RadioInterface + Send>>>,
}

impl SharedIface {
    /// Wrap an owned interface for sharing.
    pub fn new(iface: Box<dyn RadioInterface + Send>) -> Self {
        Self { inner: Arc::new(Mutex::new(iface)) }
    }

    /// Run `f` against the interface with the card locked. The guard is held for
    /// the call, so nested use of the same [`SharedIface`] would deadlock — keep
    /// callbacks non-reentrant.
    pub fn with<T>(&self, f: impl FnOnce(&mut dyn RadioInterface) -> T) -> T {
        let mut guard = self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut **guard)
    }

    /// True when both handles point at the same underlying card (the baseline's
    /// `punt_iface is twin_iface` identity check).
    pub fn ptr_eq(&self, other: &SharedIface) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// The card's interface name (sink card id for injected frames).
    pub fn name(&self) -> String {
        self.with(|iface| iface.name().to_string())
    }

    /// The channel the card is tuned to.
    pub fn current_channel(&self) -> wifit3_types::newtypes::Channel {
        self.with(|iface| iface.current_channel())
    }

    /// Re-tune the card.
    pub fn set_channel(&self, channel: wifit3_types::newtypes::Channel) -> std::io::Result<()> {
        self.with(|iface| iface.set_channel(channel))
    }

    /// Fire-and-forget injection.
    pub fn send_no_wait(&self, frame: &[u8]) -> std::io::Result<()> {
        self.with(|iface| iface.send_no_wait(frame))
    }

    /// Enter active monitor as `mac`/`bssid`; `Some` when the card armed it.
    pub fn set_fake_mac(
        &self,
        mac: [u8; 6],
        bssid: Option<[u8; 6]>,
    ) -> std::io::Result<Option<String>> {
        self.with(|iface| iface.set_fake_mac(mac, bssid))
    }

    /// Leave active monitor.
    pub fn clear_fake_mac(&self) -> std::io::Result<()> {
        self.with(|iface| iface.clear_fake_mac())
    }

    /// Subscribe to received frames; returns the unsubscribe id.
    pub fn register_rx_callback(&self, callback: RxCallback) -> u64 {
        self.with(|iface| iface.register_rx_callback(callback))
    }

    /// Unsubscribe by id.
    pub fn unregister_rx_callback(&self, id: u64) {
        self.with(|iface| iface.unregister_rx_callback(id))
    }
}

/// A cancellation token: [`Cancel::cancel`] wakes every [`Clock::wait`] blocked on
/// it. FakeAP's beacon thread, M1 resend threads and TX batches all watch one.
#[derive(Clone)]
pub struct Cancel {
    flag: Arc<AtomicBool>,
    wake: Arc<Wake>,
}

struct Wake {
    mu: Mutex<()>,
    cv: Condvar,
}

impl Cancel {
    /// A fresh, un-cancelled token.
    pub fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            wake: Arc::new(Wake { mu: Mutex::new(()), cv: Condvar::new() }),
        }
    }

    /// Signal cancellation; wakes any blocked [`Clock::wait`].
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
        let guard = self.wake.mu.lock().unwrap_or_else(|p| p.into_inner());
        self.wake.cv.notify_all();
        drop(guard);
    }

    /// True once [`Cancel::cancel`] fired.
    pub fn cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

impl Default for Cancel {
    fn default() -> Self {
        Self::new()
    }
}

/// How a FakeAP background worker waits between frames, and the clock that stamps
/// beacon timestamps. Production uses wall-clock time (interruptible by
/// [`Cancel`]); tests inject [`ManualClock`] and advance it by hand so the
/// beacon/M1 cadence is deterministic.
pub trait Clock: Send + Sync {
    /// Wait up to `delay`; returns `false` when `cancel` fired first (the
    /// baseline's `asyncio.sleep` being cancelled).
    fn wait(&self, cancel: &Cancel, delay: Duration) -> bool;
    /// Microseconds since the Unix epoch (the beacon TSF stamp).
    fn now_micros(&self) -> u64;
}

fn now_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_micros() as u64)
        .unwrap_or(0)
}

/// Wall-clock timing: an interruptible sleep that returns early on [`Cancel`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn wait(&self, cancel: &Cancel, delay: Duration) -> bool {
        if cancel.cancelled() {
            return false;
        }
        let deadline = Instant::now() + delay;
        let mut guard = cancel.wake.mu.lock().unwrap_or_else(|p| p.into_inner());
        while !cancel.cancelled() {
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            guard = cancel
                .wake
                .cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
        false
    }

    fn now_micros(&self) -> u64 {
        now_micros()
    }
}

/// Virtual timing for deterministic tests: [`Clock::wait`] records the requested
/// delay and blocks until [`ManualClock::advance`] bumps the generation (or the
/// token cancels). One `advance` releases every waiting worker once, mirroring
/// the baseline's `asyncio.sleep` being resolved by an event-loop turn.
pub struct ManualClock {
    state: Mutex<ManualState>,
}

struct ManualState {
    waits: Vec<Duration>,
    generation: u64,
}

impl ManualClock {
    /// A fresh virtual clock.
    pub fn new() -> Self {
        Self { state: Mutex::new(ManualState { waits: Vec::new(), generation: 0 }) }
    }

    /// Release every waiting worker one step (the baseline's event-loop turn).
    pub fn advance(&self) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).generation += 1;
    }

    /// The delays workers have requested so far, in order.
    pub fn recorded_waits(&self) -> Vec<Duration> {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).waits.clone()
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for ManualClock {
    fn wait(&self, cancel: &Cancel, delay: Duration) -> bool {
        let generation = self.state.lock().unwrap_or_else(|p| p.into_inner()).generation;
        self.state.lock().unwrap_or_else(|p| p.into_inner()).waits.push(delay);
        loop {
            if cancel.cancelled() {
                return false;
            }
            if self.state.lock().unwrap_or_else(|p| p.into_inner()).generation != generation {
                return true;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn now_micros(&self) -> u64 {
        now_micros()
    }
}
