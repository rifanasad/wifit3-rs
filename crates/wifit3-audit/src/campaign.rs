//! Campaign: the radio-owning attack base class (`campaigns/campaign.py`).
//!
//! A campaign owns the half-duplex radio for its lifetime: at most one runs at a
//! time (the [`CampaignSlot`] is the mutex; the baseline's class-level `active`
//! slot becomes an explicit object the app owns). You `run()` a campaign; the
//! driver owns the lifecycle from there: scheduling the work on a worker thread,
//! guaranteeing [`Campaign::teardown`] on every exit (natural completion, user
//! stop, or crash), and the cooperative stopped flag. So each campaign writes
//! only its *behaviour*: `loop_body()` + `teardown()`, plus the `visible()` /
//! `ineligible_reason()` gates and button metadata the Focus row derives from.
//!
//! Engine-pure: no TUI, kept free of any UI dependency so the attack logic is
//! testable in isolation. Status/headline rendering deliberately stays with the
//! TUI layer (the baseline marks its own `status_*` properties an unfinished
//! pass); campaigns expose state, Phase 11 renders it.
//!
//! Typed differences from the baseline (plan §41.9):
//! - asyncio tasks become std threads with `Arc<AtomicBool>` stop/done signals
//!   (ADR-0002: no async runtime); the UI-facing surface reads the flags, and
//!   `check_auto_stop` is consulted inside the campaign's own loop at the
//!   baseline's await-equivalent points instead of from a UI tick.
//! - Python exceptions become `Result`s and panics; both are contained by the
//!   driver, logged like the baseline's `logger.exception`, and still tear down.
//! - `array.select_iface(ap.channel)` becomes an injectable [`IfaceSelector`];
//!   the wireless engine (Phase 6) supplies the real one, and a plain `run()`
//!   has no gate (mirroring `array=None`).

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use wifit3_types::models::AccessPoint;
use wifit3_types::newtypes::Channel;

/// The UI log callback handed to [`CampaignSlot::run`]; campaigns report through
/// [`CampaignContext::log`].
pub type LogSink = Box<dyn FnMut(String) + Send>;

/// Mirrors `array.select_iface(ap.channel)`: false means no card can reach the
/// channel, so the campaign aborts before its loop (teardown still runs).
pub type IfaceSelector = Box<dyn FnMut(Channel) -> bool + Send>;

/// What the worker thread hands a campaign: the cooperative stop signal and the
/// UI log sink.
pub struct CampaignContext {
    stop: Arc<AtomicBool>,
    log: Arc<Mutex<LogSink>>,
}

impl CampaignContext {
    /// Build the context the driver hands `loop_body`; tests mirroring the
    /// baseline's direct `_loop()` calls construct their own.
    pub fn new(stop: Arc<AtomicBool>, log: LogSink) -> Self {
        Self { stop, log: Arc::new(Mutex::new(log)) }
    }

    /// The cooperative stop flag (the baseline's `self.stopped`).
    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Report one line to the UI log callback.
    pub fn log(&mut self, message: impl Into<String>) {
        self.writer().call(message);
    }

    /// A cloneable handle onto this context's log sink: the sub-collaborators
    /// the baseline handed `log=self.log` (`WpsEnrollee`, `WpsRegistrar`) log
    /// through it from the campaign's worker thread. The sink lives behind
    /// `Arc<Mutex<>>` because a `Box<dyn FnMut>` sink is not itself Clone.
    pub fn writer(&self) -> LogWriter {
        LogWriter(Arc::clone(&self.log))
    }

    /// The cooperative stop flag, for the `should_stop` predicates the
    /// baseline hands sub-collaborators (`lambda: self.stopped`).
    pub fn stop_signal(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }
}

/// Cloneable handle onto a [`CampaignContext`] log sink; shared with the
/// campaign's sub-collaborators so their trace lines land in the same UI log.
#[derive(Clone)]
pub struct LogWriter(Arc<Mutex<LogSink>>);

impl LogWriter {
    /// Report one line to the UI log callback.
    pub fn call(&mut self, message: impl Into<String>) {
        let mut sink = self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        (sink)(message.into());
    }
}

/// Base for every radio-owning attack. One implementation per campaign; the
/// campaign's own complexity lives behind [`Campaign::loop_body`].
pub trait Campaign: Send {
    /// Mutex/registry identity: "wep"/"wps"/"eviltwin"/"pmkid"/"pbc".
    fn key(&self) -> &'static str;

    /// The Focus button this campaign owns; `None` = no button (PBC).
    fn button_id(&self) -> Option<&'static str> {
        None
    }
    /// False = fire-once; the button stays disabled, never flips to "Stop X".
    fn stoppable(&self) -> bool {
        true
    }
    /// Button text the Focus screen paints from the registry: idle_* when this
    /// campaign is not running, run_* while it owns the radio.
    fn idle_label(&self) -> &'static str {
        ""
    }
    fn run_label(&self) -> &'static str {
        ""
    }
    fn idle_variant(&self) -> &'static str {
        "primary"
    }
    fn run_variant(&self) -> &'static str {
        "error"
    }

    /// Is this campaign relevant to this target's encryption family at all?
    /// False → no button, no log line (a WEP attack on a WPA target). Type-level
    /// like the baseline classmethod: the button row derives it without an
    /// instance.
    fn visible(ap: &AccessPoint) -> bool
    where
        Self: Sized,
    {
        let _ = ap;
        false
    }
    /// Why this campaign cannot run against the target, when it is visible but
    /// blocked.
    fn ineligible_reason(ap: &AccessPoint) -> Option<String>
    where
        Self: Sized,
    {
        let _ = ap;
        None
    }
    /// The idle button text for this target.
    fn button_label(&self, ap: &AccessPoint) -> String {
        let _ = ap;
        self.idle_label().to_string()
    }

    /// The target's channel, for the radio-lease gate; `None` skips the gate.
    fn channel(&self) -> Option<Channel> {
        None
    }

    /// The campaign's work (the baseline's `_loop`). `Err` — or a panic — is a
    /// crash: the driver contains it, logs it, and still tears down.
    fn loop_body(&mut self, cx: &mut CampaignContext) -> Result<(), String>;

    /// Exit-driven cleanup: the campaign's own (deauth-or-not, clear fake MAC,
    /// save state, stop sub-transports). Default no-op.
    fn teardown(&mut self) -> Result<(), String> {
        Ok(())
    }

    /// True once the campaign has organically finished its work. Consulted
    /// inside `loop_body` at the baseline's await-equivalent points (the UI
    /// cannot call instance methods on a thread-owned campaign); the screen's
    /// tick-driven stop becomes an in-loop stop with the same observable end.
    fn check_auto_stop(&mut self) -> bool {
        false
    }
}

struct ActiveCampaign {
    key: &'static str,
    stop: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

/// The radio mutex: at most one campaign is active across ALL campaigns (the
/// baseline's class-level `active` slot, made an explicit owned object).
#[derive(Default)]
pub struct CampaignSlot {
    active: Option<ActiveCampaign>,
}

impl CampaignSlot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Run this campaign: claim the radio and schedule its `loop_body()` on a
    /// worker thread. Returns false (a no-op) if a campaign already owns the
    /// radio.
    pub fn run(&mut self, campaign: Box<dyn Campaign + Send>, write_log: LogSink) -> bool {
        self.run_with_selector(campaign, write_log, None)
    }

    /// [`CampaignSlot::run`] with the radio-lease gate (the baseline's
    /// `array.select_iface`); `None` runs ungated.
    pub fn run_with_selector(
        &mut self,
        campaign: Box<dyn Campaign + Send>,
        write_log: LogSink,
        selector: Option<IfaceSelector>,
    ) -> bool {
        self.reap();
        if self.is_active() {
            return false;
        }
        let key = campaign.key();
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let thread_done = done.clone();
        let handle = std::thread::Builder::new()
            .name(format!("campaign {key}"))
            .spawn(move || {
                drive(campaign, write_log, selector, thread_stop, thread_done, key);
            })
            .expect("spawn campaign thread");
        self.active = Some(ActiveCampaign { key, stop, done, handle: Some(handle) });
        true
    }

    /// True while a not-yet-finished campaign owns the radio (the baseline's
    /// `Campaign.active is not None`).
    pub fn is_active(&self) -> bool {
        match &self.active {
            Some(active) => !active.done.load(Ordering::SeqCst),
            None => false,
        }
    }

    /// The identity of the campaign that owns the radio.
    pub fn active_key(&self) -> Option<&'static str> {
        match &self.active {
            Some(active) if !active.done.load(Ordering::SeqCst) => Some(active.key),
            _ => None,
        }
    }

    /// Whether a stop has been requested of the active campaign.
    pub fn stop_requested(&self) -> bool {
        self.active.as_ref().is_some_and(|active| active.stop.load(Ordering::SeqCst))
    }

    /// Synchronous fire-and-forget stop (the baseline's `request_stop`); the
    /// slot stays held until the campaign's teardown ends.
    pub fn request_stop(&mut self) {
        if let Some(active) = &self.active {
            active.stop.store(true, Ordering::SeqCst);
        }
    }

    /// Cooperative stop that waits for the campaign to finish (the baseline's
    /// `stop`); idempotent after completion.
    pub fn stop(&mut self) {
        if let Some(active) = &mut self.active {
            active.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = active.handle.take() {
                let _ = handle.join();
            }
        }
    }

    /// True once the active campaign's loop + teardown have finished.
    pub fn done(&self) -> bool {
        self.active.as_ref().is_some_and(|active| active.done.load(Ordering::SeqCst))
    }

    /// Drop a finished campaign from the slot (the screen's `reap`); true when
    /// one was reaped. `run()` reaps lazily, so callers rarely need this.
    pub fn reap(&mut self) -> bool {
        let finished =
            self.active.as_ref().is_some_and(|active| active.done.load(Ordering::SeqCst));
        if finished {
            if let Some(active) = &mut self.active {
                if let Some(handle) = active.handle.take() {
                    let _ = handle.join();
                }
            }
            self.active = None;
        }
        finished
    }
}

/// The driver: channel gate, contained loop, guaranteed teardown, done signal.
fn drive(
    mut campaign: Box<dyn Campaign + Send>,
    log: LogSink,
    mut selector: Option<IfaceSelector>,
    stop: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    key: &'static str,
) {
    let mut cx = CampaignContext::new(stop, log);
    let mut proceed = true;
    if let Some(selector) = selector.as_mut() {
        if let Some(channel) = campaign.channel() {
            if !selector(channel) {
                tracing::warn!(
                    "campaign {key:?}: no card can reach channel {}; aborting",
                    channel.get()
                );
                proceed = false;
            }
        }
    }
    if proceed {
        match catch_unwind(AssertUnwindSafe(|| campaign.loop_body(&mut cx))) {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::error!("campaign {key:?} crashed in _loop(): {error}"),
            Err(payload) => {
                tracing::error!("campaign {key:?} crashed in _loop(): {}", panic_message(&payload))
            }
        }
    }
    match catch_unwind(AssertUnwindSafe(|| campaign.teardown())) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::error!("campaign {key:?} crashed in teardown(): {error}"),
        Err(payload) => {
            tracing::error!("campaign {key:?} crashed in teardown(): {}", panic_message(&payload))
        }
    }
    // Only now is the campaign finished; the slot reads this to release the radio.
    done.store(true, Ordering::SeqCst);
}

fn panic_message(payload: &Box<dyn Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|message| (*message).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_string())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use tracing_subscriber::fmt::MakeWriter;
    use wifit3_types::newtypes::Bssid;

    // ----- log capture (the baseline's caplog assertions) -----

    #[derive(Clone)]
    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl<'a> MakeWriter<'a> for Capture {
        type Writer = CaptureWriter;
        fn make_writer(&'a self) -> Self::Writer {
            CaptureWriter(self.0.clone())
        }
    }

    /// Installs the global capturing subscriber once; worker threads log into it
    /// like the baseline's `logger.exception` calls land in caplog.
    fn log_buffer() -> &'static Arc<Mutex<Vec<u8>>> {
        static BUFFER: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
        static INSTALL: OnceLock<()> = OnceLock::new();
        BUFFER.get_or_init(|| Arc::new(Mutex::new(Vec::new())));
        INSTALL.get_or_init(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::WARN)
                .with_writer(Capture(BUFFER.get().expect("buffer").clone()))
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
        });
        BUFFER.get().expect("buffer initialized")
    }

    fn logged() -> String {
        String::from_utf8_lossy(&log_buffer().lock().unwrap()).into_owned()
    }

    /// Install the capture up front: the worker logs before `wait_done` returns.
    fn capture() {
        log_buffer();
    }

    // ----- test campaigns (the baseline's _Looper / OneShot / Boom / BadTeardown) -----

    struct Looper {
        ran: Arc<AtomicBool>,
        loops: Arc<AtomicUsize>,
        tore_down: Arc<AtomicBool>,
    }

    impl Looper {
        fn new() -> (Self, Arc<AtomicBool>, Arc<AtomicUsize>, Arc<AtomicBool>) {
            let ran = Arc::new(AtomicBool::new(false));
            let loops = Arc::new(AtomicUsize::new(0));
            let tore_down = Arc::new(AtomicBool::new(false));
            (
                Self { ran: ran.clone(), loops: loops.clone(), tore_down: tore_down.clone() },
                ran,
                loops,
                tore_down,
            )
        }
    }

    impl Campaign for Looper {
        fn key(&self) -> &'static str {
            "loop"
        }
        fn loop_body(&mut self, cx: &mut CampaignContext) -> Result<(), String> {
            self.ran.store(true, Ordering::SeqCst);
            while !cx.stopped() {
                self.loops.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(())
        }
        fn teardown(&mut self) -> Result<(), String> {
            // A short teardown keeps the "still draining" window observable,
            // like the baseline's task drain between request_stop and completion.
            std::thread::sleep(Duration::from_millis(5));
            self.tore_down.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    struct OneShot {
        tore_down: Arc<AtomicBool>,
    }

    impl Campaign for OneShot {
        fn key(&self) -> &'static str {
            "oneshot"
        }
        fn loop_body(&mut self, _cx: &mut CampaignContext) -> Result<(), String> {
            Ok(()) // finishes on its own
        }
        fn teardown(&mut self) -> Result<(), String> {
            self.tore_down.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    struct Boom {
        tore_down: Arc<AtomicBool>,
    }

    impl Campaign for Boom {
        fn key(&self) -> &'static str {
            "boom"
        }
        fn loop_body(&mut self, _cx: &mut CampaignContext) -> Result<(), String> {
            Err("kaboom".to_string())
        }
        fn teardown(&mut self) -> Result<(), String> {
            self.tore_down.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    struct BadTeardown;

    impl Campaign for BadTeardown {
        fn key(&self) -> &'static str {
            "badtd"
        }
        fn loop_body(&mut self, _cx: &mut CampaignContext) -> Result<(), String> {
            Ok(())
        }
        fn teardown(&mut self) -> Result<(), String> {
            Err("teardown boom".to_string())
        }
    }

    struct Panicker {
        tore_down: Arc<AtomicBool>,
    }

    impl Campaign for Panicker {
        fn key(&self) -> &'static str {
            "panicker"
        }
        fn loop_body(&mut self, _cx: &mut CampaignContext) -> Result<(), String> {
            panic!("kaboom")
        }
        fn teardown(&mut self) -> Result<(), String> {
            self.tore_down.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    struct Gated {
        channel: Option<Channel>,
        ran: Arc<AtomicBool>,
        tore_down: Arc<AtomicBool>,
    }

    impl Campaign for Gated {
        fn key(&self) -> &'static str {
            "gated"
        }
        fn channel(&self) -> Option<Channel> {
            self.channel
        }
        fn loop_body(&mut self, _cx: &mut CampaignContext) -> Result<(), String> {
            self.ran.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn teardown(&mut self) -> Result<(), String> {
            self.tore_down.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    fn silent_log() -> LogSink {
        Box::new(|_message| {})
    }

    fn wait_done(slot: &mut CampaignSlot) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !slot.done() {
            assert!(Instant::now() < deadline, "the campaign never finished");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    // ----- the baseline's test_campaign_base.py, mirrored -----

    #[test]
    fn start_claims_radio_then_stop_releases_it() {
        let mut slot = CampaignSlot::new();
        let (campaign, ran, loops, tore_down) = Looper::new();
        assert!(slot.run(Box::new(campaign), silent_log()));
        assert!(slot.is_active());
        assert_eq!(slot.active_key(), Some("loop"));
        std::thread::sleep(Duration::from_millis(5));
        assert!(ran.load(Ordering::SeqCst) && loops.load(Ordering::SeqCst) > 0);
        slot.stop();
        assert!(slot.done());
        assert!(tore_down.load(Ordering::SeqCst));
        assert!(!slot.is_active());
    }

    #[test]
    fn mutex_refuses_a_second_campaign() {
        let mut slot = CampaignSlot::new();
        let (a, _, _, _) = Looper::new();
        let (b, b_ran, _, _) = Looper::new();
        assert!(slot.run(Box::new(a), silent_log()));
        assert!(!slot.run(Box::new(b), silent_log())); // radio owned → no-op
        assert_eq!(slot.active_key(), Some("loop"));
        assert!(!b_ran.load(Ordering::SeqCst));
        slot.stop();
        let (b2, _, _, _) = Looper::new();
        assert!(slot.run(Box::new(b2), silent_log())); // freed → now it may run
        slot.stop();
    }

    #[test]
    fn teardown_runs_on_natural_completion_without_stop() {
        let mut slot = CampaignSlot::new();
        let tore_down = Arc::new(AtomicBool::new(false));
        slot.run(Box::new(OneShot { tore_down: tore_down.clone() }), silent_log());
        wait_done(&mut slot);
        assert!(tore_down.load(Ordering::SeqCst)); // fired even though nobody called stop()
        assert!(!slot.is_active()); // radio released on its own
    }

    #[test]
    fn crash_in_run_is_contained_and_releases_radio() {
        capture();
        let mut slot = CampaignSlot::new();
        let tore_down = Arc::new(AtomicBool::new(false));
        slot.run(Box::new(Boom { tore_down: tore_down.clone() }), silent_log());
        wait_done(&mut slot); // does NOT fail: the driver swallows it
        assert!(tore_down.load(Ordering::SeqCst)); // teardown still ran
        assert!(!slot.is_active()); // mutex released
        assert!(logged().contains("crashed in _loop()"), "{}", logged());
    }

    #[test]
    fn crash_in_teardown_still_releases_radio() {
        capture();
        let mut slot = CampaignSlot::new();
        slot.run(Box::new(BadTeardown), silent_log());
        wait_done(&mut slot);
        assert!(!slot.is_active()); // released despite the teardown crash
        assert!(logged().contains("crashed in teardown()"), "{}", logged());
    }

    #[test]
    fn request_stop_holds_slot_until_teardown_ends() {
        let mut slot = CampaignSlot::new();
        let (campaign, _, _, tore_down) = Looper::new();
        slot.run(Box::new(campaign), silent_log());
        std::thread::sleep(Duration::from_millis(3));
        slot.request_stop();
        assert!(slot.is_active()); // still draining
        assert!(slot.stop_requested());
        wait_done(&mut slot);
        assert!(tore_down.load(Ordering::SeqCst));
        assert!(!slot.is_active());
    }

    #[test]
    fn second_campaign_refused_while_first_drains() {
        let mut slot = CampaignSlot::new();
        let (a, _, _, _) = Looper::new();
        slot.run(Box::new(a), silent_log());
        std::thread::sleep(Duration::from_millis(3));
        slot.request_stop();
        let (b, _, _, _) = Looper::new();
        assert!(!slot.run(Box::new(b), silent_log()));
        wait_done(&mut slot);
        let (b2, _, _, _) = Looper::new();
        assert!(slot.run(Box::new(b2), silent_log()));
        slot.stop();
    }

    #[test]
    fn stop_is_idempotent_after_completion() {
        let mut slot = CampaignSlot::new();
        let (campaign, _, _, _) = Looper::new();
        slot.run(Box::new(campaign), silent_log());
        slot.stop();
        slot.stop(); // already done: must not panic
        assert!(slot.done());
    }

    // ----- additions beyond the baseline file -----

    #[test]
    fn a_channel_gate_aborts_before_the_loop() {
        capture();
        let mut slot = CampaignSlot::new();
        let ran = Arc::new(AtomicBool::new(false));
        let tore_down = Arc::new(AtomicBool::new(false));
        let reached = Arc::new(AtomicBool::new(false));
        let reached_in_selector = reached.clone();
        slot.run_with_selector(
            Box::new(Gated {
                channel: Some(Channel::new(6)),
                ran: ran.clone(),
                tore_down: tore_down.clone(),
            }),
            silent_log(),
            Some(Box::new(move |channel| {
                reached_in_selector.store(channel == Channel::new(6), Ordering::SeqCst);
                false
            })),
        );
        wait_done(&mut slot);
        assert!(reached.load(Ordering::SeqCst));
        assert!(!ran.load(Ordering::SeqCst)); // the loop never ran
        assert!(tore_down.load(Ordering::SeqCst)); // teardown still ran
        assert!(!slot.is_active());
        assert!(logged().contains("no card can reach channel"), "{}", logged());

        // A selector that can reach the channel runs the campaign.
        let mut slot = CampaignSlot::new();
        let ran = Arc::new(AtomicBool::new(false));
        let tore_down = Arc::new(AtomicBool::new(false));
        slot.run_with_selector(
            Box::new(Gated { channel: Some(Channel::new(6)), ran: ran.clone(), tore_down }),
            silent_log(),
            Some(Box::new(|_| true)),
        );
        wait_done(&mut slot);
        assert!(ran.load(Ordering::SeqCst));
    }

    #[test]
    fn a_panic_in_the_loop_is_contained() {
        capture();
        let mut slot = CampaignSlot::new();
        let tore_down = Arc::new(AtomicBool::new(false));
        // Silence the panic hook's stderr noise for this worker thread only.
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        slot.run(Box::new(Panicker { tore_down: tore_down.clone() }), silent_log());
        wait_done(&mut slot);
        std::panic::set_hook(previous);
        assert!(tore_down.load(Ordering::SeqCst));
        assert!(!slot.is_active());
        assert!(logged().contains("crashed in _loop()"), "{}", logged());
    }

    #[test]
    fn gating_defaults_hide_campaigns() {
        let ap = AccessPoint::new(Bssid::parse("00:11:22:33:44:55").expect("bssid"));
        assert!(!Looper::visible(&ap));
        assert_eq!(Looper::ineligible_reason(&ap), None);
        let (mut campaign, _, _, _) = Looper::new();
        assert_eq!(campaign.button_label(&ap), "");
        assert!(campaign.stoppable());
        assert_eq!(campaign.button_id(), None);
        assert_eq!(campaign.idle_variant(), "primary");
        assert_eq!(campaign.run_variant(), "error");
        assert_eq!(campaign.channel(), None);
        assert!(!campaign.check_auto_stop());
    }

    #[test]
    fn the_log_sink_receives_campaign_messages() {
        struct Talker;
        impl Campaign for Talker {
            fn key(&self) -> &'static str {
                "talker"
            }
            fn loop_body(&mut self, cx: &mut CampaignContext) -> Result<(), String> {
                cx.log("hallo");
                Ok(())
            }
        }
        let mut slot = CampaignSlot::new();
        let lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_lines = lines.clone();
        slot.run(
            Box::new(Talker),
            Box::new(move |message| sink_lines.lock().unwrap().push(message)),
        );
        slot.stop();
        assert_eq!(lines.lock().unwrap().clone(), vec!["hallo".to_string()]);
    }
}
