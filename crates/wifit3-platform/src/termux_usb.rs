//! Multi-context Termux USB manager: watcher cadence, permission backoff,
//! unplug/replug reconciliation and cross-context device lookup.
//!
//! Behaviour mirrors the baseline `wifit3.device.termux_usb` manager, with the
//! libusb contexts replaced by [`wifit3_usb::UsbContext`] values backed by the
//! pure-Rust usbfs transport. [`BridgeOps`] is the deterministic fault-injection
//! seam used by tests.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use wifit3_usb::{DeviceInstance, UsbContext};

use crate::PlatformError;

pub const LIST_INTERVAL: Duration = Duration::from_secs(2);
pub const LIST_FAILURE_INTERVAL: Duration = Duration::from_secs(15);
pub const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(120);
pub const ACQUIRE_BACKOFF: Duration = Duration::from_secs(30);
pub const ACQUIRE_BACKOFF_MAX: Duration = Duration::from_secs(600);

const WATCHER_SLEEP_SLICE: Duration = Duration::from_millis(100);
const NO_DEVICE_ERROR: &str =
    "no USB device is visible; connect the adapter and install the Termux:API app";
const NO_TERMUX_API_ERROR: &str =
    "termux-usb is unavailable; install the Termux:API app and its termux-api package";

/// Backend operations used by [`TermuxManager`].
pub trait BridgeOps: Send {
    /// Raw usbfs paths from `termux-usb -l`; `None` means the helper failed.
    fn list_paths(&mut self) -> Option<Vec<String>>;
    /// Prompt/acquire one device path. `Ok(None)` means denied or timed out.
    fn acquire_device(
        &mut self,
        device: &str,
    ) -> Result<Option<Box<dyn UsbContext>>, PlatformError>;
    /// Monotonic clock used for denial backoff scheduling.
    fn now(&self) -> Instant;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Denial {
    retry_at: Instant,
    delay: Duration,
}

/// Owns one context per granted device path and reconciles against the live list.
pub struct TermuxManager<O: BridgeOps> {
    ops: O,
    entries: BTreeMap<String, Box<dyn UsbContext>>,
    denied: HashMap<String, Denial>,
    reconciling: bool,
    last_error: Option<String>,
}

impl<O: BridgeOps> TermuxManager<O> {
    pub fn new(ops: O) -> Self {
        Self {
            ops,
            entries: BTreeMap::new(),
            denied: HashMap::new(),
            reconciling: false,
            last_error: None,
        }
    }

    /// Why the last reconcile failed, or `None` when it succeeded.
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn context_paths(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    fn set_error(&mut self, message: Option<String>) {
        self.last_error = message;
    }

    fn defer_at(&mut self, path: &str, now: Instant) -> Duration {
        let delay = match self.denied.get(path) {
            None => ACQUIRE_BACKOFF,
            Some(previous) => previous.delay.saturating_mul(2).min(ACQUIRE_BACKOFF_MAX),
        };
        self.denied.insert(path.to_string(), Denial { retry_at: now + delay, delay });
        delay
    }

    /// Record a denial for `path`, doubling the delay up to the cap.
    pub fn defer(&mut self, path: &str) -> Duration {
        let now = self.ops.now();
        self.defer_at(path, now)
    }

    /// Current retry delay for a deferred device path.
    pub fn denied_delay(&self, path: &str) -> Option<Duration> {
        self.denied.get(path).map(|denial| denial.delay)
    }

    /// Request a device (or the first attached one) and return its context.
    pub fn acquire(&mut self, device: Option<&str>) -> Option<Box<dyn UsbContext>> {
        let device_path = match device {
            Some(path) => path.to_string(),
            None => {
                let found = self.ops.list_paths().unwrap_or_default();
                match found.first() {
                    Some(path) => path.clone(),
                    None => {
                        self.set_error(Some(NO_DEVICE_ERROR.to_string()));
                        return None;
                    }
                }
            }
        };
        let now = self.ops.now();
        let result = self.ops.acquire_device(&device_path);
        match result {
            Ok(Some(context)) => Some(context),
            Ok(None) => {
                self.defer_at(&device_path, now);
                None
            }
            Err(err) => {
                self.set_error(Some(err.to_string()));
                self.defer_at(&device_path, now);
                None
            }
        }
    }

    /// Reconcile granted contexts with the currently visible usbfs paths.
    ///
    /// Drops contexts whose path disappeared or whose descriptor hung up, clears
    /// backoff entries for vanished paths, acquires new/retry-due paths in list
    /// order and reports a missing Termux:API helper when listing fails.
    pub fn reconcile(&mut self) -> bool {
        if self.reconciling {
            return true;
        }
        self.reconciling = true;
        let outcome = self.reconcile_inner();
        self.reconciling = false;
        outcome
    }

    fn reconcile_inner(&mut self) -> bool {
        let Some(paths) = self.ops.list_paths() else {
            self.set_error(Some(NO_TERMUX_API_ERROR.to_string()));
            return false;
        };
        let now = self.ops.now();
        let path_set: HashSet<String> = paths.iter().cloned().collect();
        let stale: Vec<String> = self
            .entries
            .iter()
            .filter(|(path, context)| !path_set.contains(*path) || context.hung_up())
            .map(|(path, _)| path.clone())
            .collect();
        for path in stale {
            self.entries.remove(&path);
        }
        self.denied.retain(|path, _| path_set.contains(path));
        let wanted: Vec<String> = paths
            .into_iter()
            .filter(|path| {
                !self.entries.contains_key(path)
                    && self.denied.get(path).is_none_or(|denial| denial.retry_at <= now)
            })
            .collect();
        self.set_error(None);
        for path in wanted {
            let Some(context) = self.acquire(Some(&path)) else {
                continue;
            };
            if self.entries.contains_key(&path) {
                drop(context);
                let now = self.ops.now();
                self.defer_at(&path, now);
                continue;
            }
            self.entries.insert(path.clone(), context);
            self.denied.remove(&path);
        }
        true
    }

    fn prune_dead(&mut self) {
        let dead: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, context)| context.hung_up())
            .map(|(path, _)| path.clone())
            .collect();
        for path in dead {
            self.entries.remove(&path);
        }
    }

    /// Every device across all live granted contexts, in context-path order.
    pub fn enumerate_devices(&mut self) -> Vec<DeviceInstance> {
        self.prune_dead();
        let mut out = Vec::new();
        for (path, context) in &self.entries {
            for descriptor in context.devices() {
                out.push(DeviceInstance { context_path: path.clone(), descriptor });
            }
        }
        out
    }

    /// First matching device across all live granted contexts.
    pub fn find_device(
        &mut self,
        vid: u16,
        pid: u16,
        bus: Option<u8>,
        address: Option<u8>,
    ) -> Option<DeviceInstance> {
        self.prune_dead();
        for (path, context) in &self.entries {
            for descriptor in context.devices() {
                if descriptor.vid != vid || descriptor.pid != pid {
                    continue;
                }
                let location_matches = match (bus, address) {
                    (Some(wanted_bus), Some(wanted_address)) => {
                        descriptor.bus == wanted_bus && descriptor.address == wanted_address
                    }
                    _ => true,
                };
                if location_matches {
                    return Some(DeviceInstance {
                        context_path: path.clone(),
                        descriptor,
                    });
                }
            }
        }
        None
    }

    /// Every device with this VID:PID across all live granted contexts.
    pub fn find_all_devices(&mut self, vid: u16, pid: u16) -> Vec<DeviceInstance> {
        self.prune_dead();
        let mut out = Vec::new();
        for (path, context) in &self.entries {
            for descriptor in context.devices() {
                if descriptor.vid == vid && descriptor.pid == pid {
                    out.push(DeviceInstance { context_path: path.clone(), descriptor });
                }
            }
        }
        out
    }
}

/// Handle to the background reconciliation thread.
pub struct WatcherHandle {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl WatcherHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for WatcherHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Spawn the daemon watcher thread that calls [`TermuxManager::reconcile`] every
/// [`LIST_INTERVAL`] on success and [`LIST_FAILURE_INTERVAL`] on failure.
pub fn spawn_watcher<O: BridgeOps + 'static>(
    manager: Arc<Mutex<TermuxManager<O>>>,
) -> Result<WatcherHandle, std::io::Error> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let join = std::thread::Builder::new()
        .name("termux-usb-watch".to_string())
        .spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                let ok = match manager.lock() {
                    Ok(mut guard) => guard.reconcile(),
                    Err(poisoned) => poisoned.into_inner().reconcile(),
                };
                let interval = if ok { LIST_INTERVAL } else { LIST_FAILURE_INTERVAL };
                let deadline = Instant::now() + interval;
                while !stop_thread.load(Ordering::SeqCst) {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    std::thread::sleep(remaining.min(WATCHER_SLEEP_SLICE));
                }
            }
        })?;
    Ok(WatcherHandle { stop, join: Some(join) })
}

/// Production backend: `termux-usb` listing/acquisition plus pure-Rust usbfs contexts.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct TermuxOps {
    timeout: Duration,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Default for TermuxOps {
    fn default() -> Self {
        Self { timeout: ACQUIRE_TIMEOUT }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl TermuxOps {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self { timeout }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl BridgeOps for TermuxOps {
    fn list_paths(&mut self) -> Option<Vec<String>> {
        crate::termux_usb_list().ok()
    }

    fn acquire_device(
        &mut self,
        device: &str,
    ) -> Result<Option<Box<dyn UsbContext>>, PlatformError> {
        let Some(granted) = crate::fd_bridge::acquire_fd(device, self.timeout)? else {
            return Ok(None);
        };
        match wifit3_usb::UsbfsContext::new(device, granted) {
            Ok(context) => Ok(Some(Box::new(context))),
            Err(err) => Err(PlatformError::Bridge(format!(
                "USB descriptor could not attach: {err}"
            ))),
        }
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use wifit3_usb::{MockContext, UsbDeviceDescriptor, UsbSpeed};

    struct FakeOps {
        paths: Option<Vec<String>>,
        next: VecDeque<Result<Option<Box<dyn UsbContext>>, PlatformError>>,
        acquired: Vec<String>,
        now: Instant,
    }

    impl FakeOps {
        fn new(paths: Option<Vec<String>>) -> Self {
            Self {
                paths,
                next: VecDeque::new(),
                acquired: Vec::new(),
                now: Instant::now(),
            }
        }

        fn push_context(&mut self, context: MockContext) {
            self.next.push_back(Ok(Some(Box::new(context))));
        }
    }

    impl BridgeOps for FakeOps {
        fn list_paths(&mut self) -> Option<Vec<String>> {
            self.paths.clone()
        }

        fn acquire_device(
            &mut self,
            device: &str,
        ) -> Result<Option<Box<dyn UsbContext>>, PlatformError> {
            self.acquired.push(device.to_string());
            self.next.pop_front().unwrap_or(Ok(None))
        }

        fn now(&self) -> Instant {
            self.now
        }
    }

    fn descriptor(vid: u16, pid: u16) -> UsbDeviceDescriptor {
        UsbDeviceDescriptor { bus: 1, address: 2, vid, pid, speed: UsbSpeed::High }
    }

    #[test]
    fn reconcile_adds_and_removes_contexts() {
        let old = MockContext::new("/dev/old", vec![descriptor(1, 1)]);
        let old_drops = old.drop_counter();
        let mut ops = FakeOps::new(Some(vec!["/dev/old".to_string()]));
        ops.push_context(old);
        let mut manager = TermuxManager::new(ops);
        assert!(manager.reconcile());
        assert_eq!(manager.context_paths(), vec!["/dev/old"]);
        manager.ops.paths = Some(vec!["/dev/new".to_string()]);
        manager.ops.push_context(MockContext::new("/dev/new", vec![descriptor(2, 2)]));
        assert!(manager.reconcile());
        assert_eq!(manager.context_paths(), vec!["/dev/new"]);
        assert_eq!(old_drops.load(Ordering::SeqCst), 1);
        assert!(!manager.reconciling);
    }

    #[test]
    fn acquire_defers_denied_device_on_cadence() {
        let mut manager = TermuxManager::new(FakeOps::new(Some(Vec::new())));
        assert!(manager.acquire(Some("/dev/a")).is_none());
        assert_eq!(manager.denied_delay("/dev/a"), Some(ACQUIRE_BACKOFF));
        assert_eq!(manager.defer("/dev/a"), ACQUIRE_BACKOFF * 2);
        for _ in 0..10 {
            manager.defer("/dev/a");
        }
        assert_eq!(manager.denied_delay("/dev/a"), Some(ACQUIRE_BACKOFF_MAX));
    }

    #[test]
    fn acquire_without_device_reports_no_device() {
        let mut manager = TermuxManager::new(FakeOps::new(Some(Vec::new())));
        assert!(manager.acquire(None).is_none());
        assert_eq!(manager.last_error(), Some(NO_DEVICE_ERROR));
    }

    #[test]
    fn reconcile_skips_deferred_device_until_retry_time() {
        let mut ops = FakeOps::new(Some(vec!["/dev/a".to_string()]));
        ops.push_context(MockContext::new("/dev/a", vec![descriptor(1, 2)]));
        let mut manager = TermuxManager::new(ops);
        let now = manager.ops.now;
        manager.denied.insert(
            "/dev/a".to_string(),
            Denial { retry_at: now + Duration::from_secs(60), delay: ACQUIRE_BACKOFF },
        );
        assert!(manager.reconcile());
        assert!(manager.ops.acquired.is_empty());
        assert!(manager.context_paths().is_empty());
    }

    #[test]
    fn reconcile_retries_deferred_device_after_backoff_and_clears() {
        let mut ops = FakeOps::new(Some(vec!["/dev/a".to_string()]));
        ops.push_context(MockContext::new("/dev/a", vec![descriptor(1, 2)]));
        let mut manager = TermuxManager::new(ops);
        let now = manager.ops.now;
        manager.denied.insert(
            "/dev/a".to_string(),
            Denial { retry_at: now, delay: ACQUIRE_BACKOFF },
        );
        assert!(manager.reconcile());
        assert_eq!(manager.context_paths(), vec!["/dev/a"]);
        assert!(manager.denied_delay("/dev/a").is_none());
    }

    #[test]
    fn reconcile_clears_backoff_for_vanished_paths() {
        let mut manager = TermuxManager::new(FakeOps::new(Some(vec!["/dev/a".to_string()])));
        manager.defer("/dev/a");
        manager.defer("/dev/b");
        manager.ops.paths = Some(Vec::new());
        assert!(manager.reconcile());
        assert!(manager.denied_delay("/dev/a").is_none());
        assert!(manager.denied_delay("/dev/b").is_none());
    }

    #[test]
    fn reconcile_reports_missing_termux_api() {
        let mut manager = TermuxManager::new(FakeOps::new(None));
        assert!(!manager.reconcile());
        let error = manager.last_error().expect("error");
        assert!(error.contains("Termux:API"));
    }

    #[test]
    fn reconcile_drops_hung_up_contexts() {
        let mut ops = FakeOps::new(Some(vec!["/dev/a".to_string()]));
        let context = MockContext::new("/dev/a", vec![descriptor(1, 2)]);
        let alive = context.alive_flag();
        let drops = context.drop_counter();
        ops.push_context(context);
        let mut manager = TermuxManager::new(ops);
        assert!(manager.reconcile());
        assert_eq!(manager.context_paths(), vec!["/dev/a"]);
        alive.store(false, Ordering::SeqCst);
        assert!(manager.reconcile());
        assert!(manager.context_paths().is_empty());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn reconcile_defers_when_acquire_fails_and_sets_error() {
        let mut ops = FakeOps::new(Some(vec!["/dev/a".to_string()]));
        ops.next.push_back(Err(PlatformError::Bridge("socket boom".to_string())));
        let mut manager = TermuxManager::new(ops);
        assert!(manager.reconcile());
        assert!(manager.context_paths().is_empty());
        assert_eq!(manager.denied_delay("/dev/a"), Some(ACQUIRE_BACKOFF));
        assert_eq!(manager.last_error(), Some("socket boom"));
    }

    #[test]
    fn enumerate_concatenates_contexts_in_path_order() {
        let mut ops = FakeOps::new(Some(vec!["/dev/b".to_string(), "/dev/a".to_string()]));
        ops.next.push_back(Ok(Some(Box::new(MockContext::new(
            "/dev/b",
            vec![descriptor(0x1111, 0x2222)],
        )))));
        ops.next.push_back(Ok(Some(Box::new(MockContext::new(
            "/dev/a",
            vec![descriptor(0x3333, 0x4444)],
        )))));
        let mut manager = TermuxManager::new(ops);
        assert!(manager.reconcile());
        // FakeOps pops in call order: first wanted "/dev/b" gets the first context.
        let devices = manager.enumerate_devices();
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].context_path, "/dev/a");
        assert_eq!(devices[0].descriptor.vid, 0x3333);
        assert_eq!(devices[1].context_path, "/dev/b");
        assert_eq!(devices[1].descriptor.vid, 0x1111);
    }

    #[test]
    fn find_device_searches_contexts_and_filters_location() {
        let mut ops = FakeOps::new(Some(vec!["/dev/a".to_string(), "/dev/b".to_string()]));
        let first = MockContext::new("/dev/a", vec![descriptor(0x1111, 0x2222)]);
        let mut second_device = descriptor(0x1111, 0x2222);
        second_device.bus = 2;
        second_device.address = 3;
        let second = MockContext::new("/dev/b", vec![second_device.clone()]);
        ops.next.push_back(Ok(Some(Box::new(first))));
        ops.next.push_back(Ok(Some(Box::new(second))));
        let mut manager = TermuxManager::new(ops);
        assert!(manager.reconcile());
        let found = manager
            .find_device(0x1111, 0x2222, Some(2), Some(3))
            .expect("device by bus/address");
        assert_eq!(found.context_path, "/dev/b");
        assert_eq!(found.descriptor, second_device);
        let found = manager.find_device(0x1111, 0x2222, None, None).expect("device");
        assert_eq!(found.context_path, "/dev/a");
        assert!(manager.find_device(0x9999, 0x8888, None, None).is_none());
    }

    #[test]
    fn find_all_devices_keeps_two_same_chip_contexts() {
        let mut ops = FakeOps::new(Some(vec!["/dev/a".to_string(), "/dev/b".to_string()]));
        let device = descriptor(0x0e8d, 0x7612);
        ops.next.push_back(Ok(Some(Box::new(MockContext::new(
            "/dev/a",
            vec![device.clone()],
        )))));
        ops.next.push_back(Ok(Some(Box::new(MockContext::new(
            "/dev/b",
            vec![device.clone()],
        )))));
        let mut manager = TermuxManager::new(ops);
        assert!(manager.reconcile());
        let all = manager.find_all_devices(0x0e8d, 0x7612);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].context_path, "/dev/a");
        assert_eq!(all[1].context_path, "/dev/b");
        assert!(all.iter().all(|instance| instance.descriptor == device));
    }

    #[test]
    fn dead_context_is_dropped_during_enumeration() {
        let mut ops = FakeOps::new(Some(vec!["/dev/a".to_string()]));
        let context = MockContext::new("/dev/a", vec![descriptor(1, 2)]);
        let alive = context.alive_flag();
        let drops = context.drop_counter();
        ops.push_context(context);
        let mut manager = TermuxManager::new(ops);
        assert!(manager.reconcile());
        alive.store(false, Ordering::SeqCst);
        assert!(manager.enumerate_devices().is_empty());
        assert!(manager.context_paths().is_empty());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn watcher_interval_constants_match_baseline() {
        assert_eq!(LIST_INTERVAL, Duration::from_secs(2));
        assert_eq!(LIST_FAILURE_INTERVAL, Duration::from_secs(15));
        assert_eq!(ACQUIRE_TIMEOUT, Duration::from_secs(120));
        assert_eq!(ACQUIRE_BACKOFF, Duration::from_secs(30));
        assert_eq!(ACQUIRE_BACKOFF_MAX, Duration::from_secs(600));
    }

    #[test]
    fn watcher_reconciles_and_stops() {
        let ops = FakeOps::new(Some(Vec::new()));
        let manager = Arc::new(Mutex::new(TermuxManager::new(ops)));
        let shared = Arc::clone(&manager);
        let mut handle = spawn_watcher(shared).expect("spawn watcher");
        std::thread::sleep(Duration::from_millis(100));
        handle.stop();
        assert!(manager.lock().expect("lock").last_error().is_none());
    }
}
