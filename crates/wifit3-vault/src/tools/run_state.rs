//! Shared state between a cracker's worker thread and its poller.
//!
//! The baseline uses Python `threading.Event`s and plain attributes read
//! across threads; here one mutex + condvar holds the pause/stop flags and the
//! counters, so a snapshot is consistent and there is no data race.

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;

#[derive(Debug, Clone, Default)]
pub(crate) struct RunSnapshot {
    pub unpaused: bool,
    pub passwords_tried: i64,
    pub passwords_total: i64,
    pub keys: Vec<String>,
    pub exhausted: bool,
    pub error: Option<String>,
    pub lines_empty: bool,
}

#[derive(Debug)]
struct RunInner {
    stop_requested: bool,
    unpaused: bool,
    passwords_tried: i64,
    passwords_total: i64,
    keys: Vec<String>,
    exhausted: bool,
    error: Option<String>,
    lines_empty: bool,
}

pub(crate) struct RunShared {
    inner: Mutex<RunInner>,
    cv: Condvar,
}

impl RunShared {
    pub fn new(unpaused: bool, passwords_tried: i64, passwords_total: i64) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(RunInner {
                stop_requested: false,
                unpaused,
                passwords_tried,
                passwords_total,
                keys: Vec::new(),
                exhausted: false,
                error: None,
                lines_empty: false,
            }),
            cv: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, RunInner> {
        self.inner.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    pub fn snapshot(&self) -> RunSnapshot {
        let inner = self.lock();
        RunSnapshot {
            unpaused: inner.unpaused,
            passwords_tried: inner.passwords_tried,
            passwords_total: inner.passwords_total,
            keys: inner.keys.clone(),
            exhausted: inner.exhausted,
            error: inner.error.clone(),
            lines_empty: inner.lines_empty,
        }
    }

    pub fn request_stop(&self) {
        let mut inner = self.lock();
        inner.stop_requested = true;
        inner.unpaused = true;
        self.cv.notify_all();
    }

    pub fn set_paused(&self) {
        self.lock().unpaused = false;
    }

    pub fn resume(&self) {
        let mut inner = self.lock();
        inner.unpaused = true;
        self.cv.notify_all();
    }

    /// Block until unpaused or asked to stop; true when a stop was requested.
    pub fn wait_active(&self) -> bool {
        let mut inner = self.lock();
        while !inner.unpaused && !inner.stop_requested {
            inner = self.cv.wait(inner).unwrap_or_else(|poison| poison.into_inner());
        }
        inner.stop_requested
    }

    pub fn set_passwords_total_if_zero(&self, total: i64) {
        let mut inner = self.lock();
        if inner.passwords_total == 0 {
            inner.passwords_total = total;
        }
    }

    pub fn add_key(&self, key: String) {
        self.lock().keys.push(key);
    }

    pub fn increment_tried(&self) {
        self.lock().passwords_tried += 1;
    }

    pub fn set_exhausted(&self) {
        self.lock().exhausted = true;
    }

    pub fn set_error(&self, message: String) {
        self.lock().error = Some(message);
    }

    pub fn set_lines_empty(&self, empty: bool) {
        self.lock().lines_empty = empty;
    }
}

/// One worker thread plus the state it shares with its poller.
pub(crate) struct RunHandle {
    pub shared: Arc<RunShared>,
    thread: Option<JoinHandle<()>>,
}

impl RunHandle {
    pub fn new(shared: Arc<RunShared>, thread: JoinHandle<()>) -> Self {
        Self { shared, thread: Some(thread) }
    }

    pub fn is_alive(&self) -> bool {
        self.thread.as_ref().is_some_and(|handle| !handle.is_finished())
    }

    /// Wait for the worker to exit; idempotent once it has been joined.
    pub fn join(&mut self) {
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }

    pub fn snapshot(&self) -> RunSnapshot {
        self.shared.snapshot()
    }

    /// Wait for the worker to exit (idempotent), the baseline's `thread.join`.
    pub fn join_finished(&mut self) {
        if !self.is_alive() {
            self.join();
        }
    }
}
