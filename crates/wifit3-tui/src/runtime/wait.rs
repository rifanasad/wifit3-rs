//! Idle-wait seam for the runtime loop (plan §11.2 increment 11): live
//! terminal sessions must block between events instead of spinning. When
//! enabled, the first event read of a step waits on the channel up to the
//! next tick deadline; headless tests leave it disabled so `step()` stays
//! non-blocking and deterministic.
//!
//! A disconnected channel (the event pump ended) never spins: the wait is
//! remembered and subsequent idle steps sleep to the tick deadline, so a
//! live runtime whose input died keeps ticking quietly instead of burning
//! a core.

use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use crate::events::Event;

use super::{AppRuntime, EventHandler};

impl<H: EventHandler> AppRuntime<H> {
    /// Enable or disable idle waiting. Interactive sessions enable it so a
    /// step with no queued events blocks until the next event arrives or the
    /// tick deadline passes; headless tests keep it disabled.
    pub fn set_idle_wait(&mut self, enabled: bool) {
        self.idle_wait = enabled;
        self.events_closed = false;
    }

    /// Wait for the first event of a step in idle-wait mode: blocks on the
    /// event channel for at most the time left until the next tick. Returns
    /// `None` on timeout or disconnect (the caller then runs the tick
    /// check and presents).
    pub(super) fn wait_first_event(&mut self) -> Option<Event> {
        let remaining = self.tick_interval.saturating_sub(self.last_tick.elapsed());
        if self.events_closed {
            sleep_for(remaining);
            return None;
        }
        match self.events.recv_timeout(remaining) {
            Ok(event) => Some(event),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => {
                // The pump is gone; mark it so later steps sleep instead of
                // returning Disconnected immediately in a tight loop.
                self.events_closed = true;
                None
            }
        }
    }
}

fn sleep_for(duration: Duration) {
    if !duration.is_zero() {
        std::thread::sleep(duration);
    }
}
