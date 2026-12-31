//! Forward-only walk over a captured mt76 op stream plus ledger rendering.

use std::fmt;
use std::rc::Rc;

use super::capture::Capture;
use super::error::Divergence;
use super::ledger::Ledger;
use super::op::Op;
use super::replay::{AsyncInterleave, ReplayDevice};
use super::waiver::WaiverSet;

/// Handler failure: either the wire diverged (frontier) or the handler
/// itself failed (advance the cursor like the baseline's non-Divergence
/// exception path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkError<E> {
    Divergence(Divergence),
    Handler(E),
}

impl<E> From<Divergence> for WalkError<E> {
    fn from(error: Divergence) -> Self {
        WalkError::Divergence(error)
    }
}

impl<E: fmt::Display> fmt::Display for WalkError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WalkError::Divergence(error) => error.fmt(f),
            WalkError::Handler(error) => error.fmt(f),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for WalkError<E> {}

/// One forward-only cursor over the capture, plus the ledger.
pub struct Walk {
    pub cap: Capture,
    pub i: usize,
    pub waivers: Rc<WaiverSet>,
    pub ledger: Ledger,
    pub continue_responses: bool,
    pub resp_i: usize,
}

impl Walk {
    pub fn new(capture: Capture, waivers: Option<WaiverSet>, continue_responses: bool) -> Self {
        let total = capture.ops.len();
        Self {
            cap: capture,
            i: 0,
            waivers: Rc::new(waivers.unwrap_or_default()),
            ledger: Ledger::new(total),
            continue_responses,
            resp_i: 0,
        }
    }

    pub fn ops(&self) -> &[Op] {
        &self.cap.ops
    }

    pub fn peek(&self) -> Option<&Op> {
        self.cap.ops.get(self.i)
    }

    /// Next op no SKIP waiver covers, without consuming.
    pub fn peek_matchable(&self) -> Option<&Op> {
        let mut j = self.i;
        while j < self.cap.ops.len() {
            let op = &self.cap.ops[j];
            if self.waivers.first_match(op).is_none() {
                return Some(op);
            }
            j += 1;
        }
        None
    }

    pub fn done(&self) -> bool {
        self.i >= self.cap.ops.len()
    }

    /// Builds a [`ReplayDevice`] over the remaining ops at the cursor.
    pub fn make_device(
        &self,
        feed_responses: bool,
        async_interleave: Option<AsyncInterleave>,
    ) -> ReplayDevice {
        let mut resp: Vec<Vec<u8>> =
            if feed_responses { self.cap.responses.clone() } else { Vec::new() };
        if self.continue_responses {
            resp = resp.get(self.resp_i..).map(<[Vec<u8>]>::to_vec).unwrap_or_default();
        }
        let mut dev = ReplayDevice::from_shared(
            Rc::clone(&self.cap.ops),
            self.i,
            resp,
            self.i,
            Some(Rc::clone(&self.waivers)),
        );
        dev.set_async_interleave(async_interleave);
        dev
    }

    /// Consumes consecutive SKIP-waived ops at the cursor, booking each by
    /// name.
    pub fn waive(&mut self, waivers: &WaiverSet, limit: Option<usize>) -> usize {
        let ops = Rc::clone(&self.cap.ops);
        let mut n = 0usize;
        while self.i < ops.len() && limit.is_none_or(|max| n < max) {
            let op = &ops[self.i];
            let Some(waiver) = waivers.first_match(op) else {
                break;
            };
            let (name, why, op_index, frame) =
                (waiver.name.clone(), waiver.why.clone(), op.idx, op.frame);
            self.ledger.waive_fields(&name, &why, op_index, frame);
            self.i += 1;
            n += 1;
        }
        n
    }

    /// Same as [`Self::waive`] using the walk's own waiver set.
    pub fn waive_own(&mut self, limit: Option<usize>) -> usize {
        let waivers = Rc::clone(&self.waivers);
        self.waive(&waivers, limit)
    }

    fn drive(&mut self, label: &str, dev: &ReplayDevice, divergence: Option<&Divergence>) {
        if self.continue_responses {
            self.resp_i += dev.response_position();
        }
        for entry in dev.waived() {
            self.ledger.waive_fields(&entry.name, &entry.why, entry.op_index, entry.frame);
        }
        for entry in dev.extra() {
            self.ledger.book_extra_fields(&entry.name, &entry.why);
        }
        self.ledger.credit(label, dev.matched());
        let dev_i = dev.position();
        if let Some(error) = divergence {
            self.i += dev_i.saturating_sub(1);
            self.ledger.frontier = self.peek().cloned();
            self.ledger.frontier_reason = error.message.clone();
        } else {
            self.i += dev_i;
        }
    }

    /// Drives a synchronous handler at the cursor with `feed_responses=false`.
    pub fn run<T, E>(
        &mut self,
        label: &str,
        handler: impl FnOnce(&mut ReplayDevice) -> Result<T, WalkError<E>>,
    ) -> Result<T, WalkError<E>> {
        self.run_with(label, false, None, handler)
    }

    /// Drives a synchronous handler at the cursor. `feed_responses` exposes
    /// the capture's device-to-host responses; `async_interleave` drains
    /// spliced ops of a concurrent producer. The baseline's async handler
    /// runner has no Rust twin (no async runtime); this method is its
    /// synchronous equivalent.
    pub fn run_with<T, E>(
        &mut self,
        label: &str,
        feed_responses: bool,
        async_interleave: Option<AsyncInterleave>,
        handler: impl FnOnce(&mut ReplayDevice) -> Result<T, WalkError<E>>,
    ) -> Result<T, WalkError<E>> {
        let mut dev = self.make_device(feed_responses, async_interleave);
        match handler(&mut dev) {
            Ok(value) => {
                self.drive(label, &dev, None);
                Ok(value)
            }
            Err(WalkError::Divergence(error)) => {
                self.drive(label, &dev, Some(&error));
                Err(WalkError::Divergence(error))
            }
            Err(WalkError::Handler(error)) => {
                self.drive(label, &dev, None);
                Err(WalkError::Handler(error))
            }
        }
    }
}

mod report;
