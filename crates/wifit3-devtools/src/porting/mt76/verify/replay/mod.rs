//! `ReplayDevice` for the single-cursor mt76 verify engine.
//!
//! A stand-in for `usb.core.Device` over a slice of the op stream, starting
//! at absolute index `base`. Each call must match the op at the cursor, or a
//! waiver must cover the difference, or it raises [`Divergence`].

use std::rc::Rc;

use super::super::record::hex;
use super::error::Divergence;
use super::op::{Op, OpClass, PortCall};
use super::waiver::WaiverSet;

/// `ctrl_transfer` argument: a read length (`IN`), an output payload, or a
/// zero-filled output length (`OUT`). Mirrors the baseline's
/// `data_or_wLength`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtrlArg<'a> {
    Length(u16),
    Data(&'a [u8]),
}

impl<'a> From<u16> for CtrlArg<'a> {
    fn from(length: u16) -> Self {
        CtrlArg::Length(length)
    }
}

impl<'a> From<&'a [u8]> for CtrlArg<'a> {
    fn from(data: &'a [u8]) -> Self {
        CtrlArg::Data(data)
    }
}

/// Result of [`ReplayDevice::ctrl_transfer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtrlResponse {
    Data(Vec<u8>),
    Written(usize),
}

fn arg_bytes(arg: CtrlArg<'_>) -> Vec<u8> {
    match arg {
        CtrlArg::Length(length) => vec![0u8; usize::from(length)],
        CtrlArg::Data(data) => data.to_vec(),
    }
}

fn hex_or_parens(data: &[u8]) -> String {
    if data.is_empty() { "()".to_string() } else { hex(data) }
}

/// One wire op consumed by a SKIP or SUBSTITUTE waiver. Carries the waiver
/// name/why and op coordinates so [`super::Walk`] can book the ledger
/// without borrowing the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaivedOp {
    pub name: String,
    pub why: String,
    pub op_index: usize,
    pub frame: usize,
}

/// One port-emitted op covered by an EXTRA waiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaivedExtra {
    pub name: String,
    pub why: String,
}

/// Stand-in for the vendor interface the firmware loader claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FakeInterface {
    pub b_interface_class: u8,
    pub b_interface_number: u8,
}

/// Hook draining a separate producer's spliced ops.
pub type AsyncInterleave = Box<dyn FnMut(&mut ReplayDevice) -> Result<(), Divergence>>;

/// Stand-in for `usb.core.Device` over a slice of the op stream.
pub struct ReplayDevice {
    ops: Rc<Vec<Op>>,
    offset: usize,
    i: usize,
    base: usize,
    responses: Vec<Vec<u8>>,
    resp_i: usize,
    waivers: Option<Rc<WaiverSet>>,
    matched: usize,
    waived: Vec<WaivedOp>,
    extra: Vec<WaivedExtra>,
    async_interleave: Option<AsyncInterleave>,
    in_interleave: bool,
}

impl ReplayDevice {
    /// Device over `ops` starting at local op 0, reporting absolute indices
    /// offset by `base`.
    pub fn new(
        ops: Vec<Op>,
        responses: Vec<Vec<u8>>,
        base: usize,
        waivers: Option<Rc<WaiverSet>>,
    ) -> Self {
        Self::from_shared(Rc::new(ops), 0, responses, base, waivers)
    }

    pub(crate) fn from_shared(
        ops: Rc<Vec<Op>>,
        offset: usize,
        responses: Vec<Vec<u8>>,
        base: usize,
        waivers: Option<Rc<WaiverSet>>,
    ) -> Self {
        Self {
            ops,
            offset,
            i: 0,
            base,
            responses,
            resp_i: 0,
            waivers,
            matched: 0,
            waived: Vec::new(),
            extra: Vec::new(),
            async_interleave: None,
            in_interleave: false,
        }
    }

    pub fn position(&self) -> usize {
        self.i
    }

    pub fn base(&self) -> usize {
        self.base
    }

    pub fn matched(&self) -> usize {
        self.matched
    }

    pub fn response_position(&self) -> usize {
        self.resp_i
    }

    /// The remaining ops from this device's start offset.
    pub fn ops(&self) -> &[Op] {
        self.ops.get(self.offset..).unwrap_or(&[])
    }

    pub fn waivers(&self) -> Option<&WaiverSet> {
        self.waivers.as_deref()
    }

    pub fn waived(&self) -> &[WaivedOp] {
        &self.waived
    }

    pub fn extra(&self) -> &[WaivedExtra] {
        &self.extra
    }

    pub fn set_async_interleave(&mut self, hook: Option<AsyncInterleave>) {
        self.async_interleave = hook;
    }

    pub fn with_async_interleave(mut self, hook: AsyncInterleave) -> Self {
        self.async_interleave = Some(hook);
        self
    }

    pub fn get_active_configuration(&self) -> Vec<FakeInterface> {
        vec![FakeInterface { b_interface_class: 0xFF, b_interface_number: 0 }]
    }

    pub fn is_kernel_driver_active(&self, _n: u8) -> bool {
        false
    }

    pub fn detach_kernel_driver(&mut self, _n: u8) {}

    pub fn clear_halt(&mut self, _ep: u8) {}

    pub fn set_configuration(&mut self) {}

    fn local_len(&self) -> usize {
        self.ops.len().saturating_sub(self.offset)
    }

    pub fn peek(&self) -> Option<&Op> {
        self.ops.get(self.offset + self.i)
    }

    fn next_matchable_index(&self) -> Option<usize> {
        let ops = Rc::clone(&self.ops);
        let waivers = self.waivers.clone();
        let mut j = self.i;
        while j < self.local_len() {
            let abs = self.offset + j;
            let op = &ops[abs];
            let covered = waivers.as_ref().is_some_and(|set| set.first_match(op).is_some());
            if !covered {
                return Some(abs);
            }
            j += 1;
        }
        None
    }

    /// The op `_next` would return, without consuming or booking anything.
    pub fn next_matchable(&self) -> Option<&Op> {
        self.next_matchable_index().and_then(|idx| self.ops.get(idx))
    }

    /// The op `next_index` would return, without consuming anything.
    pub fn wire_matches(op: Option<&Op>, port: &PortCall) -> bool {
        let Some(op) = op else { return false };
        if port.is_bulk {
            return op.cls == OpClass::Bulk && op.ep == port.ep && op.data == port.payload;
        }
        op.cls == OpClass::Ctrl
            && op.is_in == port.is_in
            && op.breq == port.breq
            && op.addr() == port.addr
            && (port.is_in || op.data == port.payload)
    }
}

mod ops;
