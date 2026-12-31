//! `ReplayDevice` for the strict mt76usb replay engine.
//!
//! A fake `usb.core.Device` whose `ctrl_transfer` holds the replay op stream
//! with a single monotonic cursor: every op must match positionally, reads
//! return the recorded bytes, and MCU responses (EP 0x85) are fed back in
//! capture order.

use super::super::record::hex;
use super::error::Divergence;
use super::ops::{CtrlDir, EP_RESP_IN, HostOp, fmt_op};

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

fn hex_or_none(data: &[u8]) -> String {
    if data.is_empty() { "(none)".to_string() } else { hex(data) }
}

/// Replay device walking a recorded mt76usb op stream.
pub struct ReplayDevice {
    ops: Vec<HostOp>,
    i: usize,
    responses: Vec<Vec<u8>>,
    resp_i: usize,
}

impl ReplayDevice {
    /// Device starting at op 0.
    pub fn new(ops: Vec<HostOp>, responses: Vec<Vec<u8>>) -> Self {
        Self::with_start(ops, responses, 0)
    }

    /// Device starting at absolute op index `start`.
    pub fn with_start(ops: Vec<HostOp>, responses: Vec<Vec<u8>>, start: usize) -> Self {
        Self { ops, i: start, responses, resp_i: 0 }
    }

    /// Absolute cursor position (next op to replay).
    pub fn position(&self) -> usize {
        self.i
    }

    /// Number of MCU responses already served.
    pub fn response_position(&self) -> usize {
        self.resp_i
    }

    /// Op at the cursor, if any.
    pub fn peek(&self) -> Option<&HostOp> {
        self.ops.get(self.i)
    }

    fn next_index(&mut self) -> Result<usize, Divergence> {
        if self.i >= self.ops.len() {
            return Err(Divergence::new(format!(
                "port issued an op past the end of the capture (op #{})",
                self.i
            )));
        }
        let index = self.i;
        self.i += 1;
        Ok(index)
    }

    /// Replays one control transfer against the recorded stream.
    ///
    /// Typed differences vs the baseline: the argument is [`CtrlArg`] and
    /// the return is [`CtrlResponse`] instead of Python's polymorphic
    /// bytes-or-int values; the optional `timeout` parameter has no effect
    /// on replay and is not part of the signature.
    pub fn ctrl_transfer<'a>(
        &mut self,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data_or_length: impl Into<CtrlArg<'a>>,
    ) -> Result<CtrlResponse, Divergence> {
        let op_index = self.next_index()?;
        let op = &self.ops[op_index];
        let is_in = bm_request_type & 0x80 != 0;
        let exp = if is_in { "IN" } else { "OUT" };
        let addr = (u32::from(w_value) << 16) | u32::from(w_index);
        let HostOp::Ctrl(ctrl) = op else {
            return Err(Divergence::new(format!(
                "op #{op_index}: port {exp} ctrl breq=0x{b_request:02x} 0x{addr:08x}, wire has {}",
                fmt_op(op)
            )));
        };
        let op_addr = (u32::from(ctrl.wval) << 16) | u32::from(ctrl.widx);
        let op_dir = match ctrl.dir {
            CtrlDir::In => "IN",
            CtrlDir::Out => "OUT",
        };
        if op_dir != exp || ctrl.breq != b_request || op_addr != addr {
            return Err(Divergence::new(format!(
                "op #{op_index}: port {exp} breq=0x{b_request:02x} 0x{addr:08x}, wire has {}",
                fmt_op(op)
            )));
        }
        if is_in {
            return Ok(CtrlResponse::Data(ctrl.data.clone()));
        }
        let payload = arg_bytes(data_or_length.into());
        if ctrl.data != payload {
            return Err(Divergence::new(format!(
                "op #{op_index}: WRITE 0x{addr:08x} value mismatch \u{2014} port {} vs wire {} @f{}",
                hex_or_none(&payload),
                hex_or_none(&ctrl.data),
                ctrl.frame
            )));
        }
        Ok(CtrlResponse::Written(payload.len()))
    }

    /// Replays one bulk-OUT transfer against the recorded stream.
    ///
    /// Typed difference: `data` is a byte slice and the `timeout` parameter
    /// is omitted.
    pub fn write(&mut self, ep: u8, data: &[u8]) -> Result<usize, Divergence> {
        let op_index = self.next_index()?;
        let op = &self.ops[op_index];
        let HostOp::Bulk(bulk) = op else {
            return Err(Divergence::new(format!(
                "op #{op_index}: port bulk-OUT ep=0x{ep:02x}, wire has {}",
                fmt_op(op)
            )));
        };
        if bulk.ep != ep {
            return Err(Divergence::new(format!(
                "op #{op_index}: port bulk-OUT ep=0x{ep:02x}, wire has {}",
                fmt_op(op)
            )));
        }
        if bulk.data != data {
            let n = bulk.data.len().min(data.len());
            let d = (0..n).find(|&k| bulk.data[k] != data[k]).unwrap_or(n);
            let pb = if d < data.len() {
                hex(&data[d..(d + 4).min(data.len())])
            } else {
                "-".to_string()
            };
            let wb = if d < bulk.data.len() {
                hex(&bulk.data[d..(d + 4).min(bulk.data.len())])
            } else {
                "-".to_string()
            };
            return Err(Divergence::new(format!(
                "op #{op_index}: bulk-OUT ep=0x{ep:02x} mismatch at byte {d} \u{2014} port {pb} vs wire {wb} (len {} vs {}) @f{}",
                data.len(),
                bulk.data.len(),
                bulk.frame
            )));
        }
        Ok(data.len())
    }

    /// Replays a bulk-IN read: only EP 0x85 MCU responses are served, in
    /// capture order. `length` is accepted for parity but unused, like the
    /// baseline.
    pub fn read(&mut self, ep: u8, _length: usize) -> Result<Vec<u8>, Divergence> {
        if ep != EP_RESP_IN {
            return Err(Divergence::new(format!("port read unexpected IN ep=0x{ep:02x}")));
        }
        if self.resp_i >= self.responses.len() {
            return Err(Divergence::new("port awaited an EP-0x85 response the wire never carried"));
        }
        let response = self.responses[self.resp_i].clone();
        self.resp_i += 1;
        Ok(response)
    }
}
