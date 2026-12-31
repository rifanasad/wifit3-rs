//! Replay device transfer methods (control, bulk-OUT, read).

use std::rc::Rc;

use super::super::super::record::hex;
use super::super::error::Divergence;
use super::super::op::{Op, OpClass, PortCall};
use super::{CtrlArg, CtrlResponse, ReplayDevice, WaivedExtra, WaivedOp, arg_bytes, hex_or_parens};

impl ReplayDevice {
    fn next_index(&mut self) -> Result<usize, Divergence> {
        let ops = Rc::clone(&self.ops);
        let waivers = self.waivers.clone();
        while self.i < self.local_len() {
            let abs = self.offset + self.i;
            let op = &ops[abs];
            let hit = waivers
                .as_ref()
                .and_then(|set| set.first_match(op))
                .map(|w| (w.name.clone(), w.why.clone()));
            if let Some((name, why)) = hit {
                self.waived.push(WaivedOp { name, why, op_index: op.idx, frame: op.frame });
                self.i += 1;
            } else {
                self.i += 1;
                return Ok(abs);
            }
        }
        let local = self.i;
        Err(Divergence::new(
            format!("port issued an op past the end of the walk (local op #{local})"),
            Some(self.base + local),
        ))
    }

    fn try_sub(&mut self, port: &PortCall, op: &Op) -> bool {
        let hit = self
            .waivers
            .as_ref()
            .and_then(|set| set.first_sub(port, op))
            .map(|w| (w.name.clone(), w.why.clone()));
        if let Some((name, why)) = hit {
            self.waived.push(WaivedOp { name, why, op_index: op.idx, frame: op.frame });
            true
        } else {
            false
        }
    }

    fn maybe_extra(&mut self, port: &PortCall) -> bool {
        if self.waivers.is_none() {
            return false;
        }
        let next = self.next_matchable_index();
        let ops = Rc::clone(&self.ops);
        let next_op = next.and_then(|idx| ops.get(idx));
        if Self::wire_matches(next_op, port) {
            return false;
        }
        let hit = self
            .waivers
            .as_ref()
            .and_then(|set| set.first_extra(port))
            .map(|w| (w.name.clone(), w.why.clone()));
        if let Some((name, why)) = hit {
            self.extra.push(WaivedExtra { name, why });
            true
        } else {
            false
        }
    }

    fn drain_async(&mut self, port: &PortCall) -> Result<(), Divergence> {
        if self.async_interleave.is_none() || self.in_interleave {
            return Ok(());
        }
        let next = self.next_matchable_index();
        let ops = Rc::clone(&self.ops);
        let next_op = next.and_then(|idx| ops.get(idx));
        if Self::wire_matches(next_op, port) {
            return Ok(());
        }
        self.in_interleave = true;
        let mut hook = self.async_interleave.take();
        let outcome = match hook.as_mut() {
            Some(callback) => callback(self),
            None => Ok(()),
        };
        self.async_interleave = hook;
        self.in_interleave = false;
        outcome
    }

    /// Replays one control transfer.
    ///
    /// Typed differences: `CtrlArg`/`CtrlResponse` replace Python's
    /// polymorphic int-or-bytes values, and the optional `timeout` has no
    /// effect on replay so it is omitted.
    pub fn ctrl_transfer<'a>(
        &mut self,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data_or_length: impl Into<CtrlArg<'a>>,
    ) -> Result<CtrlResponse, Divergence> {
        let arg = data_or_length.into();
        let is_in = bm_request_type & 0x80 != 0;
        let addr = (u32::from(w_value) << 16) | u32::from(w_index);
        let arrow = if is_in { "RD" } else { "WR" };
        let payload = if is_in { Vec::new() } else { arg_bytes(arg) };
        let port = PortCall {
            is_bulk: false,
            is_in,
            breq: b_request,
            addr,
            payload: payload.clone(),
            ep: 0,
        };
        self.drain_async(&port)?;
        if self.maybe_extra(&port) {
            return Ok(if is_in {
                CtrlResponse::Data(arg_bytes(arg))
            } else {
                CtrlResponse::Written(payload.len())
            });
        }

        let op_index = self.next_index()?;
        let ops = Rc::clone(&self.ops);
        let op = &ops[op_index];
        let hdr_ok = op.cls == OpClass::Ctrl
            && op.is_in == is_in
            && op.breq == b_request
            && op.addr() == addr;
        let val_ok = is_in || op.data == payload;
        if hdr_ok && val_ok {
            self.matched += 1;
            return Ok(if is_in {
                CtrlResponse::Data(op.data.clone())
            } else {
                CtrlResponse::Written(payload.len())
            });
        }
        if self.try_sub(&port, op) {
            return Ok(if is_in {
                CtrlResponse::Data(op.data.clone())
            } else {
                CtrlResponse::Written(payload.len())
            });
        }
        if !hdr_ok {
            return Err(Divergence::new(
                format!(
                    "op #{}: port {arrow} breq=0x{b_request:02x} 0x{addr:08x}, wire has {}",
                    op.idx,
                    op.fmt()
                ),
                Some(op.idx),
            ));
        }
        Err(Divergence::new(
            format!(
                "op #{}: WRITE 0x{addr:08x} value mismatch: port {} vs wire {} @f{}",
                op.idx,
                hex_or_parens(&payload),
                hex_or_parens(&op.data),
                op.frame
            ),
            Some(op.idx),
        ))
    }

    /// Replays one bulk-OUT transfer.
    pub fn write(&mut self, ep: u8, data: &[u8]) -> Result<usize, Divergence> {
        let port =
            PortCall { is_bulk: true, is_in: false, breq: 0, addr: 0, payload: data.to_vec(), ep };
        self.drain_async(&port)?;
        if self.maybe_extra(&port) {
            return Ok(data.len());
        }

        let op_index = self.next_index()?;
        let ops = Rc::clone(&self.ops);
        let op = &ops[op_index];
        if op.cls == OpClass::Bulk && op.ep == ep && op.data == data {
            self.matched += 1;
            return Ok(data.len());
        }
        if self.try_sub(&port, op) {
            return Ok(data.len());
        }
        if op.cls != OpClass::Bulk || op.ep != ep {
            return Err(Divergence::new(
                format!(
                    "op #{}: port bulk-OUT ep=0x{ep:02x} ({}B), wire has {}",
                    op.idx,
                    data.len(),
                    op.fmt()
                ),
                Some(op.idx),
            ));
        }
        let n = op.data.len().min(data.len());
        let d = (0..n).find(|&k| op.data[k] != data[k]).unwrap_or(n);
        let pb =
            if d < data.len() { hex(&data[d..(d + 4).min(data.len())]) } else { "-".to_string() };
        let wb = if d < op.data.len() {
            hex(&op.data[d..(d + 4).min(op.data.len())])
        } else {
            "-".to_string()
        };
        Err(Divergence::new(
            format!(
                "op #{}: bulk-OUT ep=0x{ep:02x} byte {d}: port {pb} vs wire {wb} (len {} vs {}) @f{}",
                op.idx,
                data.len(),
                op.data.len(),
                op.frame
            ),
            Some(op.idx),
        ))
    }

    /// Replays one device-to-host read: responses are served in capture
    /// order regardless of the endpoint (matching the baseline).
    pub fn read(&mut self, _ep: u8, _length: usize) -> Result<Vec<u8>, Divergence> {
        if self.resp_i >= self.responses.len() {
            return Err(Divergence::new(
                "port awaited a device-to-host response the wire never carried",
                None,
            ));
        }
        let response = self.responses[self.resp_i].clone();
        self.resp_i += 1;
        Ok(response)
    }
}
