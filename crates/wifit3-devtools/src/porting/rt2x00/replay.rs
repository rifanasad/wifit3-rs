//! `ReplayDevice`: a fake `usb.core.Device` whose `ctrl_transfer` walks the
//! recorded rt2x00 control op stream, returning recorded read bytes and
//! byte-checking writes. First mismatch raises [`Divergence`], the cursor
//! stays on the mismatched op, and the first divergence is kept and re-raised
//! on every later transfer so a port that catches it cannot walk on.

use std::collections::HashMap;

use super::error::Divergence;
use super::ops::{CtrlDir, CtrlOp};

/// `ctrl_transfer` argument: a read length (`IN`), an output payload, or a
/// zero-filled output length (`OUT`). Mirrors the baseline's
/// `data_or_wLength`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtrlArg<'a> {
    /// Length in bytes (read length for IN, zero-filled payload for OUT).
    Length(u16),
    /// Output payload bytes.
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
    /// Recorded read data for an IN request.
    Data(Vec<u8>),
    /// Number of bytes accepted for an OUT request.
    Written(usize),
}

/// Callback naming a run of `n` capture ops at `i` that no port call produces
/// (async kernel work matched by its signature).
pub type AbsorbFn = Box<dyn Fn(&[CtrlOp], usize) -> Option<(String, usize)>>;

fn hex_or_none(data: &[u8]) -> String {
    if data.is_empty() {
        return "(no data)".to_string();
    }
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Replay device walking a recorded `ctrl_transfer` op stream.
pub struct ReplayDevice {
    ops: Vec<CtrlOp>,
    i: usize,
    matched: usize,
    absorb: Option<AbsorbFn>,
    waived_hits: HashMap<String, usize>,
    waived_ops: HashMap<String, usize>,
    divergence: Option<Divergence>,
}

impl ReplayDevice {
    /// Device replaying `ops` without an absorb callback.
    pub fn new(ops: Vec<CtrlOp>) -> Self {
        Self {
            ops,
            i: 0,
            matched: 0,
            absorb: None,
            waived_hits: HashMap::new(),
            waived_ops: HashMap::new(),
            divergence: None,
        }
    }

    /// Device replaying `ops` with an absorb callback tried at the cursor
    /// before every transfer and on [`Self::drain`].
    pub fn with_absorb(
        ops: Vec<CtrlOp>,
        absorb: impl Fn(&[CtrlOp], usize) -> Option<(String, usize)> + 'static,
    ) -> Self {
        let mut device = Self::new(ops);
        device.absorb = Some(Box::new(absorb));
        device
    }

    /// Cursor position (index of the next op to replay).
    pub fn position(&self) -> usize {
        self.i
    }

    /// Number of ops matched by a port transfer so far.
    pub fn matched(&self) -> usize {
        self.matched
    }

    /// First divergence, if the stream has already diverged.
    pub fn divergence(&self) -> Option<&Divergence> {
        self.divergence.as_ref()
    }

    /// Number of absorbed runs recorded under `name`.
    pub fn waived_hits(&self, name: &str) -> usize {
        self.waived_hits.get(name).copied().unwrap_or(0)
    }

    /// Number of absorbed capture ops recorded under `name`.
    pub fn waived_ops(&self, name: &str) -> usize {
        self.waived_ops.get(name).copied().unwrap_or(0)
    }

    /// Consumes runs of ops matched by the absorb callback at the cursor.
    ///
    /// A zero-length run is ignored so a misbehaving callback cannot spin
    /// forever (the Python baseline would loop on `n == 0`).
    pub fn drain(&mut self) {
        loop {
            if self.i >= self.ops.len() {
                return;
            }
            let hit = match self.absorb.as_ref() {
                Some(callback) => callback(&self.ops, self.i),
                None => return,
            };
            let Some((name, n)) = hit else { return };
            if n == 0 {
                return;
            }
            *self.waived_hits.entry(name.clone()).or_insert(0) += 1;
            *self.waived_ops.entry(name).or_insert(0) += n;
            self.i += n;
        }
    }

    fn diverge<T>(&mut self, message: String) -> Result<T, Divergence> {
        let divergence = Divergence::new(message);
        self.divergence = Some(divergence.clone());
        Err(divergence)
    }

    /// Replays one control transfer against the recorded stream.
    ///
    /// Typed differences vs the baseline: the argument is [`CtrlArg`] instead
    /// of an int-or-bytes value, the return is [`CtrlResponse`] instead of a
    /// polymorphic bytes-or-int value, an IN request carrying data diverges
    /// with a dedicated message, and the optional pyusb `timeout` parameter
    /// has no effect on replay so it is not part of the signature.
    pub fn ctrl_transfer<'a>(
        &mut self,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data_or_length: impl Into<CtrlArg<'a>>,
    ) -> Result<CtrlResponse, Divergence> {
        if let Some(divergence) = &self.divergence {
            return Err(divergence.clone());
        }
        self.drain();
        let arg = data_or_length.into();
        let is_in = bm_request_type & 0x80 != 0;
        let expected = if is_in { CtrlDir::In } else { CtrlDir::Out };
        let expected_dir = expected.as_str();
        let want = format!("{expected_dir} req{b_request} 0x{w_index:04x} wVal=0x{w_value:04x}");
        if self.i >= self.ops.len() {
            return self.diverge(format!("port issued {want} past the end of the capture"));
        }
        let op = self.ops[self.i].clone();
        if op.dir != expected || op.breq != b_request || op.wval != w_value || op.addr != w_index {
            let message = format!("port issued {want}, capture has {}", op.format_capture());
            return self.diverge(message);
        }
        if is_in {
            let wanted = match arg {
                CtrlArg::Length(length) => length,
                CtrlArg::Data(_) => {
                    let message =
                        format!("read 0x{w_index:04x}: port issued an IN request with data");
                    return self.diverge(message);
                }
            };
            if op.width != wanted {
                let message = format!(
                    "read 0x{w_index:04x}: port wants {wanted}B, capture has {}B @f{}",
                    op.width, op.frame
                );
                return self.diverge(message);
            }
            self.i += 1;
            self.matched += 1;
            Ok(CtrlResponse::Data(op.data))
        } else {
            let payload: Vec<u8> = match arg {
                CtrlArg::Data(data) => data.to_vec(),
                CtrlArg::Length(length) => vec![0u8; usize::from(length)],
            };
            if op.data != payload {
                let message = format!(
                    "write 0x{w_index:04x}: port {} != capture {} @f{}",
                    hex_or_none(&payload),
                    hex_or_none(&op.data),
                    op.frame
                );
                return self.diverge(message);
            }
            self.i += 1;
            self.matched += 1;
            Ok(CtrlResponse::Written(payload.len()))
        }
    }
}
