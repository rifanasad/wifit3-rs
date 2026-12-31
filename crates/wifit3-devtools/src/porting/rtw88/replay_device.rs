//! `ReplayDevice`: a fake `usb.core.Device` walking the recorded control op
//! stream and a decoupled bulk-IN FIFO.

use super::device::DeviceOp;
use super::error::{Divergence, ReplayReadError};

/// `ctrl_transfer` argument: a read length (`IN`) or an output payload
/// (`OUT`). Mirrors the baseline's `data_or_wLength`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtrlArg<'a> {
    /// Read length or, for an OUT transfer, a length of zero bytes.
    Length(u16),
    /// Output payload.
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

/// A fake USB device whose `ctrl_transfer` walks the recorded control op
/// stream, returning recorded read bytes and byte-checking writes. First
/// mismatch raises [`Divergence`], and the same divergence is re-raised on
/// later calls so `finally`-style cleanup cannot mask the real op.
pub struct ReplayDevice {
    ops: Vec<DeviceOp>,
    i: usize,
    responses: Vec<Vec<u8>>,
    resp_i: usize,
    diverged: Option<Divergence>,
}

impl ReplayDevice {
    /// Device replaying `ops` without a bulk-IN response stream.
    pub fn new(ops: Vec<DeviceOp>) -> Self {
        Self { ops, i: 0, responses: Vec::new(), resp_i: 0, diverged: None }
    }

    /// Device replaying `ops` and serving `responses` as a bulk-IN FIFO.
    pub fn with_responses(ops: Vec<DeviceOp>, responses: Vec<Vec<u8>>) -> Self {
        Self { ops, i: 0, responses, resp_i: 0, diverged: None }
    }

    /// Cursor position in the OUT/ctrl op stream (next op index).
    pub fn position(&self) -> usize {
        self.i
    }

    /// Number of bulk-IN responses not yet served.
    pub fn responses_remaining(&self) -> usize {
        self.responses.len().saturating_sub(self.resp_i)
    }

    fn diverge<T>(&mut self, message: String) -> Result<T, Divergence> {
        let divergence = Divergence::new(message);
        self.diverged = Some(divergence.clone());
        Err(divergence)
    }

    fn next_op(&mut self) -> Result<(usize, DeviceOp), Divergence> {
        if let Some(diverged) = &self.diverged {
            return Err(diverged.clone());
        }
        if self.i >= self.ops.len() {
            let message = "port issued a transfer past the end of the capture".to_string();
            return self.diverge(message);
        }
        let index = self.i;
        self.i += 1;
        Ok((index, self.ops[index].clone()))
    }

    /// Bulk-OUT (the transport's `bulk_out`): byte-check the FW/TX packet.
    pub fn write(&mut self, _endpoint: u8, data: &[u8]) -> Result<usize, Divergence> {
        let (index, op) = self.next_op()?;
        let DeviceOp::Bulk { data: cap, frame } = &op else {
            let message = format!(
                "op#{index}: port sent bulk[{}B], capture has {}",
                data.len(),
                op.format_capture()
            );
            return self.diverge(message);
        };
        if cap.as_slice() != data {
            let n = data.len().min(cap.len());
            let diff = (0..n).find(|&j| data[j] != cap[j]).unwrap_or(n);
            let message = format!(
                "op#{index} bulk payload differs at byte {diff} (len port={} cap={}) @f{frame}",
                data.len(),
                cap.len()
            );
            return self.diverge(message);
        }
        Ok(data.len())
    }

    /// Bulk-IN (the driver's `dev.read` inside `read_rx_burst`): pop the next
    /// recorded device->host completion as a FIFO in capture order. A drained
    /// FIFO returns [`ReplayReadError::Timeout`] so the RX pump terminates
    /// cleanly, equivalent to the baseline's pyusb `USBError(errno=110)`.
    pub fn read(&mut self, _endpoint: u8, _length: usize) -> Result<Vec<u8>, ReplayReadError> {
        if self.resp_i >= self.responses.len() {
            return Err(ReplayReadError::Timeout);
        }
        let payload = self.responses[self.resp_i].clone();
        self.resp_i += 1;
        Ok(payload)
    }

    /// Control transfer replay at the `ctrl_transfer` layer.
    pub fn ctrl_transfer<'a>(
        &mut self,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data_or_length: impl Into<CtrlArg<'a>>,
    ) -> Result<CtrlResponse, Divergence> {
        let arg = data_or_length.into();
        let (index, op) = self.next_op()?;
        let is_in = bm_request_type & 0x80 != 0;
        let expected_dir = if is_in { "IN" } else { "OUT" };
        if matches!(op, DeviceOp::Bulk { .. }) {
            let message = format!(
                "op#{index}: port issued ctrl {expected_dir} 0x{w_value:04x}, capture has {}",
                op.format_capture()
            );
            return self.diverge(message);
        }
        let (op_dir, op_breq, op_wval, op_widx, op_width, op_data, op_frame) = match &op {
            DeviceOp::CtrlIn { breq, wval, widx, width, data, frame } => {
                ("IN", *breq, *wval, *widx, *width, data.as_slice(), *frame)
            }
            DeviceOp::CtrlOut { breq, wval, widx, width, data, frame } => {
                ("OUT", *breq, *wval, *widx, *width, data.as_slice(), *frame)
            }
            DeviceOp::Bulk { .. } => unreachable!("bulk handled above"),
        };
        if op_dir != expected_dir
            || op_breq != b_request
            || op_wval != w_value
            || op_widx != w_index
        {
            let want = format!("{expected_dir} req{b_request} 0x{w_value:04x}/pg{w_index:04x}");
            let message =
                format!("op#{index}: port issued {want}, capture has {}", op.format_capture());
            return self.diverge(message);
        }
        if is_in {
            let wanted = match arg {
                CtrlArg::Length(length) => length,
                CtrlArg::Data(_) => {
                    let message = format!(
                        "op#{index} read 0x{w_value:04x}: port issued an IN request with data"
                    );
                    return self.diverge(message);
                }
            };
            if op_width != wanted {
                let message = format!(
                    "op#{index} read 0x{w_value:04x}: port wants {wanted}B, capture has {op_width}B @f{op_frame}"
                );
                return self.diverge(message);
            }
            return Ok(CtrlResponse::Data(op_data.to_vec()));
        }
        let payload: Vec<u8> = match arg {
            CtrlArg::Data(data) => data.to_vec(),
            CtrlArg::Length(length) => vec![0u8; usize::from(length)],
        };
        if op_data != payload.as_slice() {
            let message = format!(
                "op#{index} write 0x{w_value:04x}/pg{w_index:04x}: port {} != capture {} @f{op_frame}",
                hex_or_none(&payload),
                hex_or_none(op_data)
            );
            return self.diverge(message);
        }
        Ok(CtrlResponse::Written(payload.len()))
    }
}
