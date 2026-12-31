//! `ReplayTransport`: walks the extracted register/bulk op stream, serving
//! recorded read values and byte-checking writes and bulk packets.

use super::error::Divergence;
use super::ops::RegOp;

/// Drop-in replay surface for a chip transport's `read8/16/32`,
/// `write8/16/32`, `writeN`/`write_block` and `bulk_out`.
pub struct ReplayTransport {
    ops: Vec<RegOp>,
    i: usize,
    interleave: Option<Box<dyn FnMut(u16)>>,
}

impl ReplayTransport {
    pub fn new(ops: Vec<RegOp>) -> Self {
        Self { ops, i: 0, interleave: None }
    }

    /// Installs the optional interleave hook called before each register
    /// read/write with the address the port wants (the baseline's
    /// `ReplayTransport.interleave`).
    pub fn set_interleave(&mut self, hook: impl FnMut(u16) + 'static) {
        self.interleave = Some(Box::new(hook));
    }

    /// Cursor position (next op index).
    pub fn position(&self) -> usize {
        self.i
    }

    /// Number of ops not yet consumed.
    pub fn remaining(&self) -> usize {
        self.ops.len().saturating_sub(self.i)
    }

    fn next(&mut self, want: &str) -> Result<RegOp, Divergence> {
        if self.i >= self.ops.len() {
            return Err(Divergence::new(format!("port emitted extra {want} past end of capture")));
        }
        let op = self.ops[self.i].clone();
        self.i += 1;
        Ok(op)
    }

    fn run_interleave(&mut self, addr: u16) {
        if let Some(hook) = self.interleave.as_mut() {
            hook(addr);
        }
    }

    /// Reads a register of `width` bytes; returns the recorded value.
    pub fn read(&mut self, addr: u16, width: u16) -> Result<u64, Divergence> {
        self.run_interleave(addr);
        let op = self.next(&format!("read(0x{addr:04x}/{width})"))?;
        let index = self.i - 1;
        let frame = op.frame();
        if let RegOp::Read { addr: op_addr, width: op_width, .. } = &op {
            if *op_addr == addr && *op_width == width {
                return Ok(op.value_u64().unwrap_or(0));
            }
        }
        Err(Divergence::new(format!(
            "op#{index} frame {frame}: port read 0x{addr:04x}/{width}, capture has {}",
            op.format_capture()
        )))
    }

    /// Read 8 bits (`width` 1).
    pub fn read8(&mut self, addr: u16) -> Result<u64, Divergence> {
        self.read(addr, 1)
    }

    /// Read 16 bits (`width` 2).
    pub fn read16(&mut self, addr: u16) -> Result<u64, Divergence> {
        self.read(addr, 2)
    }

    /// Read 32 bits (`width` 4).
    pub fn read32(&mut self, addr: u16) -> Result<u64, Divergence> {
        self.read(addr, 4)
    }

    fn write_checked(&mut self, addr: u16, width: u16, value: u64) -> Result<(), Divergence> {
        self.run_interleave(addr);
        let op = self.next(&format!("write(0x{addr:04x}/{width})"))?;
        let index = self.i - 1;
        let frame = op.frame();
        let matches = match &op {
            RegOp::Write { addr: op_addr, width: op_width, value: op_value, .. } => {
                *op_addr == addr && *op_width == width && value_matches(op_value, value, width)
            }
            _ => false,
        };
        if matches {
            return Ok(());
        }
        Err(Divergence::new(format!(
            "op#{index} frame {frame}: port wrote 0x{addr:04x}/{width}=0x{:0digits$x}, capture has {}",
            value,
            op.format_capture(),
            digits = usize::from(width) * 2
        )))
    }

    /// Write 8 bits (value masked to 0xFF).
    pub fn write8(&mut self, addr: u16, value: u64) -> Result<(), Divergence> {
        self.write_checked(addr, 1, value & 0xFF)
    }

    /// Write 16 bits (value masked to 0xFFFF).
    pub fn write16(&mut self, addr: u16, value: u64) -> Result<(), Divergence> {
        self.write_checked(addr, 2, value & 0xFFFF)
    }

    /// Write 32 bits (value masked to 0xFFFFFFFF).
    pub fn write32(&mut self, addr: u16, value: u64) -> Result<(), Divergence> {
        self.write_checked(addr, 4, value & 0xFFFF_FFFF)
    }

    /// Arbitrary-length control write checked byte-for-byte against the
    /// recorded wide write.
    pub fn write_n(&mut self, addr: u16, data: &[u8]) -> Result<(), Divergence> {
        let op = self.next(&format!("writeN(0x{addr:04x}/{})", data.len()))?;
        let index = self.i - 1;
        let frame = op.frame();
        let op_value = match &op {
            RegOp::Write { addr: op_addr, width, value, .. }
                if *op_addr == addr && usize::from(*width) == data.len() =>
            {
                value
            }
            _ => {
                return Err(Divergence::new(format!(
                    "op#{index} frame {frame}: port wrote 0x{addr:04x}/{}B, capture has {}",
                    data.len(),
                    op.format_capture()
                )));
            }
        };
        let mut significant = op_value.len();
        while significant > 0 && op_value[significant - 1] == 0 {
            significant -= 1;
        }
        if significant > data.len() {
            return Err(Divergence::new(format!(
                "op#{index} frame {frame}: capture write value is wider than {}B",
                data.len()
            )));
        }
        let mut cap = vec![0u8; data.len()];
        cap[..significant].copy_from_slice(&op_value[..significant]);
        if data != cap.as_slice() {
            let diff = (0..data.len()).find(|&j| data[j] != cap[j]).unwrap_or(data.len());
            return Err(Divergence::new(format!(
                "op#{index} frame {frame}: writeN payload differs at byte {diff} (0x{addr:04x}, {}B)",
                data.len()
            )));
        }
        Ok(())
    }

    /// Alias for [`Self::write_n`] matching the baseline's `write_block`.
    pub fn write_block(&mut self, addr: u16, data: &[u8]) -> Result<(), Divergence> {
        self.write_n(addr, data)
    }

    /// Bulk-OUT packet checked byte-for-byte against the recorded packet.
    pub fn bulk_out(&mut self, data: &[u8]) -> Result<(), Divergence> {
        let op = self.next(&format!("bulk[{}B]", data.len()))?;
        let index = self.i - 1;
        let frame = op.frame();
        if let RegOp::Bulk { data: cap, .. } = &op {
            if cap.as_slice() != data {
                let n = data.len().min(cap.len());
                let diff = (0..n).find(|&j| data[j] != cap[j]).unwrap_or(n);
                return Err(Divergence::new(format!(
                    "op#{index} frame {frame}: bulk payload differs at byte {diff} (len port={} cap={})",
                    data.len(),
                    cap.len()
                )));
            }
            return Ok(());
        }
        Err(Divergence::new(format!(
            "op#{index} frame {frame}: port sent bulk[{}B], capture has {}",
            data.len(),
            op.format_capture()
        )))
    }
}

/// Exact integer equality between a captured little-endian byte string and
/// the masked width-bit `expected` value.
fn value_matches(captured: &[u8], expected: u64, width: u16) -> bool {
    let expected_bytes = expected.to_le_bytes();
    let width = usize::from(width);
    let total = captured.len().max(width);
    for index in 0..total {
        let cap_byte = captured.get(index).copied().unwrap_or(0);
        let exp_byte =
            if index < width { expected_bytes.get(index).copied().unwrap_or(0) } else { 0 };
        if cap_byte != exp_byte {
            return false;
        }
    }
    true
}
