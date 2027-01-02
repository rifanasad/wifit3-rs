//! Recorded op types and formatting for the mt76 verify engine.

use super::super::record::hex;

/// One host-to-device op: control read/write or bulk-OUT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpClass {
    Ctrl,
    Bulk,
}

impl OpClass {
    pub fn as_str(self) -> &'static str {
        match self {
            OpClass::Ctrl => "ctrl",
            OpClass::Bulk => "bulk",
        }
    }
}

/// USB `bmRequestType` type field (`0x60` mask) to its USB name.
pub fn reqtype(bm: u8) -> &'static str {
    match bm & 0x60 {
        0x00 => "standard",
        0x20 => "class",
        0x40 => "vendor",
        _ => "reserved",
    }
}

/// One host-to-device op the port must reproduce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Op {
    /// Position in the host-to-device stream.
    pub idx: usize,
    /// pcap frame number (1-based).
    pub frame: usize,
    /// `ctrl` or `bulk`.
    pub cls: OpClass,
    /// ctrl: `standard` | `class` | `vendor` | `reserved`.
    pub reqtype: &'static str,
    /// ctrl: read (IN) vs write (OUT).
    pub is_in: bool,
    pub bm: u8,
    pub breq: u8,
    pub wval: u16,
    pub widx: u16,
    pub wlen: u16,
    /// Bulk endpoint address.
    pub ep: u8,
    /// Write/bulk payload, or the served completion bytes for a read.
    pub data: Vec<u8>,
}

impl Op {
    /// `wValue = addr>>16`, `wIndex = addr & 0xFFFF`.
    pub fn addr(&self) -> u32 {
        (u32::from(self.wval) << 16) | u32::from(self.widx)
    }

    /// One-line rendering for reports and traces.
    pub fn fmt(&self) -> String {
        if self.cls == OpClass::Bulk {
            let preview = hex(&self.data[..self.data.len().min(8)]);
            return format!(
                "bulk-OUT ep=0x{:02x} ({}B {}...) @f{}",
                self.ep,
                self.data.len(),
                preview,
                self.frame
            );
        }
        let arrow = if self.is_in { "RD" } else { "WR" };
        let val = if self.is_in {
            String::new()
        } else if self.data.is_empty() {
            "=()".to_string()
        } else {
            format!("={}", hex(&self.data[..self.data.len().min(8)]))
        };
        let tag = &self.reqtype[..self.reqtype.len().min(4)];
        format!(
            "ctrl-{arrow} [{tag}] breq=0x{:02x} 0x{:08x}{val} @f{}",
            self.breq,
            self.addr(),
            self.frame
        )
    }
}

/// What the port asked for, when the wire op at the cursor did not match it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortCall {
    pub is_bulk: bool,
    pub is_in: bool,
    pub breq: u8,
    pub addr: u32,
    pub payload: Vec<u8>,
    pub ep: u8,
}
