use std::fmt;
use std::str::FromStr;

use crate::error::{Result, Wifit3Error};

/// IEEE 802 MAC address stored as six octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct MacAddr([u8; 6]);

impl MacAddr {
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    pub const fn bytes(self) -> [u8; 6] {
        self.0
    }

    pub const fn octets(&self) -> &[u8; 6] {
        &self.0
    }

    /// Accepts colon-separated, dash-separated or plain 12-hex-digit forms.
    pub fn parse(input: &str) -> Result<Self> {
        let mut bytes = [0u8; 6];
        let mut count = 0usize;
        let chars: Vec<char> = input.chars().filter(|c| *c != ':' && *c != '-').collect();
        if chars.len() != 12 {
            return Err(Wifit3Error::InvalidMac(input.to_string()));
        }
        for pair in chars.chunks_exact(2) {
            let hi = pair[0]
                .to_digit(16)
                .ok_or_else(|| Wifit3Error::InvalidMac(input.to_string()))?;
            let lo = pair[1]
                .to_digit(16)
                .ok_or_else(|| Wifit3Error::InvalidMac(input.to_string()))?;
            bytes[count] = ((hi << 4) | lo) as u8;
            count += 1;
        }
        Ok(Self(bytes))
    }

    /// True when the group (multicast) bit of the first octet is set.
    pub const fn is_multicast(self) -> bool {
        self.0[0] & 1 != 0
    }

    pub const fn is_broadcast(self) -> bool {
        self.0[0] == 0xff
            && self.0[1] == 0xff
            && self.0[2] == 0xff
            && self.0[3] == 0xff
            && self.0[4] == 0xff
            && self.0[5] == 0xff
    }

    pub const fn is_zero(self) -> bool {
        self.0[0] == 0
            && self.0[1] == 0
            && self.0[2] == 0
            && self.0[3] == 0
            && self.0[4] == 0
            && self.0[5] == 0
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl FromStr for MacAddr {
    type Err = Wifit3Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// USB vendor/product pair, displayed in lowercase 4-digit hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UsbId {
    pub vid: u16,
    pub pid: u16,
}

impl UsbId {
    pub const fn new(vid: u16, pid: u16) -> Self {
        Self { vid, pid }
    }
}

impl fmt::Display for UsbId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04x}:{:04x}", self.vid, self.pid)
    }
}

impl FromStr for UsbId {
    type Err = Wifit3Error;

    fn from_str(s: &str) -> Result<Self> {
        let (vid, pid) = s
            .split_once(':')
            .ok_or_else(|| Wifit3Error::InvalidUsbId(s.to_string()))?;
        let parse = |part: &str| -> Result<u16> {
            let trimmed = part.trim().trim_start_matches("0x").trim_start_matches("0X");
            u16::from_str_radix(trimmed, 16).map_err(|_| Wifit3Error::InvalidUsbId(s.to_string()))
        };
        Ok(Self { vid: parse(vid)?, pid: parse(pid)? })
    }
}

/// 802.11 SSID as a length-prefixed byte sequence (0..=32 octets).
///
/// SSIDs are bytes, not text: hidden networks have a zero-length SSID and non-UTF-8
/// octets are legal on air, so no lossy UTF-8 conversion happens on construction.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Ssid {
    bytes: [u8; 32],
    len: u8,
}

impl Ssid {
    pub fn new(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 32 {
            return Err(Wifit3Error::InvalidSsid(format!(
                "SSID is {} bytes; 802.11 allows at most 32",
                bytes.len()
            )));
        }
        let mut buf = [0u8; 32];
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(Self { bytes: buf, len: bytes.len() as u8 })
    }

    pub const fn empty() -> Self {
        Self { bytes: [0u8; 32], len: 0 }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn to_lossy_string(&self) -> String {
        String::from_utf8_lossy(self.as_bytes()).into_owned()
    }
}

impl fmt::Display for Ssid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_lossy_string())
    }
}

impl fmt::Debug for Ssid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex: String = self.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        f.debug_struct("Ssid").field("len", &self.len).field("hex", &hex).finish()
    }
}
