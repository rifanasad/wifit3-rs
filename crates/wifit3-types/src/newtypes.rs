//! Checked domain newtypes required by the porting plan (§22.4).

use std::fmt;
use std::str::FromStr;

use crate::error::{Result, Wifit3Error};
use crate::ids::MacAddr;
use crate::text::displayable_ssid;

/// A validated IEEE 802 MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct MacAddress(MacAddr);

impl MacAddress {
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(MacAddr::new(bytes))
    }

    pub const fn bytes(self) -> [u8; 6] {
        self.0.bytes()
    }

    pub const fn octets(&self) -> &[u8; 6] {
        self.0.octets()
    }

    pub const fn is_multicast(self) -> bool {
        self.0.is_multicast()
    }

    pub const fn is_broadcast(self) -> bool {
        self.0.is_broadcast()
    }

    pub fn parse(input: &str) -> Result<Self> {
        Ok(Self(MacAddr::parse(input)?))
    }
}

impl From<MacAddr> for MacAddress {
    fn from(value: MacAddr) -> Self {
        Self(value)
    }
}

impl From<MacAddress> for MacAddr {
    fn from(value: MacAddress) -> Self {
        value.0
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for MacAddress {
    type Err = Wifit3Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// A Basic Service Set Identifier (six octets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Bssid([u8; 6]);

impl Bssid {
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    pub const fn bytes(self) -> [u8; 6] {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    pub fn parse(input: &str) -> Result<Self> {
        Ok(Self(MacAddr::parse(input)?.bytes()))
    }
}

impl fmt::Display for Bssid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        MacAddr::new(self.0).fmt(f)
    }
}

impl FromStr for Bssid {
    type Err = Wifit3Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// An SSID preserved as raw bytes.
///
/// 802.11 caps the element at 32 octets (`is_wire_len`), but the newtype itself
/// never transforms or rejects bytes: hidden (empty/NUL) and non-UTF-8 names
/// must survive a round trip for hashlines and transmitted frames.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct SsidBytes(Vec<u8>);

impl SsidBytes {
    pub fn new(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub const fn empty() -> Self {
        Self(Vec::new())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn is_wire_len(&self) -> bool {
        self.0.len() <= 32
    }

    /// Best-effort display string; raw bytes are never discarded.
    pub fn displayable(&self) -> String {
        displayable_ssid(self.as_bytes())
    }
}

impl fmt::Debug for SsidBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex: String = self.0.iter().map(|b| format!("{b:02x}")).collect();
        f.debug_struct("SsidBytes").field("len", &self.0.len()).field("hex", &hex).finish()
    }
}

impl fmt::Display for SsidBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.displayable())
    }
}

impl From<&[u8]> for SsidBytes {
    fn from(value: &[u8]) -> Self {
        Self::new(value)
    }
}

impl From<Vec<u8>> for SsidBytes {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

/// Wi-Fi channel number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Channel(u8);

impl Channel {
    pub const fn new(value: u8) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

impl From<u8> for Channel {
    fn from(value: u8) -> Self {
        Self(value)
    }
}

impl From<Channel> for u8 {
    fn from(value: Channel) -> Self {
        value.0
    }
}

/// Frequency in megahertz.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct FrequencyMhz(u32);

impl FrequencyMhz {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

/// USB vendor identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct UsbVid(u16);

impl UsbVid {
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u16 {
        self.0
    }
}

/// USB product identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct UsbPid(u16);

impl UsbPid {
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Epoch timestamp in seconds (or microseconds where documented by the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Timestamp(u64);

impl Timestamp {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    pub const fn is_unset(self) -> bool {
        self.0 == 0
    }
}

/// Stable identifier for a saved capture artifact.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct CaptureId(String);

impl CaptureId {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CaptureId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newtypes_preserve_wire_values() {
        let mac = MacAddress::parse("AA:BB:CC:DD:EE:FF").expect("mac");
        assert_eq!(mac.to_string(), "aa:bb:cc:dd:ee:ff");
        assert_eq!(mac.bytes(), [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        let bssid = Bssid::parse("00:11:22:33:44:55").expect("bssid");
        assert_eq!(bssid.bytes(), [0, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let ssid = SsidBytes::new(&[0xff, 0x00, b'a']);
        assert_eq!(ssid.as_bytes(), &[0xff, 0x00, b'a']);
        assert_eq!(ssid.len(), 3);
        assert!(ssid.is_wire_len());
        assert!(!SsidBytes::new(&[b'x'; 33]).is_wire_len());
        assert_eq!(Channel::new(6).get(), 6);
        assert_eq!(FrequencyMhz::new(2437).get(), 2437);
        assert_eq!(UsbVid::new(0x0bda).get(), 0x0bda);
        assert_eq!(UsbPid::new(0x8812).get(), 0x8812);
        assert!(Timestamp::new(0).is_unset());
        assert_eq!(CaptureId::new("cap-1").as_str(), "cap-1");
    }
}
