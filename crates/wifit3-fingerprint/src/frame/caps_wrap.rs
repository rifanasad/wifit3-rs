//! Per-class flag wrappers: single-bit members as consts, decode constructors and
//! render through the shared keep-bits word.

use super::caps::{Caps, EXT_CAP_TABLE, HT_CAP_TABLE, VHT_CAP_TABLE};
use super::flags::FlagBits;

/// HT Capabilities Info single bits (IE 45 first word).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HtCaps(pub Caps);

impl HtCaps {
    pub const LDPC: u128 = 0x0001;
    pub const CH_WIDTH_40: u128 = 0x0002;
    pub const GREENFIELD: u128 = 0x0010;
    pub const SGI_20: u128 = 0x0020;
    pub const SGI_40: u128 = 0x0040;
    pub const TX_STBC: u128 = 0x0080;
    pub const DELAYED_BA: u128 = 0x0400;
    pub const MAX_AMSDU: u128 = 0x0800;
    pub const DSSS_CCK_40: u128 = 0x1000;
    pub const RESERVED_13: u128 = 0x2000;
    pub const FORTY_INTOLERANT: u128 = 0x4000;
    pub const LSIG_TXOP_PROT: u128 = 0x8000;

    pub fn decode(word: &[u8], mask: &[u8]) -> Self {
        HtCaps(Caps::new(FlagBits::from_le(word).and_not(mask), HT_CAP_TABLE))
    }
    pub fn from_u128(word: u128) -> Self {
        HtCaps(Caps::from_u128(word, HT_CAP_TABLE))
    }
    pub fn render(&self) -> String {
        self.0.render()
    }
    pub fn contains(&self, mask: u128) -> bool {
        self.0.contains(mask)
    }
    pub fn bits(&self) -> &FlagBits {
        self.0.bits()
    }
}

impl std::ops::BitOr for HtCaps {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        HtCaps(self.0 | rhs.0)
    }
}

/// VHT Capabilities Info single bits (IE 191 first word).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VhtCaps(pub Caps);

impl VhtCaps {
    pub const RXLDPC: u128 = 0x00000010;
    pub const SGI_80: u128 = 0x00000020;
    pub const SGI_160: u128 = 0x00000040;
    pub const TX_STBC: u128 = 0x00000080;
    pub const SU_BEAMFORMER: u128 = 0x00000800;
    pub const SU_BEAMFORMEE: u128 = 0x00001000;
    pub const MU_BEAMFORMER: u128 = 0x00080000;
    pub const MU_BEAMFORMEE: u128 = 0x00100000;
    pub const TXOP_PS: u128 = 0x00200000;
    pub const HTC_VHT: u128 = 0x00400000;
    pub const RX_ANTENNA_PATTERN: u128 = 0x10000000;
    pub const TX_ANTENNA_PATTERN: u128 = 0x20000000;

    pub fn decode(word: &[u8], mask: &[u8]) -> Self {
        VhtCaps(Caps::new(FlagBits::from_le(word).and_not(mask), VHT_CAP_TABLE))
    }
    pub fn from_u128(word: u128) -> Self {
        VhtCaps(Caps::from_u128(word, VHT_CAP_TABLE))
    }
    pub fn render(&self) -> String {
        self.0.render()
    }
    pub fn contains(&self, mask: u128) -> bool {
        self.0.contains(mask)
    }
    pub fn bits(&self) -> &FlagBits {
        self.0.bits()
    }
}

impl std::ops::BitOr for VhtCaps {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        VhtCaps(self.0 | rhs.0)
    }
}

/// Extended Capabilities single bits (IE 127, whole element).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtCaps(pub Caps);

impl ExtCaps {
    pub const BSS_TRANSITION: u128 = 1 << 19;
    pub const INTERWORKING: u128 = 1 << 31;
    pub const RESERVED_35: u128 = 1 << 35;
    pub const TDLS_CHANNEL_SWITCHING: u128 = 1 << 30;

    pub fn decode(word: &[u8], mask: &[u8]) -> Self {
        ExtCaps(Caps::new(FlagBits::from_le(word).and_not(mask), EXT_CAP_TABLE))
    }
    pub fn from_u128(word: u128) -> Self {
        ExtCaps(Caps::from_u128(word, EXT_CAP_TABLE))
    }
    pub fn render(&self) -> String {
        self.0.render()
    }
    pub fn contains(&self, mask: u128) -> bool {
        self.0.contains(mask)
    }
    pub fn bits(&self) -> &FlagBits {
        self.0.bits()
    }
}

impl std::ops::BitOr for ExtCaps {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        ExtCaps(self.0 | rhs.0)
    }
}
