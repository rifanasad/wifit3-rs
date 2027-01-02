//! HE capability flag classes (element-255 sub-ids 35 and 36).
//!
//! Mirrors `scripts/id/frame.py` HeMacCap / HePhyCap / HeOpParams / HeBssColor.

use super::caps::Caps;
use super::flags::FlagBits;

pub const HE_MAC_TABLE: &[(&str, u128)] = &[
    ("HTC_HE", 1 << 0),
    ("TWT_REQUESTER", 1 << 1),
    ("TWT_RESPONDER", 1 << 2),
    ("ALL_ACK", 1 << 17),
    ("TRS", 1 << 18),
    ("BSR", 1 << 19),
    ("BCAST_TWT", 1 << 20),
    ("THIRTYTWO_BIT_BA_BITMAP", 1 << 21),
    ("MU_CASCADING", 1 << 22),
    ("ACK_EN", 1 << 23),
    ("RESERVED_24", 1 << 24),
    ("OMI_CONTROL", 1 << 25),
    ("OFDMA_RA", 1 << 26),
    ("AMSDU_FRAG", 1 << 29),
    ("FLEX_TWT_SCHED", 1 << 30),
    ("RX_CTRL_FRAME_TO_MULTIBSS", 1 << 31),
    ("BSRP_BQRP_A_MPDU_AGG", 1 << 32),
    ("QTP", 1 << 33),
    ("BQR", 1 << 34),
    ("PSR_RESP", 1 << 35),
    ("NDP_FB_REP", 1 << 36),
    ("OPS", 1 << 37),
    ("AMSDU_IN_AMPDU", 1 << 38),
    ("SUBCHAN_SELECTIVE_TRANSMISSION", 1 << 42),
    ("UL_2X996_TONE_RU", 1 << 43),
    ("OM_CTRL_UL_MU_DATA_DIS_RX", 1 << 44),
    ("HE_DYNAMIC_SM_PS", 1 << 45),
    ("PUNCTURED_SOUNDING", 1 << 46),
    ("HT_VHT_TRIGGER_FRAME_RX", 1 << 47),
];

pub const HE_PHY_TABLE: &[(&str, u128)] = &[
    ("RESERVED_0", 1 << 0),
    ("DEVICE_CLASS", 1 << 12),
    ("LDPC_CODING_IN_PAYLOAD", 1 << 13),
    ("HE_SU_PPDU_1X_LTF_08US_GI", 1 << 14),
    ("NDP_4X_LTF_AND_3_2US", 1 << 17),
    ("STBC_TX_UNDER_80MHZ", 1 << 18),
    ("STBC_RX_UNDER_80MHZ", 1 << 19),
    ("DOPPLER_TX", 1 << 20),
    ("DOPPLER_RX", 1 << 21),
    ("UL_MU_FULL_MU_MIMO", 1 << 22),
    ("UL_MU_PARTIAL_MU_MIMO", 1 << 23),
    ("RX_PARTIAL_BW_SU_IN_20MHZ_MU", 1 << 30),
    ("SU_BEAMFORMER", 1 << 31),
    ("SU_BEAMFORMEE", 1 << 32),
    ("MU_BEAMFORMER", 1 << 33),
    ("NG16_SU_FEEDBACK", 1 << 46),
    ("NG16_MU_FEEDBACK", 1 << 47),
    ("CODEBOOK_SIZE_42_SU", 1 << 48),
    ("CODEBOOK_SIZE_75_MU", 1 << 49),
    ("TRIG_SU_BEAMFORMING_FB", 1 << 50),
    ("TRIG_MU_BEAMFORMING_PARTIAL_BW_FB", 1 << 51),
    ("TRIG_CQI_FB", 1 << 52),
    ("PARTIAL_BW_EXT_RANGE", 1 << 53),
    ("PARTIAL_BANDWIDTH_DL_MUMIMO", 1 << 54),
    ("PPE_THRESHOLD_PRESENT", 1 << 55),
    ("PSR_BASED_SR", 1 << 56),
    ("POWER_BOOST_FACTOR_SUPP", 1 << 57),
    ("HE_SU_MU_PPDU_4X_LTF_08US_GI", 1 << 58),
    ("STBC_TX_ABOVE_80MHZ", 1 << 62),
    ("STBC_RX_ABOVE_80MHZ", 1 << 63),
    ("HE_ER_SU_PPDU_4X_LTF_08US_GI", 1 << 64),
    ("PPDU_20MHZ_IN_40MHZ_2G", 1 << 65),
    ("PPDU_20MHZ_IN_160MHZ", 1 << 66),
    ("PPDU_80MHZ_IN_160MHZ", 1 << 67),
    ("HE_ER_SU_1X_LTF_08US_GI", 1 << 68),
    ("MIDAMBLE_RX_TX_2X_AND_1X_LTF", 1 << 69),
    ("LONGER_THAN_16_SIGB_OFDM_SYM", 1 << 72),
    ("NON_TRIGGERED_CQI_FEEDBACK", 1 << 73),
    ("TX_1024_QAM_LESS_THAN_242_TONE_RU", 1 << 74),
    ("RX_1024_QAM_LESS_THAN_242_TONE_RU", 1 << 75),
    ("RX_FULL_BW_SU_MU_COMP_SIGB", 1 << 76),
    ("RX_FULL_BW_SU_MU_NON_COMP_SIGB", 1 << 77),
    ("HE_MU_M1RU_MAX_LTF", 1 << 80),
];

pub const HE_OP_TABLE: &[(&str, u128)] = &[
    ("TWT_REQUIRED", 1 << 3),
    ("VHT_OPER_INFO_PRESENT", 1 << 14),
    ("CO_HOSTED_BSS", 1 << 15),
    ("ER_SU_DISABLE", 1 << 16),
    ("SIX_GHZ_OP_INFO_PRESENT", 1 << 17),
];

pub const HE_COLOR_TABLE: &[(&str, u128)] =
    &[("PARTIAL_BSS_COLOR", 1 << 6), ("BSS_COLOR_DISABLED", 1 << 7)];

/// HE MAC Capabilities single bits (ExtIE 35, first 6 bytes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeMacCaps(pub Caps);

impl HeMacCaps {
    pub const HTC_HE: u128 = 1 << 0;
    pub const TWT_RESPONDER: u128 = 1 << 2;
    pub const BSR: u128 = 1 << 19;
    pub const BCAST_TWT: u128 = 1 << 20;
    pub const OMI_CONTROL: u128 = 1 << 25;
    pub const OM_CTRL_UL_MU_DATA_DIS_RX: u128 = 1 << 44;

    pub fn decode(word: &[u8], mask: &[u8]) -> Self {
        HeMacCaps(Caps::new(FlagBits::from_le(word).and_not(mask), HE_MAC_TABLE))
    }
    pub fn from_u128(word: u128) -> Self {
        HeMacCaps(Caps::from_u128(word, HE_MAC_TABLE))
    }
    pub fn render(&self) -> String {
        self.0.render()
    }
    pub fn contains(&self, mask: u128) -> bool {
        self.0.contains(mask)
    }
}

impl std::ops::BitOr for HeMacCaps {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        HeMacCaps(self.0 | rhs.0)
    }
}

/// HE PHY Capabilities single bits (ExtIE 35, bytes 6..17).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HePhyCaps(pub Caps);

impl HePhyCaps {
    pub const SU_BEAMFORMER: u128 = 1 << 31;
    pub const PPE_THRESHOLD_PRESENT: u128 = 1 << 55;

    pub fn decode(word: &[u8], mask: &[u8]) -> Self {
        HePhyCaps(Caps::new(FlagBits::from_le(word).and_not(mask), HE_PHY_TABLE))
    }
    pub fn from_u128(word: u128) -> Self {
        HePhyCaps(Caps::from_u128(word, HE_PHY_TABLE))
    }
    pub fn render(&self) -> String {
        self.0.render()
    }
    pub fn contains(&self, mask: u128) -> bool {
        self.0.contains(mask)
    }
}

impl std::ops::BitOr for HePhyCaps {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        HePhyCaps(self.0 | rhs.0)
    }
}

/// HE Operation Parameters single bits (ExtIE 36, first 3 bytes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeOpCaps(pub Caps);

impl HeOpCaps {
    pub fn decode(word: &[u8], mask: &[u8]) -> Self {
        HeOpCaps(Caps::new(FlagBits::from_le(word).and_not(mask), HE_OP_TABLE))
    }
    pub fn from_u128(word: u128) -> Self {
        HeOpCaps(Caps::from_u128(word, HE_OP_TABLE))
    }
    pub fn render(&self) -> String {
        self.0.render()
    }
    pub fn contains(&self, mask: u128) -> bool {
        self.0.contains(mask)
    }
    pub fn empty() -> Self {
        HeOpCaps(Caps::from_u128(0, HE_OP_TABLE))
    }
}

impl std::ops::BitOr for HeOpCaps {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        HeOpCaps(self.0 | rhs.0)
    }
}

/// HE BSS Color flag bits (ExtIE 36, the byte after the parameters word).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeColorCaps(pub Caps);

impl HeColorCaps {
    pub fn decode(word: &[u8], mask: &[u8]) -> Self {
        HeColorCaps(Caps::new(FlagBits::from_le(word).and_not(mask), HE_COLOR_TABLE))
    }
    pub fn from_u128(word: u128) -> Self {
        HeColorCaps(Caps::from_u128(word, HE_COLOR_TABLE))
    }
    pub fn render(&self) -> String {
        self.0.render()
    }
    pub fn contains(&self, mask: u128) -> bool {
        self.0.contains(mask)
    }
    pub fn empty() -> Self {
        HeColorCaps(Caps::from_u128(0, HE_COLOR_TABLE))
    }
}

impl std::ops::BitOr for HeColorCaps {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        HeColorCaps(self.0 | rhs.0)
    }
}
