//! Capability flag classes for the single-bit fields.
//!
//! Mirrors `scripts/id/frame.py`: plain Flag(boundary=KEEP) classes so members of
//! different classes never compare equal and unnamed bits stay in the word.

use super::flags::{FlagBits, fmt_flag};

/// One flag class: named single bits plus a keep-unknown-bits word.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caps {
    bits: FlagBits,
    table: &'static [(&'static str, u128)],
}

impl Caps {
    pub fn new(bits: FlagBits, table: &'static [(&'static str, u128)]) -> Self {
        Caps { bits, table }
    }

    pub fn from_u128(word: u128, table: &'static [(&'static str, u128)]) -> Self {
        Caps { bits: FlagBits::from_u128(word), table }
    }

    pub fn bits(&self) -> &FlagBits {
        &self.bits
    }

    pub fn is_empty(&self) -> bool {
        self.bits.is_empty()
    }

    pub fn contains(&self, mask: u128) -> bool {
        let bit = 127 - mask.leading_zeros();
        self.bits.has_bit(bit)
    }

    pub fn set(&mut self, mask: u128) {
        let bit = 127 - mask.leading_zeros();
        let mut b = self.bits.clone();
        b.set_bit(bit);
        self.bits = b;
    }

    pub fn render(&self) -> String {
        fmt_flag(self.table, &self.bits)
    }
}

impl std::ops::BitOr for Caps {
    type Output = Self;
    fn bitor(mut self, rhs: Self) -> Self {
        let n = self.bits.bytes().len().max(rhs.bits.bytes().len());
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let a = self.bits.bytes().get(i).copied().unwrap_or(0);
            let b = rhs.bits.bytes().get(i).copied().unwrap_or(0);
            out.push(a | b);
        }
        self.bits = FlagBits::from_le(&out);
        self
    }
}

pub const HT_CAP_TABLE: &[(&str, u128)] = &[
    ("LDPC", 0x0001),
    ("CH_WIDTH_40", 0x0002),
    ("GREENFIELD", 0x0010),
    ("SGI_20", 0x0020),
    ("SGI_40", 0x0040),
    ("TX_STBC", 0x0080),
    ("DELAYED_BA", 0x0400),
    ("MAX_AMSDU", 0x0800),
    ("DSSS_CCK_40", 0x1000),
    ("RESERVED_13", 0x2000),
    ("FORTY_INTOLERANT", 0x4000),
    ("LSIG_TXOP_PROT", 0x8000),
];

pub const VHT_CAP_TABLE: &[(&str, u128)] = &[
    ("RXLDPC", 0x00000010),
    ("SGI_80", 0x00000020),
    ("SGI_160", 0x00000040),
    ("TX_STBC", 0x00000080),
    ("SU_BEAMFORMER", 0x00000800),
    ("SU_BEAMFORMEE", 0x00001000),
    ("MU_BEAMFORMER", 0x00080000),
    ("MU_BEAMFORMEE", 0x00100000),
    ("TXOP_PS", 0x00200000),
    ("HTC_VHT", 0x00400000),
    ("RX_ANTENNA_PATTERN", 0x10000000),
    ("TX_ANTENNA_PATTERN", 0x20000000),
];

pub const EXT_CAP_TABLE: &[(&str, u128)] = &[
    ("TWENTY_FORTY_BSS_COEX", 1 << 0),
    ("RESERVED_1", 1 << 1),
    ("EXT_CHANNEL_SWITCH", 1 << 2),
    ("RESERVED_3", 1 << 3),
    ("PSMP", 1 << 4),
    ("RESERVED_5", 1 << 5),
    ("S_PSMP", 1 << 6),
    ("EVENT", 1 << 7),
    ("DIAGNOSTICS", 1 << 8),
    ("MULTICAST_DIAGNOSTICS", 1 << 9),
    ("LOCATION_TRACKING", 1 << 10),
    ("FMS", 1 << 11),
    ("PROXY_ARP", 1 << 12),
    ("COLLOCATED_INTERFERENCE", 1 << 13),
    ("CIVIC_LOCATION", 1 << 14),
    ("GEOSPATIAL_LOCATION", 1 << 15),
    ("TFS", 1 << 16),
    ("WNM_SLEEP_MODE", 1 << 17),
    ("TIM_BROADCAST", 1 << 18),
    ("BSS_TRANSITION", 1 << 19),
    ("QOS_TRAFFIC_CAP", 1 << 20),
    ("AC_STATION_COUNT", 1 << 21),
    ("MULTIPLE_BSSID", 1 << 22),
    ("TIMING_MEASUREMENT", 1 << 23),
    ("CHANNEL_USAGE", 1 << 24),
    ("SSID_LIST", 1 << 25),
    ("DMS", 1 << 26),
    ("UTC_TSF_OFFSET", 1 << 27),
    ("TDLS_PEER_UAPSD_BUFFER_STA", 1 << 28),
    ("TDLS_PEER_PSM", 1 << 29),
    ("TDLS_CHANNEL_SWITCHING", 1 << 30),
    ("INTERWORKING", 1 << 31),
    ("QOS_MAP", 1 << 32),
    ("EBR", 1 << 33),
    ("SSPN_INTERFACE", 1 << 34),
    ("RESERVED_35", 1 << 35),
    ("MSGCF", 1 << 36),
    ("TDLS", 1 << 37),
    ("TDLS_PROHIBITED", 1 << 38),
    ("TDLS_CH_SW_PROHIBITED", 1 << 39),
    ("REJECT_UNADMITTED_FRAME", 1 << 40),
    ("IDENTIFIER_LOCATION", 1 << 44),
    ("UAPSD_COEXISTENCE", 1 << 45),
    ("WNM_NOTIFICATION", 1 << 46),
    ("QAB", 1 << 47),
    ("UTF8_SSID", 1 << 48),
    ("QMF_ACTIVATED", 1 << 49),
    ("QMF_RECONFIG_ACTIVATED", 1 << 50),
    ("ROBUST_AV_STREAMING", 1 << 51),
    ("ADVANCED_GCR", 1 << 52),
    ("MESH_GCR", 1 << 53),
    ("SCS", 1 << 54),
    ("QLOAD_REPORT", 1 << 55),
    ("ALTERNATE_EDCA", 1 << 56),
    ("UNPROTECTED_TXOP_NEG", 1 << 57),
    ("PROTECTED_TXOP_NEG", 1 << 58),
    ("RESERVED_59", 1 << 59),
    ("PROTECTED_QLOAD_REPORT", 1 << 60),
    ("TDLS_WIDER_BANDWIDTH", 1 << 61),
    ("OP_MODE_NOTIF", 1 << 62),
    ("CHANNEL_SCHEDULE_MGMT", 1 << 65),
    ("GEODB_INBAND_ENABLING", 1 << 66),
    ("NETWORK_CHANNEL_CONTROL", 1 << 67),
    ("WHITE_SPACE_MAP", 1 << 68),
    ("CHANNEL_AVAIL_QUERY", 1 << 69),
    ("FTM_RESPONDER", 1 << 70),
    ("FTM_INITIATOR", 1 << 71),
    ("FILS_CAPABILITY", 1 << 72),
    ("EXT_SPECTRUM_MGMT", 1 << 73),
    ("FUTURE_CHANNEL_GUIDANCE", 1 << 74),
    ("RESERVED_75", 1 << 75),
    ("RESERVED_76", 1 << 76),
    ("TWT_REQUESTER", 1 << 77),
    ("TWT_RESPONDER", 1 << 78),
    ("OBSS_NARROW_BW_RU_TOLERANCE", 1 << 79),
];
