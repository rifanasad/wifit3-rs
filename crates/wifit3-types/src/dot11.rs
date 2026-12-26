//! Shared 802.11 value types used by both the protocol and domain-model crates.

/// PMF posture derived from the RSN capability bits MFPC/MFPR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PmfPosture {
    Disabled,
    Optional,
    Required,
    Invalid,
}

impl PmfPosture {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Optional => "optional",
            Self::Required => "required",
            Self::Invalid => "invalid",
        }
    }

    pub const fn from_bits(capable: bool, required: bool) -> Self {
        if required {
            if capable { Self::Required } else { Self::Invalid }
        } else if capable {
            Self::Optional
        } else {
            Self::Disabled
        }
    }
}

/// PWE derivation advertised by an SAE AP (hostapd `sae_pwe` numbering).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SaePwe {
    #[default]
    HuntAndPeckOnly,
    HashToElementOnly,
    Both,
}

impl SaePwe {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::HuntAndPeckOnly),
            1 => Some(Self::HashToElementOnly),
            2 => Some(Self::Both),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        match self {
            Self::HuntAndPeckOnly => 0,
            Self::HashToElementOnly => 1,
            Self::Both => 2,
        }
    }
}

/// CSA (tag 37) or ECSA (tag 60) channel switch announcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelSwitchAnnouncement {
    pub new_channel: u8,
    pub count: u8,
}

/// SAE Commit status code (how the sender derived the PWE and SAE-PK state).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
pub enum SaeCommitStatus {
    HuntAndPeck = 0,
    HashToElement = 126,
    HashToElementPublicKey = 127,
}

impl SaeCommitStatus {
    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            0 => Some(Self::HuntAndPeck),
            126 => Some(Self::HashToElement),
            127 => Some(Self::HashToElementPublicKey),
            _ => None,
        }
    }

    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

/// SAE elliptic-curve groups by IANA Diffie-Hellman group number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
pub enum SaeGroup {
    P256 = 19,
    P384 = 20,
    P521 = 21,
    P192 = 25,
    P224 = 26,
    BrainpoolP256r1 = 28,
    BrainpoolP384r1 = 29,
    BrainpoolP512r1 = 30,
}

impl SaeGroup {
    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            19 => Some(Self::P256),
            20 => Some(Self::P384),
            21 => Some(Self::P521),
            25 => Some(Self::P192),
            26 => Some(Self::P224),
            28 => Some(Self::BrainpoolP256r1),
            29 => Some(Self::BrainpoolP384r1),
            30 => Some(Self::BrainpoolP512r1),
            _ => None,
        }
    }

    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn prime_length(self) -> usize {
        match self {
            Self::P256 | Self::BrainpoolP256r1 => 32,
            Self::P384 | Self::BrainpoolP384r1 => 48,
            Self::P521 => 66,
            Self::P192 => 24,
            Self::P224 => 28,
            Self::BrainpoolP512r1 => 64,
        }
    }
}

/// Parsed SAE Commit fields, preserving the exact fixed-width wire integers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaeCommit {
    pub sender: [u8; 6],
    pub receiver: [u8; 6],
    pub method: SaeCommitStatus,
    pub group: SaeGroup,
    pub scalar: Vec<u8>,
    pub element_x: Vec<u8>,
    pub element_y: Vec<u8>,
    pub password_identifier: Vec<u8>,
}

pub const RSN_OUI: [u8; 3] = [0x00, 0x0f, 0xac];
pub const WPA_OUI: [u8; 3] = [0x00, 0x50, 0xf2];
pub const WFA_OUI: [u8; 3] = [0x50, 0x6f, 0x9a];

pub const AKM_802_1X: u8 = 1;
pub const AKM_PSK: u8 = 2;
pub const AKM_FT_802_1X: u8 = 3;
pub const AKM_FT_PSK: u8 = 4;
pub const AKM_802_1X_SHA256: u8 = 5;
pub const AKM_PSK_SHA256: u8 = 6;
pub const AKM_SAE: u8 = 8;
pub const AKM_FT_SAE: u8 = 9;
pub const AKM_802_1X_SUITE_B: u8 = 11;
pub const AKM_802_1X_SUITE_B_192: u8 = 12;
pub const AKM_FT_802_1X_SUITE_B_192: u8 = 13;
pub const AKM_FILS_SHA256: u8 = 14;
pub const AKM_FILS_SHA384: u8 = 15;
pub const AKM_FT_FILS_SHA256: u8 = 16;
pub const AKM_FT_FILS_SHA384: u8 = 17;
pub const AKM_OWE: u8 = 18;
pub const AKM_FT_PSK_SHA384: u8 = 19;
pub const AKM_PSK_SHA384: u8 = 20;
pub const AKM_FT_802_1X_SHA384: u8 = 22;
pub const AKM_802_1X_SHA384: u8 = 23;
pub const AKM_SAE_EXT_KEY: u8 = 24;
pub const AKM_FT_SAE_EXT_KEY: u8 = 25;

pub const CIPHER_WEP40: u8 = 1;
pub const CIPHER_TKIP: u8 = 2;
pub const CIPHER_CCMP: u8 = 4;
pub const CIPHER_WEP104: u8 = 5;
pub const CIPHER_AES_128_CMAC: u8 = 6;
pub const CIPHER_GCMP: u8 = 8;
pub const CIPHER_GCMP_256: u8 = 9;
pub const CIPHER_CCMP_256: u8 = 10;
pub const CIPHER_BIP_GMAC_256: u8 = 12;

pub const ENTERPRISE_AKM_SUITES: [u8; 12] = [
    AKM_802_1X,
    AKM_FT_802_1X,
    AKM_802_1X_SHA256,
    AKM_802_1X_SUITE_B,
    AKM_802_1X_SUITE_B_192,
    AKM_FT_802_1X_SUITE_B_192,
    AKM_FILS_SHA256,
    AKM_FILS_SHA384,
    AKM_FT_FILS_SHA256,
    AKM_FT_FILS_SHA384,
    AKM_FT_802_1X_SHA384,
    AKM_802_1X_SHA384,
];
pub const SAE_AKM_SUITES: [u8; 4] = [AKM_SAE, AKM_FT_SAE, AKM_SAE_EXT_KEY, AKM_FT_SAE_EXT_KEY];
pub const PSK_AKM_SUITES: [u8; 5] =
    [AKM_PSK, AKM_FT_PSK, AKM_PSK_SHA256, AKM_FT_PSK_SHA384, AKM_PSK_SHA384];

pub fn is_enterprise_akm(suite: u8) -> bool {
    ENTERPRISE_AKM_SUITES.contains(&suite)
}

pub fn is_sae_akm(suite: u8) -> bool {
    SAE_AKM_SUITES.contains(&suite)
}

pub fn is_psk_akm(suite: u8) -> bool {
    PSK_AKM_SUITES.contains(&suite)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_dot11_values_match_rules() {
        assert_eq!(PmfPosture::from_bits(false, false), PmfPosture::Disabled);
        assert_eq!(PmfPosture::from_bits(true, false), PmfPosture::Optional);
        assert_eq!(PmfPosture::from_bits(true, true), PmfPosture::Required);
        assert_eq!(PmfPosture::from_bits(false, true), PmfPosture::Invalid);
        assert_eq!(SaePwe::from_u8(1), Some(SaePwe::HashToElementOnly));
        assert_eq!(SaeGroup::from_u16(19), Some(SaeGroup::P256));
        assert_eq!(SaeGroup::P521.prime_length(), 66);
        assert_eq!(SaeGroup::BrainpoolP512r1.prime_length(), 64);
        assert!(is_sae_akm(AKM_SAE_EXT_KEY));
        assert!(is_enterprise_akm(AKM_802_1X_SUITE_B_192));
        assert!(is_psk_akm(AKM_FT_PSK_SHA384));
        assert!(!is_psk_akm(AKM_SAE));
    }
}
