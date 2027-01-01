//! Fingerprint vocabularies: id+label enums whose members are the keep/drop allowlist.
//!
//! Mirrors `scripts/id/frame.py`: a member carries the numeric id and a display
//! label; members of different vocabularies are distinct types so they can never
//! compare equal. `.of(id)` is the allowlist membership test.

/// Base trait shared by the id+label vocabularies.
pub trait Labeled: Sized {
    /// The numeric element/suite id.
    fn id(self) -> u16;
    /// The display label used by the renderer.
    fn label(self) -> &'static str;
    /// The member with this id, or `None` when absent (drop).
    fn of(id: u16) -> Option<Self>;
}

/// 802.11 element ids we keep. Absent id -> dropped by the parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IE {
    Ssid,
    SuppRates,
    HtCaps,
    Rsn,
    ExtSuppRates,
    ExtCaps,
    VhtCaps,
    Vendor,
}

impl Labeled for IE {
    fn id(self) -> u16 {
        match self {
            IE::Ssid => 0,
            IE::SuppRates => 1,
            IE::HtCaps => 45,
            IE::Rsn => 48,
            IE::ExtSuppRates => 50,
            IE::ExtCaps => 127,
            IE::VhtCaps => 191,
            IE::Vendor => 221,
        }
    }
    fn label(self) -> &'static str {
        match self {
            IE::Ssid => "SSID",
            IE::SuppRates => "SuppRates",
            IE::HtCaps => "HTCaps",
            IE::Rsn => "RSN",
            IE::ExtSuppRates => "ExtSuppRates",
            IE::ExtCaps => "ExtCaps",
            IE::VhtCaps => "VHTCaps",
            IE::Vendor => "Vendor",
        }
    }
    fn of(id: u16) -> Option<Self> {
        Some(match id {
            0 => IE::Ssid,
            1 => IE::SuppRates,
            45 => IE::HtCaps,
            48 => IE::Rsn,
            50 => IE::ExtSuppRates,
            127 => IE::ExtCaps,
            191 => IE::VhtCaps,
            221 => IE::Vendor,
            _ => return None,
        })
    }
}

/// Element ID Extension (element 255) sub-ids we keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtIE {
    HeCaps,
    HeOp,
}

impl Labeled for ExtIE {
    fn id(self) -> u16 {
        match self {
            ExtIE::HeCaps => 35,
            ExtIE::HeOp => 36,
        }
    }
    fn label(self) -> &'static str {
        match self {
            ExtIE::HeCaps => "HECaps",
            ExtIE::HeOp => "HEOp",
        }
    }
    fn of(id: u16) -> Option<Self> {
        Some(match id {
            35 => ExtIE::HeCaps,
            36 => ExtIE::HeOp,
            _ => return None,
        })
    }
}

/// Rsn cipher suite types (standard OUI 00-0f-ac).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cipher {
    UseGroup,
    Wep40,
    Tkip,
    Ccmp,
    Wep104,
    Gcmp128,
    Gcmp256,
    Ccmp256,
}

impl Labeled for Cipher {
    fn id(self) -> u16 {
        match self {
            Cipher::UseGroup => 0,
            Cipher::Wep40 => 1,
            Cipher::Tkip => 2,
            Cipher::Ccmp => 4,
            Cipher::Wep104 => 5,
            Cipher::Gcmp128 => 8,
            Cipher::Gcmp256 => 9,
            Cipher::Ccmp256 => 10,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Cipher::UseGroup => "UseGroup",
            Cipher::Wep40 => "WEP40",
            Cipher::Tkip => "TKIP",
            Cipher::Ccmp => "CCMP",
            Cipher::Wep104 => "WEP104",
            Cipher::Gcmp128 => "GCMP128",
            Cipher::Gcmp256 => "GCMP256",
            Cipher::Ccmp256 => "CCMP256",
        }
    }
    fn of(id: u16) -> Option<Self> {
        Some(match id {
            0 => Cipher::UseGroup,
            1 => Cipher::Wep40,
            2 => Cipher::Tkip,
            4 => Cipher::Ccmp,
            5 => Cipher::Wep104,
            8 => Cipher::Gcmp128,
            9 => Cipher::Gcmp256,
            10 => Cipher::Ccmp256,
            _ => return None,
        })
    }
}

/// Rsn authentication and key-management suite types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Akm {
    Dot1x,
    Psk,
    FtDot1x,
    FtPsk,
    Dot1xSha256,
    PskSha256,
    Sae,
    FtSae,
    Owe,
}

impl Labeled for Akm {
    fn id(self) -> u16 {
        match self {
            Akm::Dot1x => 1,
            Akm::Psk => 2,
            Akm::FtDot1x => 3,
            Akm::FtPsk => 4,
            Akm::Dot1xSha256 => 5,
            Akm::PskSha256 => 6,
            Akm::Sae => 8,
            Akm::FtSae => 9,
            Akm::Owe => 18,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Akm::Dot1x => "802.1X",
            Akm::Psk => "PSK",
            Akm::FtDot1x => "FT-802.1X",
            Akm::FtPsk => "FT-PSK",
            Akm::Dot1xSha256 => "802.1X-SHA256",
            Akm::PskSha256 => "PSK-SHA256",
            Akm::Sae => "SAE",
            Akm::FtSae => "FT-SAE",
            Akm::Owe => "OWE",
        }
    }
    fn of(id: u16) -> Option<Self> {
        Some(match id {
            1 => Akm::Dot1x,
            2 => Akm::Psk,
            3 => Akm::FtDot1x,
            4 => Akm::FtPsk,
            5 => Akm::Dot1xSha256,
            6 => Akm::PskSha256,
            8 => Akm::Sae,
            9 => Akm::FtSae,
            18 => Akm::Owe,
            _ => return None,
        })
    }
}

/// A cipher/AKM suite value: the labeled member, or the raw type int under the
/// suite OUI (any other OUI stays raw bytes in `Value::Bytes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Suite {
    Cipher(Cipher),
    Akm(Akm),
    Int(u8),
}
