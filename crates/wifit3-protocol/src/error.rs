//! Typed errors for protocol frame builders and parsers.

use std::fmt;

use wifit3_crypto::AesError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    InvalidMac(String),
    OperatingClassUnmapped(i32),
    KeystreamTooShort { need: usize, have: usize },
    InvalidArpFields,
    BodyTooShortToChop,
    CrcSolveFailed,
    NonceLength(usize),
    MicLength(usize),
    BeaconTooShortToRewrite(usize),
    FrameTooShortToParse(usize),
    BssidLength(usize),
    UnsupportedKeyDescriptorVersion(u8),
    SaeElementTooWide { width: usize, got: usize },
    SaeTokenTooLong(usize),
    RandomUnavailable,
    Aes(AesError),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMac(input) => write!(f, "invalid MAC address: {input}"),
            Self::OperatingClassUnmapped(channel) => {
                write!(f, "no operating class mapping for channel {channel}")
            }
            Self::KeystreamTooShort { need, have } => {
                write!(f, "keystream too short: need {need} bytes, have {have}")
            }
            Self::InvalidArpFields => f.write_str("sender_mac must be 6 bytes, IPs 4 bytes each"),
            Self::BodyTooShortToChop => f.write_str("body too short to chop"),
            Self::CrcSolveFailed => f.write_str("CRC correction solve failed"),
            Self::NonceLength(len) => write!(f, "nonce must be 32 bytes, got {len}"),
            Self::MicLength(len) => write!(f, "mic must be 16 bytes, got {len}"),
            Self::BeaconTooShortToRewrite(len) => {
                write!(f, "beacon too short to rewrite: {len} bytes")
            }
            Self::FrameTooShortToParse(len) => write!(f, "frame too short to parse: {len} bytes"),
            Self::BssidLength(len) => write!(f, "bssid must be 6 bytes, got {len}"),
            Self::UnsupportedKeyDescriptorVersion(version) => {
                write!(f, "unsupported key descriptor version {version}")
            }
            Self::SaeElementTooWide { width, got } => {
                write!(f, "SAE element must fit {width} bytes, got {got}")
            }
            Self::SaeTokenTooLong(len) => {
                write!(f, "SAE anti-clogging token too long: {len} bytes")
            }
            Self::RandomUnavailable => f.write_str("OS random source unavailable"),
            Self::Aes(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<AesError> for ProtocolError {
    fn from(value: AesError) -> Self {
        Self::Aes(value)
    }
}

/// Convenience alias used across the protocol crate.
pub type Result<T> = std::result::Result<T, ProtocolError>;
