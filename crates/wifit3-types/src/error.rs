use thiserror::Error;

/// Typed error taxonomy shared by the workspace crates.
#[derive(Debug, Error)]
pub enum Wifit3Error {
    #[error("invalid MAC address: {0}")]
    InvalidMac(String),
    #[error("invalid SSID: {0}")]
    InvalidSsid(String),
    #[error("invalid USB ID: {0}")]
    InvalidUsbId(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    #[error("{0}")]
    Message(String),
}

pub type Result<T> = std::result::Result<T, Wifit3Error>;
