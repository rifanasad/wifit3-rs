//! Typed errors for the pcapng peeker.

use std::io;

/// Error returned by the pcapng reader. Every variant carries enough context
/// to report the offending block or frame without panicking.
#[derive(Debug)]
pub enum PeekError {
    /// The underlying stream failed.
    Io(io::Error),
    /// The input does not start with a pcapng Section Header Block.
    NotPcapng { first_block: [u8; 4] },
    /// A block declares a total length below its own 12-byte header or above
    /// [`super::MAX_BLOCK_LEN`].
    MalformedBlock { offset: u64, declared_len: u32 },
    /// A block's declared length runs past the end of the input.
    TruncatedBlock { offset: u64, needed: usize },
    /// An EPB declares more captured bytes than the block holds, or fewer
    /// than [`super::FRAME_LINE_BYTES`]; the baseline would index out of bounds and
    /// abort.
    TruncatedPacketData { frame: usize, cap_len: u32, available: usize },
}

impl std::fmt::Display for PeekError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeekError::Io(err) => write!(f, "I/O error: {err}"),
            PeekError::NotPcapng { first_block } => write!(
                f,
                "not a pcapng capture: first block is {:02x}{:02x}{:02x}{:02x}",
                first_block[0], first_block[1], first_block[2], first_block[3]
            ),
            PeekError::MalformedBlock { offset, declared_len } => {
                write!(f, "block at byte {offset} declares an implausible length of {declared_len}")
            }
            PeekError::TruncatedBlock { offset, needed } => {
                write!(f, "truncated pcapng block at byte {offset}: expected {needed} more bytes")
            }
            PeekError::TruncatedPacketData { frame, cap_len, available } => write!(
                f,
                "frame {frame} declares {cap_len} captured bytes but the block holds {available}"
            ),
        }
    }
}

impl std::error::Error for PeekError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PeekError::Io(err) => Some(err),
            _ => None,
        }
    }
}
