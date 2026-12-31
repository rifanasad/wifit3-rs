//! Port of `scripts/porting/peek_frame.py`: dump selected frames of a pcapng
//! usbmon capture.
//!
//! The baseline walks Enhanced Packet Blocks (EPB) of a single-section pcapng
//! and prints, per targeted frame, the usbmon header fields, the USB setup
//! packet and the payload after byte 64. The offsets below are the baseline's
//! own; they are reproduced verbatim so the output is comparable:
//!
//! ```text
//! data[8]        evt        (printed as the repr of the char)
//! data[9]        xfer
//! data[10]       ep         (two lowercase hex digits)
//! data[11]       dev
//! data[12..14]   bus        (always little-endian, even in a big-endian file)
//! data[40..48]   setup: bmReq, bReq, wVal LE, wIdx LE, wLen LE
//! data[64..]     payload
//! ```
//!
//! Typed differences vs the baseline:
//! * A file that does not start with a Section Header Block, a block whose
//!   declared length is implausible or runs past EOF, and an EPB whose
//!   captured length exceeds the block (or is below the 14 bytes the frame
//!   line reads) are reported as [`PeekError`] instead of aborting the
//!   process the way the baseline's `assert`/indexing would.
//! * Frame numbering counts EPBs with a body of at least 20 bytes only, as
//!   the baseline does; other blocks are skipped without advancing it.
//! * Only single-section captures are supported: the byte order comes from
//!   the first block and is reused, exactly like the baseline, so a second
//!   section in the other byte order would be misparsed there too.
//! * Byte values 0x80..=0xff in the `evt` position render as `\xNN`; the
//!   baseline's `chr()` would emit the Unicode character instead. `evt` is a
//!   status byte in practice and is printable or a control byte.

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::path::Path;

mod error;
mod format;
mod reader;

pub use error::PeekError;
pub use format::format_frame;
use reader::{Endian, PcapngReader, read_up_to};

/// pcapng Section Header Block type.
const SECTION_HEADER_BLOCK: u32 = 0x0A0D0D0A;
/// pcapng Enhanced Packet Block type.
const ENHANCED_PACKET_BLOCK: u32 = 6;
/// pcapng byte-order magic.
const BYTE_ORDER_MAGIC: u32 = 0x1A2B3C4D;
/// EPB fixed header: interface id, timestamp high/low, captured length,
/// original length.
const EPB_FIXED_HEADER: usize = 20;
/// Bytes the baseline reads for the frame line (through `bus`).
pub(super) const FRAME_LINE_BYTES: usize = 14;
/// Offset of the setup packet inside the captured data.
pub(super) const SETUP_OFFSET: usize = 40;
/// Offset of the payload inside the captured data.
pub(super) const PAYLOAD_OFFSET: usize = 64;
/// Largest block length accepted; a corrupt length otherwise allocates
/// gigabytes before being rejected.
pub(super) const MAX_BLOCK_LEN: u32 = 64 * 1024 * 1024;
/// Smallest plausible block length: header plus trailing length.
const MIN_BLOCK_LEN: u32 = 12;

fn plausible_block_len(block_len: u32) -> bool {
    (MIN_BLOCK_LEN..=MAX_BLOCK_LEN).contains(&block_len)
}

/// Result of a peek run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeekReport {
    /// EPB frames seen, i.e. the baseline's frame counter (EPBs with a body
    /// of at least 20 bytes).
    pub frames_seen: usize,
    /// Targeted frames that were actually written to the sink.
    pub frames_dumped: usize,
}

/// Dumps the targeted frames of `data` to `out`, in capture order.
///
/// `targets` are 1-based frame numbers as the baseline numbers them (EPBs
/// with a body of at least 20 bytes); unknown or duplicate targets are
/// ignored. Returns how many EPBs were seen and how many were written.
pub fn peek_bytes<W: Write>(
    data: &[u8],
    targets: &[u64],
    out: &mut W,
) -> Result<PeekReport, PeekError> {
    peek_with(data, targets, out)
}

/// Same as [`peek_bytes`] but reads `path` first; a missing or unreadable
/// file is [`PeekError::Io`].
pub fn peek_file<W: Write>(
    path: &Path,
    targets: &[u64],
    out: &mut W,
) -> Result<PeekReport, PeekError> {
    let file = std::fs::File::open(path).map_err(PeekError::Io)?;
    peek_with(std::io::BufReader::new(file), targets, out)
}

/// Convenience wrapper that returns the dump as a `String`.
pub fn peek_string(data: &[u8], targets: &[u64]) -> Result<String, PeekError> {
    let mut out = String::new();
    peek_with(data, targets, &mut StringSink { out: &mut out })?;
    Ok(out)
}

/// An `io::Write` sink over a `String`, so [`peek_string`] needs no
/// intermediate buffer; the dump is pure ASCII, so the UTF-8 check cannot
/// fail in practice and is reported as a typed error if it ever does.
struct StringSink<'a> {
    out: &'a mut String,
}

impl io::Write for StringSink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let text = std::str::from_utf8(buf)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "peek output was not UTF-8"))?;
        self.out.push_str(text);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn peek_with<R: Read, W: Write>(
    inner: R,
    targets: &[u64],
    out: &mut W,
) -> Result<PeekReport, PeekError> {
    let mut reader = PcapngReader::new(inner);

    let mut magic = [0u8; 4];
    let read = read_up_to(&mut reader.inner, &mut magic).map_err(PeekError::Io)?;
    reader.offset += read as u64;
    if read != 4 || magic != SECTION_HEADER_BLOCK.to_le_bytes() {
        return Err(PeekError::NotPcapng { first_block: magic });
    }

    // The baseline reads the byte-order magic before it unpacks the block
    // length and uses the endianness the magic selects for both.
    let mut head = [0u8; 8];
    let read = read_up_to(&mut reader.inner, &mut head).map_err(PeekError::Io)?;
    reader.offset += read as u64;
    if read < 8 {
        return Err(PeekError::TruncatedBlock {
            offset: reader.offset - read as u64,
            needed: 8 - read,
        });
    }
    let byte_order_magic = u32::from_le_bytes(head[4..8].try_into().expect("head holds 4 bytes"));
    reader.endian = if byte_order_magic == BYTE_ORDER_MAGIC { Endian::Little } else { Endian::Big };
    let block_len = reader.endian.read_u32(head[..4].try_into().expect("head holds 4 bytes"));
    if !plausible_block_len(block_len) {
        return Err(PeekError::MalformedBlock {
            offset: reader.offset - 8,
            declared_len: block_len,
        });
    }
    // Skip the rest of the Section Header Block, its trailing length included.
    reader.skip((block_len - 12) as usize)?;

    let targets: HashSet<u64> = targets.iter().copied().collect();
    let mut frames_seen = 0usize;
    let mut frames_dumped = 0usize;

    while let Some(block_type) = reader.read_u32_opt()? {
        let block_len = reader
            .read_u32_opt()?
            .ok_or(PeekError::TruncatedBlock { offset: reader.offset, needed: 4 })?;
        if !plausible_block_len(block_len) {
            return Err(PeekError::MalformedBlock {
                offset: reader.offset - 8,
                declared_len: block_len,
            });
        }
        // Everything after the header: the body followed by the trailing
        // length word, which the baseline ignores.
        let mut rest = vec![0u8; (block_len - 8) as usize];
        reader.read_full(&mut rest)?;
        let body = &rest[..rest.len() - 4];

        if block_type != ENHANCED_PACKET_BLOCK || body.len() < EPB_FIXED_HEADER {
            continue;
        }
        let cap_len = reader
            .endian
            .read_u32(body[12..16].try_into().expect("EPB fixed header holds 4 bytes"));
        let available = body.len() - EPB_FIXED_HEADER;
        let frame_no = frames_seen + 1;
        if !(FRAME_LINE_BYTES..=available).contains(&(cap_len as usize)) {
            return Err(PeekError::TruncatedPacketData { frame: frame_no, cap_len, available });
        }
        frames_seen = frame_no;
        let data = &body[EPB_FIXED_HEADER..EPB_FIXED_HEADER + cap_len as usize];
        if targets.contains(&(frame_no as u64)) {
            out.write_all(format_frame(frame_no, cap_len as usize, data).as_bytes())
                .map_err(PeekError::Io)?;
            frames_dumped += 1;
        }
    }

    Ok(PeekReport { frames_seen, frames_dumped })
}

#[cfg(test)]
mod tests;
