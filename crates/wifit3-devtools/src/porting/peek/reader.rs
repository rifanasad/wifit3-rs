//! Buffered reader over a pcapng block stream.

use std::io::{self, Read};

use super::PeekError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Endian {
    Little,
    Big,
}

impl Endian {
    pub(super) fn read_u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            Endian::Little => u32::from_le_bytes(bytes),
            Endian::Big => u32::from_be_bytes(bytes),
        }
    }
}

/// Reads until `buf` is full or the stream ends; the returned count is what
/// was read, so callers can tell a clean EOF from a short block.
pub(super) fn read_up_to<R: Read>(inner: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut read = 0;
    while read < buf.len() {
        match inner.read(&mut buf[read..]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(read)
}

pub(super) struct PcapngReader<R: Read> {
    pub(super) inner: R,
    pub(super) endian: Endian,
    pub(super) offset: u64,
}

impl<R: Read> PcapngReader<R> {
    pub(super) fn new(inner: R) -> Self {
        Self { inner, endian: Endian::Little, offset: 0 }
    }

    pub(super) fn read_full(&mut self, buf: &mut [u8]) -> Result<(), PeekError> {
        let read = read_up_to(&mut self.inner, buf).map_err(PeekError::Io)?;
        self.offset += read as u64;
        if read != buf.len() {
            return Err(PeekError::TruncatedBlock {
                offset: self.offset - read as u64,
                needed: buf.len() - read,
            });
        }
        Ok(())
    }

    /// Reads a block header; `Ok(None)` on a clean EOF between blocks.
    pub(super) fn read_u32_opt(&mut self) -> Result<Option<u32>, PeekError> {
        let mut buf = [0u8; 4];
        let read = read_up_to(&mut self.inner, &mut buf).map_err(PeekError::Io)?;
        self.offset += read as u64;
        if read == 0 {
            return Ok(None);
        }
        if read < 4 {
            return Err(PeekError::TruncatedBlock {
                offset: self.offset - read as u64,
                needed: 4 - read,
            });
        }
        Ok(Some(self.endian.read_u32(buf)))
    }

    pub(super) fn skip(&mut self, mut remaining: usize) -> Result<(), PeekError> {
        let mut buf = [0u8; 4096];
        while remaining > 0 {
            let n = remaining.min(buf.len());
            self.read_full(&mut buf[..n])?;
            remaining -= n;
        }
        Ok(())
    }
}
