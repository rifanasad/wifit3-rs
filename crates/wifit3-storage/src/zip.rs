//! Hand-written ZIP reader for capture import (plan §25.4) — no zip/flate crate.
//!
//! Reads the end-of-central-directory record, the central directory and the
//! local file headers of an in-memory archive, and decompresses stored (method
//! 0) and deflate (method 8) entries with a self-contained RFC 1951 inflate.
//! Beyond the baseline's `zipfile` usage this reader enforces the import
//! safety rules: an entry-count cap, a per-entry decompressed-byte cap, CRC
//! verification, and rejection of ZIP64 archives (capture zips are far below
//! the 4 GiB/65535-entry limits ZIP64 exists for).
//!
//! Member names never reach the filesystem as paths — callers use only the
//! basename — but [`crate::capture_import`] additionally skips members with
//! `..` components, absolute paths or the symlink mode bit.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use wifit3_crypto::crc32;

/// Maximum central-directory entries accepted from one archive.
pub const DEFAULT_MAX_ENTRIES: usize = 10_000;
/// Maximum decompressed bytes accepted for one entry.
pub const DEFAULT_MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) const LOCAL_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];
pub(crate) const CENTRAL_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
pub(crate) const END_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];

/// Why an archive could not be parsed or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipError {
    TooSmall,
    MissingEndOfCentralDirectory,
    Unsupported(&'static str),
    CompressionMethod(u16),
    Corrupt(&'static str),
    EntryLimitExceeded,
    EntryTooLarge,
    CrcMismatch,
}

impl fmt::Display for ZipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooSmall => write!(f, "zip file too small"),
            Self::MissingEndOfCentralDirectory => {
                write!(f, "missing end-of-central-directory record")
            }
            Self::Unsupported(reason) => write!(f, "unsupported zip: {reason}"),
            Self::CompressionMethod(method) => write!(f, "unsupported compression method {method}"),
            Self::Corrupt(reason) => write!(f, "corrupt zip: {reason}"),
            Self::EntryLimitExceeded => write!(f, "zip entry count exceeds the import limit"),
            Self::EntryTooLarge => write!(f, "decompressed entry exceeds the import limit"),
            Self::CrcMismatch => write!(f, "CRC mismatch"),
        }
    }
}

impl std::error::Error for ZipError {}

/// One central-directory record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    /// The member name as stored (lossy UTF-8). Never used as a filesystem
    /// path by callers; they take the basename only.
    pub name: String,
    pub is_dir: bool,
    /// The Unix symlink mode bit is set in the external attributes.
    pub is_symlink: bool,
    pub method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    pub dos_date: u16,
    pub dos_time: u16,
    local_offset: u64,
}

impl ZipEntry {
    /// The member's modification time as epoch seconds. The baseline reads
    /// `datetime(*info.date_time).timestamp()` (local time); this port reads
    /// the DOS fields as UTC — on Termux (no timezone database) local time is
    /// UTC, so the values agree there.
    pub fn epoch_seconds(&self) -> i64 {
        dos_to_epoch(self.dos_date, self.dos_time)
    }
}

/// A parsed in-memory ZIP archive; entry data is decompressed on [`Self::read`].
#[derive(Debug, Clone)]
pub struct ZipArchive {
    data: Vec<u8>,
    entries: Vec<ZipEntry>,
    max_entry_bytes: u64,
}

impl ZipArchive {
    /// Parse an archive with the default import limits.
    pub fn parse(data: Vec<u8>) -> Result<Self, ZipError> {
        Self::parse_with_limits(data, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_ENTRY_BYTES)
    }

    /// Parse with explicit limits (the tests exercise the caps through this).
    pub fn parse_with_limits(
        data: Vec<u8>,
        max_entries: usize,
        max_entry_bytes: u64,
    ) -> Result<Self, ZipError> {
        let end =
            find_end_of_central_directory(&data).ok_or(ZipError::MissingEndOfCentralDirectory)?;
        let entry_count = read_u16(&data, end + 10)? as usize;
        let central_size = read_u32(&data, end + 12)? as u64;
        let central_offset = read_u32(&data, end + 16)? as u64;
        if entry_count == 0xFFFF
            || central_size == u32::MAX as u64
            || central_offset == u32::MAX as u64
        {
            return Err(ZipError::Unsupported("ZIP64 archives are not supported"));
        }
        if entry_count > max_entries {
            return Err(ZipError::EntryLimitExceeded);
        }
        let central_end = central_offset
            .checked_add(central_size)
            .ok_or(ZipError::Corrupt("central directory size out of range"))?;
        if central_end > data.len() as u64 {
            return Err(ZipError::Corrupt("truncated central directory"));
        }
        let mut position = central_offset as usize;
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            if position + 46 > data.len() {
                return Err(ZipError::Corrupt("truncated central directory entry"));
            }
            if data[position..position + 4] != CENTRAL_SIGNATURE {
                return Err(ZipError::Corrupt("bad central directory signature"));
            }
            let method = read_u16(&data, position + 10)?;
            let dos_time = read_u16(&data, position + 12)?;
            let dos_date = read_u16(&data, position + 14)?;
            let crc = read_u32(&data, position + 16)?;
            let compressed_size = read_u32(&data, position + 20)? as u64;
            let uncompressed_size = read_u32(&data, position + 24)? as u64;
            let name_len = read_u16(&data, position + 28)? as usize;
            let extra_len = read_u16(&data, position + 30)? as usize;
            let comment_len = read_u16(&data, position + 32)? as usize;
            let external_attributes = read_u32(&data, position + 38)?;
            let local_offset = read_u32(&data, position + 42)? as u64;
            let name_start = position + 46;
            let name_end = name_start
                .checked_add(name_len)
                .ok_or(ZipError::Corrupt("member name out of range"))?;
            if name_end + extra_len + comment_len > data.len() {
                return Err(ZipError::Corrupt("truncated member name"));
            }
            let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
            let is_dir = name.ends_with('/');
            let unix_mode = external_attributes >> 16;
            entries.push(ZipEntry {
                name,
                is_dir,
                is_symlink: unix_mode & 0xF000 == 0xA000,
                method,
                compressed_size,
                uncompressed_size,
                crc32: crc,
                dos_date,
                dos_time,
                local_offset,
            });
            position = name_end + extra_len + comment_len;
        }
        Ok(Self { data, entries, max_entry_bytes })
    }

    /// The central-directory entries, in archive order.
    pub fn entries(&self) -> &[ZipEntry] {
        &self.entries
    }

    /// Decompress entry `index` and verify its CRC.
    pub fn read(&self, index: usize) -> Result<Vec<u8>, ZipError> {
        let entry = self.entries.get(index).ok_or(ZipError::Corrupt("entry index out of range"))?;
        let offset = usize::try_from(entry.local_offset)
            .map_err(|_| ZipError::Corrupt("local header offset out of range"))?;
        if offset + 30 > self.data.len() {
            return Err(ZipError::Corrupt("truncated local header"));
        }
        if self.data[offset..offset + 4] != LOCAL_SIGNATURE {
            return Err(ZipError::Corrupt("bad local header signature"));
        }
        let name_len = read_u16(&self.data, offset + 26)? as usize;
        let extra_len = read_u16(&self.data, offset + 28)? as usize;
        let data_start = offset
            .checked_add(30)
            .and_then(|value| value.checked_add(name_len))
            .and_then(|value| value.checked_add(extra_len))
            .ok_or(ZipError::Corrupt("entry data out of range"))?;
        let data_end = data_start
            .checked_add(usize::try_from(entry.compressed_size).unwrap_or(usize::MAX))
            .ok_or(ZipError::Corrupt("entry data size out of range"))?;
        if data_end > self.data.len() {
            return Err(ZipError::Corrupt("truncated entry data"));
        }
        let compressed = &self.data[data_start..data_end];
        let out = match entry.method {
            0 => {
                if compressed.len() as u64 != entry.uncompressed_size {
                    return Err(ZipError::Corrupt("stored size mismatch"));
                }
                if entry.uncompressed_size > self.max_entry_bytes {
                    return Err(ZipError::EntryTooLarge);
                }
                compressed.to_vec()
            }
            8 => inflate(compressed, self.max_entry_bytes)?,
            method => return Err(ZipError::CompressionMethod(method)),
        };
        if entry.uncompressed_size != 0 && out.len() as u64 != entry.uncompressed_size {
            return Err(ZipError::Corrupt("decompressed size mismatch"));
        }
        if crc32(&out) != entry.crc32 {
            return Err(ZipError::CrcMismatch);
        }
        Ok(out)
    }
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, ZipError> {
    let bytes = data.get(offset..offset + 2).ok_or(ZipError::Corrupt("truncated record"))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, ZipError> {
    let bytes = data.get(offset..offset + 4).ok_or(ZipError::Corrupt("truncated record"))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Scan backwards for the end-of-central-directory signature, past any comment.
fn find_end_of_central_directory(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let lowest = data.len().saturating_sub(22 + 65_535);
    let mut position = data.len() - 22;
    loop {
        if data[position..position + 4] == END_SIGNATURE {
            return Some(position);
        }
        if position == lowest {
            return None;
        }
        position -= 1;
    }
}

/// DOS date/time fields to epoch seconds (see [`ZipEntry::epoch_seconds`]).
pub fn dos_to_epoch(date: u16, time: u16) -> i64 {
    let year = 1980 + i64::from(date >> 9);
    let month = i64::from((date >> 5) & 0x1F).clamp(1, 12);
    let day = i64::from(date & 0x1F).clamp(1, 31);
    let hour = i64::from(time >> 11).clamp(0, 23);
    let minute = i64::from((time >> 5) & 0x3F).clamp(0, 59);
    let second = i64::from(time & 0x1F) * 2;
    days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second
}

/// Days since 1970-01-01 (Howard Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = div_euclid(year, 400);
    let year_of_era = year - era * 400;
    let month_position = (month + 9) % 12;
    let day_of_year = (153 * month_position + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn div_euclid(value: i64, divisor: i64) -> i64 {
    let result = value / divisor;
    if value.rem_euclid(divisor) != 0 && (value < 0) != (divisor < 0) { result - 1 } else { result }
}

// ----- RFC 1951 inflate -----

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, byte_pos: 0, bit_pos: 0 }
    }

    fn read_bit(&mut self) -> Result<u32, ZipError> {
        let byte =
            *self.data.get(self.byte_pos).ok_or(ZipError::Corrupt("deflate input exhausted"))?;
        let bit = (byte >> self.bit_pos) & 1;
        self.bit_pos += 1;
        if self.bit_pos == 8 {
            self.bit_pos = 0;
            self.byte_pos += 1;
        }
        Ok(u32::from(bit))
    }

    fn read_bits(&mut self, count: u32) -> Result<u32, ZipError> {
        let mut value = 0u32;
        for slot in 0..count {
            value |= self.read_bit()? << slot;
        }
        Ok(value)
    }

    fn align_byte(&mut self) {
        if self.bit_pos != 0 {
            self.bit_pos = 0;
            self.byte_pos += 1;
        }
    }
}

/// Canonical Huffman decode tables built from code lengths (zlib layout).
struct HuffmanTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn new(lengths: &[u8]) -> Self {
        let mut counts = [0u16; 16];
        for &length in lengths {
            counts[usize::from(length)] += 1;
        }
        counts[0] = 0;
        let mut offsets = [0u16; 16];
        for length in 1..16 {
            offsets[length] = offsets[length - 1] + counts[length - 1];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (symbol, &length) in lengths.iter().enumerate() {
            if length != 0 {
                symbols[usize::from(offsets[usize::from(length)])] = symbol as u16;
                offsets[usize::from(length)] += 1;
            }
        }
        HuffmanTable { counts, symbols }
    }

    fn decode(&self, reader: &mut BitReader) -> Result<u16, ZipError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for length in 1..=15usize {
            code |= reader.read_bit()? as i32;
            let count = i32::from(self.counts[length]);
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(ZipError::Corrupt("invalid Huffman code"))
    }
}

fn fixed_literal_table() -> HuffmanTable {
    let mut lengths = [0u8; 288];
    for (symbol, length) in lengths.iter_mut().enumerate() {
        *length = match symbol {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    HuffmanTable::new(&lengths)
}

fn fixed_distance_table() -> HuffmanTable {
    HuffmanTable::new(&[5u8; 30])
}

const CODE_LENGTH_ORDER: [usize; 19] =
    [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] =
    [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Decompress a raw deflate stream, refusing to grow past `limit` bytes.
fn inflate(input: &[u8], limit: u64) -> Result<Vec<u8>, ZipError> {
    let mut reader = BitReader::new(input);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = reader.read_bit()?;
        let block_type = reader.read_bits(2)?;
        match block_type {
            0 => {
                reader.align_byte();
                let length = read_u16_at(&mut reader)?;
                let complement = read_u16_at(&mut reader)?;
                if u32::from(length) != 0xFFFF ^ u32::from(complement) {
                    return Err(ZipError::Corrupt("stored block length mismatch"));
                }
                for _ in 0..length {
                    let byte = *reader
                        .data
                        .get(reader.byte_pos)
                        .ok_or(ZipError::Corrupt("stored block truncated"))?;
                    reader.byte_pos += 1;
                    out.push(byte);
                }
                if u64::try_from(out.len()).map_err(|_| ZipError::EntryTooLarge)? > limit {
                    return Err(ZipError::EntryTooLarge);
                }
            }
            1 | 2 => {
                let (literals, distances) = if block_type == 1 {
                    (fixed_literal_table(), fixed_distance_table())
                } else {
                    read_dynamic_tables(&mut reader)?
                };
                inflate_block(&mut reader, &mut out, limit, &literals, &distances)?;
            }
            _ => return Err(ZipError::Corrupt("invalid deflate block type")),
        }
        if last == 1 {
            break;
        }
    }
    Ok(out)
}

fn read_u16_at(reader: &mut BitReader) -> Result<u16, ZipError> {
    let mut value = 0u16;
    for slot in 0..16 {
        value |= (reader.read_bit()? as u16) << slot;
    }
    Ok(value)
}

fn read_dynamic_tables(reader: &mut BitReader) -> Result<(HuffmanTable, HuffmanTable), ZipError> {
    let literal_count = reader.read_bits(5)? as usize + 257;
    let distance_count = reader.read_bits(5)? as usize + 1;
    // HCLEN is 4 bits + 4: between 4 and 19 code-length code lengths follow,
    // in the fixed CODE_LENGTH_ORDER permutation.
    let code_length_count = reader.read_bits(4)? as usize + 4;
    if literal_count > 288 || distance_count > 32 {
        return Err(ZipError::Corrupt("too many Huffman codes"));
    }
    let mut code_lengths = [0u8; 19];
    for slot in 0..code_length_count {
        code_lengths[CODE_LENGTH_ORDER[slot]] = reader.read_bits(3)? as u8;
    }
    let code_length_table = HuffmanTable::new(&code_lengths);
    let mut lengths = vec![0u8; literal_count + distance_count];
    let mut index = 0;
    while index < lengths.len() {
        let symbol = code_length_table.decode(reader)?;
        match symbol {
            0..=15 => {
                lengths[index] = symbol as u8;
                index += 1;
            }
            16 => {
                if index == 0 {
                    return Err(ZipError::Corrupt("code length repeat with no previous"));
                }
                let previous = lengths[index - 1];
                let repeat = 3 + reader.read_bits(2)? as usize;
                index = fill_lengths(&mut lengths, index, repeat, Some(previous))?;
            }
            17 => {
                let repeat = 3 + reader.read_bits(3)? as usize;
                index = fill_lengths(&mut lengths, index, repeat, None)?;
            }
            18 => {
                let repeat = 11 + reader.read_bits(7)? as usize;
                index = fill_lengths(&mut lengths, index, repeat, None)?;
            }
            _ => return Err(ZipError::Corrupt("invalid code length symbol")),
        }
    }
    if literal_count > 286 && lengths[286..literal_count].iter().any(|&length| length != 0) {
        return Err(ZipError::Corrupt("reserved literal code"));
    }
    let literal_lengths = &lengths[..literal_count];
    let distance_lengths = &lengths[literal_count..];
    if distance_count > 30 && distance_lengths[30..].iter().any(|&length| length != 0) {
        return Err(ZipError::Corrupt("reserved distance code"));
    }
    Ok((HuffmanTable::new(literal_lengths), HuffmanTable::new(distance_lengths)))
}

fn fill_lengths(
    lengths: &mut [u8],
    mut index: usize,
    repeat: usize,
    value: Option<u8>,
) -> Result<usize, ZipError> {
    for _ in 0..repeat {
        if index >= lengths.len() {
            return Err(ZipError::Corrupt("code length overflow"));
        }
        lengths[index] = value.unwrap_or(0);
        index += 1;
    }
    Ok(index)
}

fn inflate_block(
    reader: &mut BitReader,
    out: &mut Vec<u8>,
    limit: u64,
    literals: &HuffmanTable,
    distances: &HuffmanTable,
) -> Result<(), ZipError> {
    loop {
        let symbol = literals.decode(reader)?;
        match symbol {
            0..=255 => {
                out.push(symbol as u8);
                if u64::try_from(out.len()).map_err(|_| ZipError::EntryTooLarge)? > limit {
                    return Err(ZipError::EntryTooLarge);
                }
            }
            256 => return Ok(()),
            257..=285 => {
                let index = usize::from(symbol) - 257;
                let length = usize::from(LENGTH_BASE[index])
                    + reader.read_bits(LENGTH_EXTRA[index])? as usize;
                let distance_symbol = usize::from(distances.decode(reader)?);
                if distance_symbol >= 30 {
                    return Err(ZipError::Corrupt("invalid distance code"));
                }
                let distance = usize::from(DISTANCE_BASE[distance_symbol])
                    + reader.read_bits(DISTANCE_EXTRA[distance_symbol])? as usize;
                if distance > out.len() {
                    return Err(ZipError::Corrupt("distance too far back"));
                }
                let start = out.len() - distance;
                for offset in 0..length {
                    let byte = out[start + offset];
                    out.push(byte);
                }
                if u64::try_from(out.len()).map_err(|_| ZipError::EntryTooLarge)? > limit {
                    return Err(ZipError::EntryTooLarge);
                }
            }
            _ => return Err(ZipError::Corrupt("invalid literal/length symbol")),
        }
    }
}

/// Write `files` as `(name, content)` pairs to a classic ZIP at `path`, every
/// entry STORED (method 0) with a UTF-8 name flag and a CRC-32. The baseline
/// deflates its export; a hand-written compressor is out of scope, and stored
/// entries are valid ZIPs every reader (including `zipfile`) accepts.
pub fn write_stored_zip(path: &Path, files: &[(String, Vec<u8>)]) -> io::Result<()> {
    let (dos_time, dos_date) = epoch_to_dos(epoch_now());
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let offset = out.len() as u32;
        let name_bytes = name.as_bytes();
        let crc = crc32(data);
        out.extend_from_slice(&LOCAL_SIGNATURE);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&UTF8_NAME_FLAG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        central.extend_from_slice(&CENTRAL_SIGNATURE);
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&UTF8_NAME_FLAG.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&dos_time.to_le_bytes());
        central.extend_from_slice(&dos_date.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let central_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&END_SIGNATURE);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, out)
}

const UTF8_NAME_FLAG: u16 = 0x0800;

fn epoch_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Epoch seconds to the ZIP DOS date/time pair (UTC; see [`ZipEntry::epoch_seconds`]).
pub fn epoch_to_dos(epoch: i64) -> (u16, u16) {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let date = u16::try_from(year - 1980).unwrap_or(0) << 9
        | u16::try_from(month).unwrap_or(0) << 5
        | u16::try_from(day).unwrap_or(0);
    let time = u16::try_from(secs / 3_600).unwrap_or(0) << 11
        | u16::try_from(secs % 3_600 / 60).unwrap_or(0) << 5
        | u16::try_from(secs % 60 / 2).unwrap_or(0);
    (time, date)
}

/// Days since 1970-01-01 back to a civil date (the inverse of
/// [`days_from_civil`], Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let shifted = days + 719_468;
    let era = div_euclid(shifted, 146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_position = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_position + 2) / 5 + 1) as u64;
    let month = (if month_position < 10 { month_position + 3 } else { month_position - 9 }) as u64;
    (year + i64::from(month <= 2), month, day)
}

#[cfg(test)]
pub(crate) struct TestZipEntry {
    pub name: String,
    /// The uncompressed content (drives the recorded uncompressed size).
    pub data: Vec<u8>,
    /// The bytes stored in the archive (same as `data` for method 0).
    pub compressed: Vec<u8>,
    pub method: u16,
    pub crc: u32,
    pub external_attributes: u32,
}

/// Assemble a minimal ZIP around prepared entries (test helper).
#[cfg(test)]
pub(crate) fn build_zip(entries: &[TestZipEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let offset = out.len() as u32;
        let name = entry.name.as_bytes();
        out.extend_from_slice(&LOCAL_SIGNATURE);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0x20a3u16.to_le_bytes());
        out.extend_from_slice(&0x5843u16.to_le_bytes());
        out.extend_from_slice(&entry.crc.to_le_bytes());
        out.extend_from_slice(&(entry.compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&entry.compressed);

        central.extend_from_slice(&CENTRAL_SIGNATURE);
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&entry.method.to_le_bytes());
        central.extend_from_slice(&0x20a3u16.to_le_bytes());
        central.extend_from_slice(&0x5843u16.to_le_bytes());
        central.extend_from_slice(&entry.crc.to_le_bytes());
        central.extend_from_slice(&(entry.compressed.len() as u32).to_le_bytes());
        central.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&entry.external_attributes.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let central_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&END_SIGNATURE);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifit3_crypto::hc22000_format::hex_to_bytes;

    /// `b"wifit3 capture import " * 20`, raw-deflated at level 6 (29 bytes,
    /// a fixed-Huffman block).
    const DEFLATE_BLOB: &str = "2bcf4ccb2c3156484e2c28292d4a55c8cc2dc82f2a51281f151de4a200";
    const DEFLATE_TEXT_LEN: usize = 440;
    const DEFLATE_CRC: u32 = 0x701c_71b3;

    /// 3120 bytes of varied text, raw-deflated at level 9 (119 bytes, a
    /// dynamic-Huffman block).
    const DYNAMIC_DEFLATE_BLOB: &str = "edccdd1182400c46d156be0a1c157ffba081950d1205b2862cb8562f753079be676edd113e999b371e2acb8856be78e5214d909914b6e63efc0aa23c77a81d3b76ecd8b1e36de1855bb60a4d489695c0431235184d86144a2f21aec43acc41992268349554b03f1cabd3f972bdddfde0073ff861e3873f";
    const DYNAMIC_DEFLATE_CRC: u32 = 0x5652_b40b;

    /// A minimal `zipfile.ZipFile(..., ZIP_STORED)` archive of `a.txt` = "hello"
    /// with a fixed 2024-02-03 04:05:06 timestamp (deterministic bytes).
    const STORED_ZIP: &str = "504b0304140000000000a320435886a61036050000000500000005000000612e74787468656c6c6f504b01021403140000000000a320435886a610360500000005000000050000000000000000000000800100000000612e747874504b0506000000000100010033000000280000000000";

    fn stored(name: &str, data: &[u8]) -> TestZipEntry {
        TestZipEntry {
            name: name.to_string(),
            data: data.to_vec(),
            compressed: data.to_vec(),
            method: 0,
            crc: crc32(data),
            external_attributes: 0,
        }
    }

    #[test]
    fn stored_zip_round_trip() {
        let archive = ZipArchive::parse(hex_to_bytes(STORED_ZIP).expect("hex")).expect("parse");
        assert_eq!(archive.entries().len(), 1);
        assert_eq!(archive.entries()[0].name, "a.txt");
        assert!(!archive.entries()[0].is_dir);
        assert_eq!(archive.read(0).expect("read"), b"hello");
    }

    #[test]
    fn deflate_entry_round_trip() {
        let text: Vec<u8> = b"wifit3 capture import ".repeat(20);
        assert_eq!(text.len(), DEFLATE_TEXT_LEN);
        let blob = hex_to_bytes(DEFLATE_BLOB).expect("hex");
        let zip = build_zip(&[TestZipEntry {
            name: "big.txt".to_string(),
            data: text.clone(),
            compressed: blob,
            method: 8,
            crc: DEFLATE_CRC,
            external_attributes: 0,
        }]);
        let archive = ZipArchive::parse(zip).expect("parse");
        assert_eq!(archive.read(0).expect("read"), text);
    }

    #[test]
    fn dynamic_huffman_entry_round_trip() {
        let text: Vec<u8> = [
            b"The quick brown fox jumps over the lazy dog. ".repeat(40),
            b"wifit3 capture import test payload with varied entropy 0123456789 ".repeat(20),
        ]
        .concat();
        assert_eq!(text.len(), 3120);
        let blob = hex_to_bytes(DYNAMIC_DEFLATE_BLOB).expect("hex");
        let zip = build_zip(&[TestZipEntry {
            name: "dynamic.txt".to_string(),
            data: text.clone(),
            compressed: blob,
            method: 8,
            crc: DYNAMIC_DEFLATE_CRC,
            external_attributes: 0,
        }]);
        let archive = ZipArchive::parse(zip).expect("parse");
        assert_eq!(archive.read(0).expect("read"), text);
    }

    #[test]
    fn crc_mismatch_is_detected() {
        let zip = build_zip(&[TestZipEntry {
            name: "a.txt".to_string(),
            data: b"hello".to_vec(),
            compressed: b"hello".to_vec(),
            method: 0,
            crc: 0xdead_beef,
            external_attributes: 0,
        }]);
        let archive = ZipArchive::parse(zip).expect("parse");
        assert_eq!(archive.read(0), Err(ZipError::CrcMismatch));
    }

    #[test]
    fn corrupt_and_missing_records_are_rejected() {
        assert_eq!(
            ZipArchive::parse(b"not a zip".to_vec()).unwrap_err(),
            ZipError::MissingEndOfCentralDirectory
        );
        assert_eq!(
            ZipArchive::parse(Vec::new()).unwrap_err(),
            ZipError::MissingEndOfCentralDirectory
        );
        let truncated = &hex_to_bytes(STORED_ZIP).expect("hex")[..40];
        assert!(matches!(
            ZipArchive::parse(truncated.to_vec()),
            Err(ZipError::Corrupt(_) | ZipError::MissingEndOfCentralDirectory)
        ));
    }

    #[test]
    fn zip64_is_unsupported() {
        let mut zip = hex_to_bytes(STORED_ZIP).expect("hex");
        let end = find_end_of_central_directory(&zip).expect("eocd");
        zip[end + 16..end + 20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            ZipArchive::parse(zip).unwrap_err(),
            ZipError::Unsupported("ZIP64 archives are not supported")
        );
    }

    #[test]
    fn entry_and_size_limits_are_enforced() {
        let zip = build_zip(&[stored("a.txt", b"hello"), stored("b.txt", b"world")]);
        assert_eq!(
            ZipArchive::parse_with_limits(zip.clone(), 1, DEFAULT_MAX_ENTRY_BYTES).unwrap_err(),
            ZipError::EntryLimitExceeded
        );
        let archive = ZipArchive::parse_with_limits(zip, 2, 1).expect("parse");
        assert_eq!(archive.read(0), Err(ZipError::EntryTooLarge));
    }

    #[test]
    fn stored_size_mismatch_is_rejected() {
        // The central directory claims 7 uncompressed bytes but 5 are stored.
        let zip = build_zip(&[TestZipEntry {
            name: "a.txt".to_string(),
            data: b"helloXX".to_vec(),
            compressed: b"hello".to_vec(),
            method: 0,
            crc: crc32(b"hello"),
            external_attributes: 0,
        }]);
        let archive = ZipArchive::parse(zip).expect("parse");
        assert_eq!(archive.read(0), Err(ZipError::Corrupt("stored size mismatch")));
    }

    #[test]
    fn unsupported_method_is_rejected() {
        let zip = build_zip(&[TestZipEntry {
            name: "a.txt".to_string(),
            data: b"hello".to_vec(),
            compressed: b"hello".to_vec(),
            method: 12,
            crc: crc32(b"hello"),
            external_attributes: 0,
        }]);
        let archive = ZipArchive::parse(zip).expect("parse");
        assert_eq!(archive.read(0), Err(ZipError::CompressionMethod(12)));
    }

    #[test]
    fn directory_and_symlink_flags_are_surfaced() {
        let zip = build_zip(&[
            TestZipEntry {
                name: "sub/".to_string(),
                data: Vec::new(),
                compressed: Vec::new(),
                method: 0,
                crc: 0,
                external_attributes: 0x10,
            },
            TestZipEntry {
                name: "link".to_string(),
                data: b"target".to_vec(),
                compressed: b"target".to_vec(),
                method: 0,
                crc: crc32(b"target"),
                // Unix symlink mode 0o120777 in the high 16 bits.
                external_attributes: 0xA1FF_0000,
            },
        ]);
        let archive = ZipArchive::parse(zip).expect("parse");
        assert!(archive.entries()[0].is_dir);
        assert!(!archive.entries()[0].is_symlink);
        assert!(archive.entries()[1].is_symlink);
    }

    #[test]
    fn dos_epoch_matches_the_known_vector() {
        // 2024-02-03 04:05:06 -> 1706933106 (DOS date 0x5843, time 0x20a3).
        assert_eq!(dos_to_epoch(0x5843, 0x20a3), 1_706_933_106);
        let entry = stored("a.txt", b"hello");
        let archive = ZipArchive::parse(build_zip(&[entry])).expect("parse");
        // build_zip records DOS date 0x5843 / time 0x20a3 for every entry.
        assert_eq!(archive.entries()[0].epoch_seconds(), 1_706_933_106);
    }

    #[test]
    fn epoch_to_dos_inverts_the_known_vector() {
        assert_eq!(epoch_to_dos(1_706_933_106), (0x20a3, 0x5843));
    }

    #[test]
    fn stored_zip_writer_round_trips() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wifit3_zipwrite_{nanos}"));
        fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("out.zip");
        write_stored_zip(
            &path,
            &[("a.txt".to_string(), b"hello".to_vec()), ("sub/b.bin".to_string(), vec![1, 2, 3])],
        )
        .expect("write");
        let archive = ZipArchive::parse(fs::read(&path).expect("read")).expect("parse");
        assert_eq!(archive.entries().len(), 2);
        assert_eq!(archive.entries()[0].name, "a.txt");
        assert_eq!(archive.entries()[1].name, "sub/b.bin");
        assert_eq!(archive.read(0).expect("read a"), b"hello");
        assert_eq!(archive.read(1).expect("read b"), vec![1, 2, 3]);
        let _ = fs::remove_dir_all(&dir);
    }
}
