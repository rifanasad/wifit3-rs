//! Reads and writes 802.11 pcap/pcapng files — the file-format half of the
//! baseline `persist/pcap.py` (plan §25.3).
//!
//! Supported reads: classic pcap in both endiannesses with microsecond and
//! nanosecond magic; pcapng Section Header / Interface Description / Enhanced
//! Packet blocks; link types raw 802.11 (105), Prism (119) and radiotap (127)
//! plus AVS header cookies; radiotap presence flags including FCS-present and
//! bad-FCS metadata; per-interface FCS length, timestamp resolution and
//! timestamp offset. Corrupt or truncated entries are skipped the way the
//! baseline skips them; the import layer turns that tolerance into diagnostics.
//!
//! Writes: classic little-endian microsecond pcap with `LINKTYPE_IEEE802_11`
//! and per-frame capture timestamps, so a re-extracted file keeps the EAPOL
//! pairing windows `hcxpcapngtool` needs.

use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Raw 802.11 link type.
pub const LINKTYPE_IEEE802_11: u32 = 105;
/// Prism monitor-radiotap header link type.
pub const LINKTYPE_PRISM_HEADER: u32 = 119;
/// radiotap link type.
pub const LINKTYPE_IEEE802_11_RADIOTAP: u32 = 127;
/// Little-endian microsecond classic pcap magic.
pub const PCAP_MAGIC: u32 = 0xA1B2C3D4;
/// Little-endian nanosecond classic pcap magic.
pub const PCAP_MAGIC_NANOSECONDS: u32 = 0xA1B23C4D;
/// Classic linktype flag marking an FCS-present capture.
pub const PCAP_LINKTYPE_FCS_PRESENT: u32 = 0x04000000;
/// Snapshot length written by [`write_pcap`].
pub const SNAPLEN: u32 = 65535;
/// pcapng Section Header Block type.
pub const PCAPNG_SECTION_HEADER_BLOCK: u32 = 0x0A0D0D0A;
/// pcapng Interface Description Block type.
pub const PCAPNG_INTERFACE_DESCRIPTION_BLOCK: u32 = 1;
/// pcapng Enhanced Packet Block type.
pub const PCAPNG_ENHANCED_PACKET_BLOCK: u32 = 6;
/// pcapng byte-order magic value.
pub const PCAPNG_BYTE_ORDER_MAGIC: u32 = 0x1A2B3C4D;
/// pcapng `if_tsresol` option code.
pub const PCAPNG_IF_TSRESOL: u16 = 9;
/// pcapng `if_fcslen` option code.
pub const PCAPNG_IF_FCSLEN: u16 = 13;
/// pcapng `if_tsoffset` option code.
pub const PCAPNG_IF_TSOFFSET: u16 = 14;
/// `if_tsresol` high bit: the low bits are a power-of-two exponent.
pub const PCAPNG_TSRESOL_POWER_OF_2: u8 = 0x80;
/// `if_tsresol` exponent mask when the power-of-two bit is set.
pub const PCAPNG_TSRESOL_EXPONENT: u8 = 0x7F;

/// Prism message codes that mark a 144-byte Prism header.
const PRISM_MSGCODES: [u32; 2] = [0x41, 0x44];
/// Minimum Prism header length.
const PRISM_HEADER_LENGTH: u32 = 144;
/// AVS header minimum lengths by big-endian cookie.
const AVS_HEADER_LENGTHS: [(u32, u32); 2] = [(0x80211001, 64), (0x80211002, 80)];
/// radiotap presence bit 0: a timestamp field follows the header.
const RADIOTAP_PRESENT_TSFT: u32 = 1 << 0;
/// radiotap presence bit 1: antenna/flags fields follow.
const RADIOTAP_PRESENT_FLAGS: u32 = 1 << 1;
/// radiotap presence bit 31: another 32-bit presence word follows.
const RADIOTAP_PRESENT_EXT: u32 = 1 << 31;
/// radiotap flags bit: the frame carries a valid FCS tail.
const RADIOTAP_FLAGS_FCS: u8 = 0x10;
/// radiotap flags bit: the FCS check failed; the frame must be dropped.
const RADIOTAP_FLAGS_BAD_FCS: u8 = 0x40;

/// One parsed record: the raw 802.11 frame with its link header stripped and
/// the capture time as epoch seconds.
pub type PcapFrame = (Vec<u8>, f64);

/// Write `(raw 802.11 frame, epoch-seconds timestamp)` records to a classic
/// little-endian microsecond pcap at `path`, creating parent directories.
///
/// Empty frames are skipped. A timestamp that is unset, zero or negative falls
/// back to the current wall-clock time (sampled once per call) so the frame
/// still lands with a sane epoch. Returns the number of frames written.
pub fn write_pcap<R: AsRef<[u8]>>(path: &Path, records: &[(R, f64)]) -> io::Result<usize> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let fallback = now_epoch_seconds();
    let mut body: Vec<u8> = Vec::with_capacity(24 + records.len() * 32);
    body.extend_from_slice(&PCAP_MAGIC.to_le_bytes());
    body.extend_from_slice(&2u16.to_le_bytes());
    body.extend_from_slice(&4u16.to_le_bytes());
    body.extend_from_slice(&0i32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&SNAPLEN.to_le_bytes());
    body.extend_from_slice(&LINKTYPE_IEEE802_11.to_le_bytes());
    let mut count = 0usize;
    for (frame, timestamp) in records {
        let frame = frame.as_ref();
        if frame.is_empty() {
            continue;
        }
        // Python's `ts if ts and ts > 0 else fallback`: NaN and non-positive
        // values fall back; a non-finite positive would overflow the u32 pack
        // in the baseline, so it falls back here instead of trapping.
        let stamp = if *timestamp > 0.0 && timestamp.is_finite() { *timestamp } else { fallback };
        let seconds = stamp.floor();
        let useconds = ((stamp - seconds) * 1_000_000.0) as u32;
        body.extend_from_slice(&(seconds as u32).to_le_bytes());
        body.extend_from_slice(&useconds.to_le_bytes());
        body.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        body.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        body.extend_from_slice(frame);
        count += 1;
    }
    fs::write(path, body)?;
    Ok(count)
}

/// The frames of the pcap or pcapng at `path`; empty when the file cannot be read.
pub fn read_pcap(path: &Path) -> Vec<PcapFrame> {
    match fs::read(path) {
        Ok(data) => pcap_frames(&data),
        Err(_) => Vec::new(),
    }
}

/// `(frame, epoch seconds)` of each complete record of a pcap or pcapng with
/// raw 802.11, radiotap or Prism link type, link header stripped; other link
/// types and corrupt records yield nothing.
pub fn pcap_frames(data: &[u8]) -> Vec<PcapFrame> {
    let section_magic = PCAPNG_SECTION_HEADER_BLOCK.to_le_bytes();
    let packets = if data.starts_with(&section_magic[..]) {
        pcapng_packets(data)
    } else {
        pcap_packets(data)
    };
    let mut out = Vec::new();
    for (linktype, fcs_length, packet, timestamp) in packets {
        if let Some(frame) = strip_link_header(linktype, fcs_length, packet) {
            out.push((frame.to_vec(), timestamp));
        }
    }
    out
}

/// One pcapng interface: link type, FCS length in bytes, timestamp units per
/// second and the timestamp offset in seconds.
struct PcapngInterface {
    linktype: u32,
    fcs_length: u32,
    units_per_second: f64,
    ts_offset: f64,
}

/// Classic pcap records: `(link type, FCS length, packet bytes, timestamp)`.
fn pcap_packets(data: &[u8]) -> Vec<(u32, u32, &[u8], f64)> {
    let mut out = Vec::new();
    if data.len() < 24 {
        return out;
    }
    let magic = &data[..4];
    let (little, units): (bool, f64) = if *magic == PCAP_MAGIC.to_le_bytes() {
        (true, 1_000_000.0)
    } else if *magic == PCAP_MAGIC.to_be_bytes() {
        (false, 1_000_000.0)
    } else if *magic == PCAP_MAGIC_NANOSECONDS.to_le_bytes() {
        (true, 1_000_000_000.0)
    } else if *magic == PCAP_MAGIC_NANOSECONDS.to_be_bytes() {
        (false, 1_000_000_000.0)
    } else {
        return out;
    };
    let linktype_field = read_u32(data, 20, little);
    let mut fcs_length = 0u32;
    if linktype_field & PCAP_LINKTYPE_FCS_PRESENT != 0 {
        fcs_length = 2 * (linktype_field >> 28);
    }
    let linktype = linktype_field & 0xFFFF;
    let mut offset = 24usize;
    while offset + 16 <= data.len() {
        let seconds = read_u32(data, offset, little) as f64;
        let fraction = read_u32(data, offset + 4, little) as f64;
        let length = read_u32(data, offset + 8, little) as usize;
        let original_length = read_u32(data, offset + 12, little);
        offset += 16;
        if offset + length > data.len() {
            break;
        }
        if original_length <= length as u32 {
            out.push((
                linktype,
                fcs_length,
                &data[offset..offset + length],
                seconds + fraction / units,
            ));
        }
        offset += length;
    }
    out
}

/// pcapng records across all sections of `data`, in block order.
fn pcapng_packets(data: &[u8]) -> Vec<(u32, u32, &[u8], f64)> {
    let mut out = Vec::new();
    let mut little = true;
    let mut interfaces: Vec<PcapngInterface> = Vec::new();
    let mut offset = 0usize;
    while offset + 12 <= data.len() {
        let block_type = read_u32(data, offset, little);
        if block_type == PCAPNG_SECTION_HEADER_BLOCK {
            let magic = &data[offset + 8..offset + 12];
            if *magic == PCAPNG_BYTE_ORDER_MAGIC.to_le_bytes() {
                little = true;
            } else if *magic == PCAPNG_BYTE_ORDER_MAGIC.to_be_bytes() {
                little = false;
            } else {
                break;
            }
            interfaces.clear();
        }
        let block_length = read_u32(data, offset + 4, little) as usize;
        if block_length < 12 || offset + block_length > data.len() {
            break;
        }
        let body = &data[offset + 8..offset + block_length - 4];
        if block_type == PCAPNG_INTERFACE_DESCRIPTION_BLOCK && body.len() >= 8 {
            interfaces.push(pcapng_interface(little, body));
        } else if block_type == PCAPNG_ENHANCED_PACKET_BLOCK && body.len() >= 20 {
            let interface_id = read_u32(body, 0, little);
            let ts_high = u64::from(read_u32(body, 4, little));
            let ts_low = u64::from(read_u32(body, 8, little));
            let length = read_u32(body, 12, little) as usize;
            let original_length = read_u32(body, 16, little);
            if let Some(iface) = interfaces.get(interface_id as usize) {
                if 20 + length <= body.len() && original_length <= length as u32 {
                    let combined = (ts_high << 32) | ts_low;
                    let timestamp = iface.ts_offset + combined as f64 / iface.units_per_second;
                    out.push((iface.linktype, iface.fcs_length, &body[20..20 + length], timestamp));
                }
            }
        }
        offset += block_length;
    }
    out
}

/// `(link type, FCS length, timestamp units per second, timestamp offset)` of
/// an Interface Description Block body.
fn pcapng_interface(little: bool, body: &[u8]) -> PcapngInterface {
    let mut fcs_length = 0u32;
    let mut units_per_second = 1_000_000.0;
    let mut ts_offset = 0i64;
    let mut option_offset = 8usize;
    while option_offset + 4 < body.len() {
        let code = read_u16(body, option_offset, little);
        let length = read_u16(body, option_offset + 2, little) as usize;
        let value_offset = option_offset + 4;
        if value_offset + length > body.len() {
            break;
        }
        if code == PCAPNG_IF_TSRESOL && length == 1 {
            let tsresol = body[value_offset];
            units_per_second = if tsresol & PCAPNG_TSRESOL_POWER_OF_2 != 0 {
                2f64.powi((tsresol & PCAPNG_TSRESOL_EXPONENT) as i32)
            } else {
                10f64.powi(tsresol as i32)
            };
        } else if code == PCAPNG_IF_FCSLEN && length == 1 {
            fcs_length = u32::from(body[value_offset]) / 8;
        } else if code == PCAPNG_IF_TSOFFSET && length == 8 {
            ts_offset = read_i64(body, value_offset, little);
        }
        option_offset = value_offset + (length + 3) / 4 * 4;
    }
    PcapngInterface {
        linktype: u32::from(read_u16(body, 0, little)),
        fcs_length,
        units_per_second,
        ts_offset: ts_offset as f64,
    }
}

/// Strip a Prism or AVS header from a linktype-119 packet; None when the
/// header is too short, self-inconsistent, or the packet is not a known
/// monitor header (in which case the baseline passes the packet through).
fn strip_prism_header(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 8 {
        return None;
    }
    let be_cookie = u32::from_be_bytes(packet[..4].try_into().expect("4 bytes"));
    let le_cookie = u32::from_le_bytes(packet[..4].try_into().expect("4 bytes"));
    let (minimum_length, header_length) = if let Some((_, minimum)) =
        AVS_HEADER_LENGTHS.iter().find(|(cookie, _)| *cookie == be_cookie)
    {
        (*minimum, u32::from_be_bytes(packet[4..8].try_into().expect("4 bytes")))
    } else if PRISM_MSGCODES.contains(&be_cookie) {
        (PRISM_HEADER_LENGTH, u32::from_be_bytes(packet[4..8].try_into().expect("4 bytes")))
    } else if PRISM_MSGCODES.contains(&le_cookie) {
        (PRISM_HEADER_LENGTH, u32::from_le_bytes(packet[4..8].try_into().expect("4 bytes")))
    } else {
        return Some(packet);
    };
    if header_length < minimum_length || header_length as usize > packet.len() {
        return None;
    }
    Some(&packet[header_length as usize..])
}

/// The 802.11 frame of one record with its per-linktype header (and any FCS
/// tail the metadata marks) removed.
fn strip_link_header(linktype: u32, fcs_length: u32, packet: &[u8]) -> Option<&[u8]> {
    if linktype == LINKTYPE_IEEE802_11 {
        if fcs_length as usize > packet.len() {
            return None;
        }
        return Some(&packet[..packet.len() - fcs_length as usize]);
    }
    if linktype == LINKTYPE_PRISM_HEADER {
        return strip_prism_header(packet);
    }
    if linktype != LINKTYPE_IEEE802_11_RADIOTAP || packet.len() < 8 {
        return None;
    }
    let header_length = u16::from(read_u16(packet, 2, true)) as usize;
    let present = read_u32(packet, 4, true);
    if header_length < 8 || header_length > packet.len() {
        return None;
    }
    let mut frame = &packet[header_length..];
    if present & RADIOTAP_PRESENT_FLAGS != 0 {
        let mut fields_offset = 8usize;
        let mut present_word = present;
        while present_word & RADIOTAP_PRESENT_EXT != 0 && fields_offset + 4 <= header_length {
            present_word = read_u32(packet, fields_offset, true);
            fields_offset += 4;
        }
        if present & RADIOTAP_PRESENT_TSFT != 0 {
            fields_offset = (fields_offset + 7) / 8 * 8 + 8;
        }
        if fields_offset < header_length {
            let flags = packet[fields_offset];
            if flags & RADIOTAP_FLAGS_BAD_FCS != 0 {
                return None;
            }
            if flags & RADIOTAP_FLAGS_FCS != 0 {
                frame = &frame[..frame.len().saturating_sub(4)];
            }
        }
    }
    Some(frame)
}

fn read_u16(data: &[u8], offset: usize, little: bool) -> u16 {
    let mut bytes = [0u8; 2];
    bytes.copy_from_slice(&data[offset..offset + 2]);
    if little { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) }
}

fn read_u32(data: &[u8], offset: usize, little: bool) -> u32 {
    let mut bytes = [0u8; 4];
    bytes.copy_from_slice(&data[offset..offset + 4]);
    if little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) }
}

fn read_i64(data: &[u8], offset: usize, little: bool) -> i64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&data[offset..offset + 8]);
    if little { i64::from_le_bytes(bytes) } else { i64::from_be_bytes(bytes) }
}

fn now_epoch_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal beacon-ish MPDU: 24-byte header + 12 fixed params + SSID IE.
    fn beacon_body() -> Vec<u8> {
        let mut body = vec![0x80, 0x00];
        body.extend(std::iter::repeat_n(0u8, 22));
        body.extend(std::iter::repeat_n(0u8, 12));
        body.extend_from_slice(&[0x00, 0x04, b't', b'e', b's', b't']);
        body
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wifit3-pcap-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn frames_of(path: &Path) -> Vec<Vec<u8>> {
        read_pcap(path).into_iter().map(|(frame, _)| frame).collect()
    }

    fn first_packet(path: &Path) -> Vec<u8> {
        let raw = fs::read(path).expect("read pcap");
        let caplen = read_u32(&raw, 32, true) as usize;
        raw[40..40 + caplen].to_vec()
    }

    fn record_header(path: &Path, index: usize) -> (u32, u32, u32) {
        let raw = fs::read(path).expect("read pcap");
        let mut offset = 24usize;
        for _ in 0..index {
            let caplen = read_u32(&raw, offset + 8, true) as usize;
            offset += 16 + caplen;
        }
        (
            read_u32(&raw, offset, true),
            read_u32(&raw, offset + 4, true),
            read_u32(&raw, offset + 8, true),
        )
    }

    fn push_u16(out: &mut Vec<u8>, value: u16, little: bool) {
        let bytes = if little { value.to_le_bytes() } else { value.to_be_bytes() };
        out.extend_from_slice(&bytes);
    }

    fn push_u32(out: &mut Vec<u8>, value: u32, little: bool) {
        let bytes = if little { value.to_le_bytes() } else { value.to_be_bytes() };
        out.extend_from_slice(&bytes);
    }

    fn push_i64(out: &mut Vec<u8>, value: i64, little: bool) {
        let bytes = if little { value.to_le_bytes() } else { value.to_be_bytes() };
        out.extend_from_slice(&bytes);
    }

    fn pcapng_block(little: bool, block_type: u32, body: &[u8]) -> Vec<u8> {
        let pad = (4 - body.len() % 4) % 4;
        let length = (12 + body.len() + pad) as u32;
        let mut out = Vec::new();
        push_u32(&mut out, block_type, little);
        push_u32(&mut out, length, little);
        out.extend_from_slice(body);
        out.extend(std::iter::repeat_n(0u8, pad));
        push_u32(&mut out, length, little);
        out
    }

    fn pcapng_section(little: bool) -> Vec<u8> {
        let mut body = Vec::new();
        push_u32(&mut body, PCAPNG_BYTE_ORDER_MAGIC, little);
        push_u16(&mut body, 1, little);
        push_u16(&mut body, 0, little);
        push_i64(&mut body, -1, little);
        pcapng_block(little, PCAPNG_SECTION_HEADER_BLOCK, &body)
    }

    fn pcapng_option(little: bool, code: u16, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        push_u16(&mut out, code, little);
        push_u16(&mut out, value.len() as u16, little);
        out.extend_from_slice(value);
        out.extend(std::iter::repeat_n(0u8, (4 - value.len() % 4) % 4));
        out
    }

    fn pcapng_interface_block(little: bool, linktype: u16, options: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        push_u16(&mut body, linktype, little);
        push_u16(&mut body, 0, little);
        push_u32(&mut body, 65535, little);
        body.extend_from_slice(options);
        body.extend(std::iter::repeat_n(0u8, 4));
        pcapng_block(little, PCAPNG_INTERFACE_DESCRIPTION_BLOCK, &body)
    }

    fn pcapng_packet(
        little: bool,
        interface_id: u32,
        timestamp: u64,
        packet: &[u8],
        original_length: Option<u32>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        push_u32(&mut body, interface_id, little);
        push_u32(&mut body, (timestamp >> 32) as u32, little);
        push_u32(&mut body, (timestamp & 0xFFFF_FFFF) as u32, little);
        push_u32(&mut body, packet.len() as u32, little);
        push_u32(&mut body, original_length.unwrap_or(packet.len() as u32), little);
        body.extend_from_slice(packet);
        pcapng_block(little, PCAPNG_ENHANCED_PACKET_BLOCK, &body)
    }

    /// Classic little-endian pcap with the given linktype field and
    /// `(packet, original length)` records.
    fn classic_pcap(linktype_field: u32, records: &[(Vec<u8>, u32)]) -> Vec<u8> {
        let mut data = Vec::new();
        push_u32(&mut data, PCAP_MAGIC, true);
        push_u16(&mut data, 2, true);
        push_u16(&mut data, 4, true);
        push_u32(&mut data, 0, true);
        push_u32(&mut data, 0, true);
        push_u32(&mut data, SNAPLEN, true);
        push_u32(&mut data, linktype_field, true);
        for (packet, original_length) in records {
            push_u32(&mut data, 100, true);
            push_u32(&mut data, 0, true);
            push_u32(&mut data, packet.len() as u32, true);
            push_u32(&mut data, *original_length, true);
            data.extend_from_slice(packet);
        }
        data
    }

    #[test]
    fn write_pcap_writes_frame_verbatim() {
        let dir = temp_dir("verbatim");
        let path = dir.join("a.pcap");
        let body = beacon_body();
        assert_eq!(write_pcap(&path, &[(&body, 0.0)]).expect("write"), 1);
        assert_eq!(first_packet(&path), body);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_pcap_preserves_per_frame_timestamps() {
        let dir = temp_dir("timestamps");
        let path = dir.join("b.pcap");
        let body = beacon_body();
        let records = [(&body, 1000.5), (&body, 1002.25)];
        assert_eq!(write_pcap(&path, &records).expect("write"), 2);
        assert_eq!(record_header(&path, 0).0, 1000);
        assert_eq!(record_header(&path, 0).1, 500_000);
        assert_eq!(record_header(&path, 1).0, 1002);
        assert_eq!(record_header(&path, 1).1, 250_000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_pcap_skips_empty_frames_and_falls_back_for_unset_timestamps() {
        let dir = temp_dir("fallback");
        let path = dir.join("c.pcap");
        let body = beacon_body();
        let body: &[u8] = &body;
        let empty: &[u8] = b"";
        assert_eq!(write_pcap(&path, &[(body, 10.0), (empty, 20.0)]).expect("write"), 1);
        let (seconds, _, _) = record_header(&path, 0);
        assert_eq!(seconds, 10);
        // A zero timestamp lands near the wall clock, not at the epoch.
        let near_now = write_pcap(&dir.join("d.pcap"), &[(body, 0.0)]).expect("write");
        assert_eq!(near_now, 1);
        let (seconds, _, _) = record_header(&dir.join("d.pcap"), 0);
        let now = now_epoch_seconds() as u32;
        assert!(seconds.abs_diff(now) <= 5, "fallback stamp {seconds} vs now {now}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_keeps_microseconds() {
        let dir = temp_dir("usec");
        let path = dir.join("c.pcap");
        let body = beacon_body();
        write_pcap(&path, &[(&body, 100.25)]).expect("write");
        let frames = read_pcap(&path);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0, body);
        assert_eq!(frames[0].1, 100.25);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_reads_big_endian_nanosecond_pcap() {
        let dir = temp_dir("benano");
        let path = dir.join("be.pcap");
        let body = beacon_body();
        let mut data = Vec::new();
        push_u32(&mut data, PCAP_MAGIC_NANOSECONDS, false);
        push_u16(&mut data, 2, false);
        push_u16(&mut data, 4, false);
        push_u32(&mut data, 0, false);
        push_u32(&mut data, 0, false);
        push_u32(&mut data, 65535, false);
        push_u32(&mut data, LINKTYPE_IEEE802_11, false);
        push_u32(&mut data, 100, false);
        push_u32(&mut data, 250_000_000, false);
        push_u32(&mut data, body.len() as u32, false);
        push_u32(&mut data, body.len() as u32, false);
        data.extend_from_slice(&body);
        fs::write(&path, data).expect("write");
        let frames = read_pcap(&path);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0, body);
        assert_eq!(frames[0].1, 100.25);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_skips_a_truncated_last_record() {
        let dir = temp_dir("truncated");
        let path = dir.join("a.pcap");
        let body = beacon_body();
        write_pcap(&path, &[(&body, 100.0), (&body, 101.0)]).expect("write");
        let mut data = fs::read(&path).expect("read");
        data.truncate(data.len() - 1);
        fs::write(&path, data).expect("rewrite");
        let frames = read_pcap(&path);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].1, 100.0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_reads_pcapng_sections_and_interfaces() {
        for little in [true, false] {
            let dir = temp_dir(&format!("pcapng{little}"));
            let path = dir.join("a.pcapng");
            let body = beacon_body();
            let tsresol_micro = pcapng_option(little, PCAPNG_IF_TSRESOL, &[9]);
            let tsresol_pow2 = pcapng_option(little, PCAPNG_IF_TSRESOL, &[0x81]);
            let unknown_block = pcapng_block(little, 4, &vec![0u8; 8]);
            let mut data = Vec::new();
            data.extend_from_slice(&pcapng_section(little));
            data.extend_from_slice(&pcapng_interface_block(
                little,
                LINKTYPE_IEEE802_11 as u16,
                &[],
            ));
            data.extend_from_slice(&pcapng_interface_block(
                little,
                LINKTYPE_IEEE802_11 as u16,
                &tsresol_micro,
            ));
            data.extend_from_slice(&unknown_block);
            data.extend_from_slice(&pcapng_packet(little, 0, 100_250_000, &body, None));
            data.extend_from_slice(&pcapng_packet(little, 1, 200_500_000_000, &body, None));
            data.extend_from_slice(&pcapng_section(little));
            data.extend_from_slice(&pcapng_interface_block(
                little,
                LINKTYPE_IEEE802_11 as u16,
                &tsresol_pow2,
            ));
            data.extend_from_slice(&pcapng_packet(little, 0, 601, &body, None));
            fs::write(&path, data).expect("write");
            let frames = read_pcap(&path);
            assert_eq!(frames.len(), 3, "byte order little={little}");
            for (frame, _) in &frames {
                assert_eq!(frame, &body);
            }
            assert_eq!(frames[0].1, 100.25);
            assert_eq!(frames[1].1, 200.5);
            // Second section resets interfaces: 2^1 = 2 units per second.
            assert_eq!(frames[2].1, 300.5);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn read_pcap_skips_a_truncated_pcapng_block() {
        let dir = temp_dir("pcapng-trunc");
        let path = dir.join("a.pcapng");
        let body = beacon_body();
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(true, LINKTYPE_IEEE802_11 as u16, &[]));
        data.extend_from_slice(&pcapng_packet(true, 0, 0, &body, None));
        data.truncate(data.len() - 1);
        fs::write(&path, data).expect("write");
        assert!(read_pcap(&path).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_strips_radiotap_header_and_fcs() {
        let dir = temp_dir("radiotap");
        let path = dir.join("a.pcapng");
        let body = beacon_body();
        let present = RADIOTAP_PRESENT_EXT | RADIOTAP_PRESENT_FLAGS | RADIOTAP_PRESENT_TSFT;
        let mut radiotap = Vec::new();
        radiotap.push(0);
        radiotap.push(0);
        push_u16(&mut radiotap, 25, true);
        push_u32(&mut radiotap, present, true);
        push_u32(&mut radiotap, 0, true);
        radiotap.extend(std::iter::repeat_n(0u8, 4));
        radiotap.extend(std::iter::repeat_n(0u8, 8));
        radiotap.push(RADIOTAP_FLAGS_FCS);
        let mut packet = radiotap.clone();
        packet.extend_from_slice(&body);
        packet.extend_from_slice(b"FCS!");
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(
            true,
            LINKTYPE_IEEE802_11_RADIOTAP as u16,
            &[],
        ));
        data.extend_from_slice(&pcapng_packet(true, 0, 0, &packet, None));
        fs::write(&path, data).expect("write");
        assert_eq!(frames_of(&path), vec![body]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_drops_a_radiotap_frame_with_a_bad_fcs() {
        let dir = temp_dir("badfcs");
        let path = dir.join("a.pcapng");
        let body = beacon_body();
        let present = RADIOTAP_PRESENT_EXT | RADIOTAP_PRESENT_FLAGS | RADIOTAP_PRESENT_TSFT;
        let mut radiotap = Vec::new();
        radiotap.push(0);
        radiotap.push(0);
        push_u16(&mut radiotap, 25, true);
        push_u32(&mut radiotap, present, true);
        push_u32(&mut radiotap, 0, true);
        radiotap.extend(std::iter::repeat_n(0u8, 4));
        radiotap.extend(std::iter::repeat_n(0u8, 8));
        radiotap.push(RADIOTAP_FLAGS_FCS | RADIOTAP_FLAGS_BAD_FCS);
        let mut packet = radiotap;
        packet.extend_from_slice(&body);
        packet.extend_from_slice(b"FCS!");
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(
            true,
            LINKTYPE_IEEE802_11_RADIOTAP as u16,
            &[],
        ));
        data.extend_from_slice(&pcapng_packet(true, 0, 0, &packet, None));
        fs::write(&path, data).expect("write");
        assert!(read_pcap(&path).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_keeps_the_frame_tail_without_radiotap_flags() {
        let dir = temp_dir("radiotap-noflags");
        let path = dir.join("a.pcapng");
        let body = beacon_body();
        let mut radiotap = Vec::new();
        radiotap.push(0);
        radiotap.push(0);
        push_u16(&mut radiotap, 8, true);
        push_u32(&mut radiotap, 0, true);
        let mut packet = radiotap;
        packet.extend_from_slice(&body);
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(
            true,
            LINKTYPE_IEEE802_11_RADIOTAP as u16,
            &[],
        ));
        data.extend_from_slice(&pcapng_packet(true, 0, 0, &packet, None));
        fs::write(&path, data).expect("write");
        assert_eq!(frames_of(&path), vec![body]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_survives_malformed_radiotap_extended_presence() {
        let dir = temp_dir("radiotap-ext");
        let path = dir.join("a.pcapng");
        let body = beacon_body();
        // A presence-EXT chain that runs to the header end without ever
        // clearing the bit: the walk is bounded by header_length, the frame
        // survives with its tail, and nothing panics.
        let mut radiotap = Vec::new();
        radiotap.push(0);
        radiotap.push(0);
        push_u16(&mut radiotap, 16, true);
        push_u32(&mut radiotap, RADIOTAP_PRESENT_EXT | RADIOTAP_PRESENT_FLAGS, true);
        push_u32(&mut radiotap, RADIOTAP_PRESENT_EXT, true);
        push_u32(&mut radiotap, 0, true);
        let mut packet = radiotap;
        packet.extend_from_slice(&body);
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(
            true,
            LINKTYPE_IEEE802_11_RADIOTAP as u16,
            &[],
        ));
        data.extend_from_slice(&pcapng_packet(true, 0, 0, &packet, None));
        fs::write(&path, data).expect("write");
        assert_eq!(frames_of(&path), vec![body.clone()]);

        // Second vector: the EXT walk stops at the header bound and the
        // flags byte is never read (fields_offset == header_length).
        let mut radiotap = Vec::new();
        radiotap.push(0);
        radiotap.push(0);
        push_u16(&mut radiotap, 12, true);
        push_u32(
            &mut radiotap,
            RADIOTAP_PRESENT_EXT | RADIOTAP_PRESENT_FLAGS | RADIOTAP_PRESENT_TSFT,
            true,
        );
        push_u32(&mut radiotap, 0, true);
        let mut packet = radiotap;
        packet.extend_from_slice(&body);
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(
            true,
            LINKTYPE_IEEE802_11_RADIOTAP as u16,
            &[],
        ));
        data.extend_from_slice(&pcapng_packet(true, 0, 0, &packet, None));
        fs::write(&path, data).expect("rewrite");
        assert_eq!(frames_of(&path), vec![body]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_strips_prism_header() {
        let dir = temp_dir("prism");
        let path = dir.join("a.pcapng");
        let body = beacon_body();
        let mut prism = Vec::new();
        push_u32(&mut prism, 0x41, true);
        push_u32(&mut prism, 144, true);
        prism.extend(std::iter::repeat_n(0u8, 136));
        let mut packet = prism;
        packet.extend_from_slice(&body);
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(true, LINKTYPE_PRISM_HEADER as u16, &[]));
        data.extend_from_slice(&pcapng_packet(true, 0, 0, &packet, None));
        fs::write(&path, data).expect("write");
        assert_eq!(frames_of(&path), vec![body]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_strips_big_endian_prism_and_avs_headers() {
        let dir = temp_dir("be-prism");
        let path = dir.join("a.pcapng");
        let body = beacon_body();
        let headers = [
            {
                let mut header = Vec::new();
                push_u32(&mut header, 0x44, false);
                push_u32(&mut header, 144, false);
                header.extend(std::iter::repeat_n(0u8, 136));
                header
            },
            {
                let mut header = Vec::new();
                push_u32(&mut header, 0x80211001, false);
                push_u32(&mut header, 64, false);
                header.extend(std::iter::repeat_n(0u8, 56));
                header
            },
        ];
        for header in headers {
            let mut packet = header;
            packet.extend_from_slice(&body);
            let mut data = Vec::new();
            data.extend_from_slice(&pcapng_section(true));
            data.extend_from_slice(&pcapng_interface_block(
                true,
                LINKTYPE_PRISM_HEADER as u16,
                &[],
            ));
            data.extend_from_slice(&pcapng_packet(true, 0, 0, &packet, None));
            fs::write(&path, data).expect("write");
            assert_eq!(frames_of(&path), vec![body.clone()]);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_yields_nothing_for_a_link_header_below_its_minimum_length() {
        let dir = temp_dir("short-header");
        let path = dir.join("a.pcapng");
        let body = beacon_body();
        let mut radiotap_short = Vec::new();
        radiotap_short.push(0);
        radiotap_short.push(0);
        push_u16(&mut radiotap_short, 4, true);
        push_u32(&mut radiotap_short, 0, true);
        let mut prism_short = Vec::new();
        push_u32(&mut prism_short, 0x44, true);
        push_u32(&mut prism_short, 8, true);
        let mut avs_short = Vec::new();
        push_u32(&mut avs_short, 0x80211001, false);
        push_u32(&mut avs_short, 8, false);
        let vectors: [(u16, Vec<u8>); 3] = [
            (LINKTYPE_IEEE802_11_RADIOTAP as u16, radiotap_short),
            (LINKTYPE_PRISM_HEADER as u16, prism_short),
            (LINKTYPE_PRISM_HEADER as u16, avs_short),
        ];
        for (linktype, header) in vectors {
            let mut packet = header;
            packet.extend_from_slice(&body);
            let mut data = Vec::new();
            data.extend_from_slice(&pcapng_section(true));
            data.extend_from_slice(&pcapng_interface_block(true, linktype, &[]));
            data.extend_from_slice(&pcapng_packet(true, 0, 0, &packet, None));
            fs::write(&path, data).expect("write");
            assert!(read_pcap(&path).is_empty(), "linktype {linktype}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_adds_the_pcapng_timestamp_offset() {
        let dir = temp_dir("tsoffset");
        let path = dir.join("a.pcapng");
        let body = beacon_body();
        let mut offset_value = Vec::new();
        push_i64(&mut offset_value, 1000, true);
        let tsoffset = pcapng_option(true, PCAPNG_IF_TSOFFSET, &offset_value);
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(
            true,
            LINKTYPE_IEEE802_11 as u16,
            &tsoffset,
        ));
        data.extend_from_slice(&pcapng_packet(true, 0, 250_000, &body, None));
        fs::write(&path, data).expect("write");
        let frames = read_pcap(&path);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].1, 1000.25);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_strips_the_fcs_of_a_classic_pcap_link_type() {
        let dir = temp_dir("classic-fcs");
        let path = dir.join("a.pcap");
        let body = beacon_body();
        let fcs_words = 2u32;
        let linktype_field = (fcs_words << 28) | PCAP_LINKTYPE_FCS_PRESENT | LINKTYPE_IEEE802_11;
        let mut packet = body.clone();
        packet.extend_from_slice(b"FCS!");
        let records = [(packet, body.len() as u32 + 4)];
        fs::write(&path, classic_pcap(linktype_field, &records)).expect("write");
        assert_eq!(frames_of(&path), vec![body]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_strips_the_fcs_of_a_pcapng_interface() {
        let dir = temp_dir("pcapng-fcs");
        let path = dir.join("a.pcapng");
        let body = beacon_body();
        let fcslen = pcapng_option(true, PCAPNG_IF_FCSLEN, &[32]);
        let mut packet = body.clone();
        packet.extend_from_slice(b"FCS!");
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(true, LINKTYPE_IEEE802_11 as u16, &fcslen));
        data.extend_from_slice(&pcapng_packet(true, 0, 0, &packet, None));
        fs::write(&path, data).expect("write");
        assert_eq!(frames_of(&path), vec![body]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_yields_nothing_for_other_link_types() {
        let dir = temp_dir("other-linktype");
        let path = dir.join("a.pcapng");
        let body = beacon_body();
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(true, 1, &[]));
        data.extend_from_slice(&pcapng_packet(true, 0, 0, &body, None));
        fs::write(&path, data).expect("write");
        assert!(read_pcap(&path).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_skips_records_and_packets_cut_by_the_snaplen() {
        let dir = temp_dir("snaplen");
        let body = beacon_body();
        let classic = dir.join("a.pcap");
        let records = [(body.clone(), body.len() as u32 + 4), (b"NEXT".to_vec(), 4)];
        fs::write(&classic, classic_pcap(LINKTYPE_IEEE802_11, &records)).expect("write");
        assert_eq!(frames_of(&classic), vec![b"NEXT".to_vec()]);

        let pcapng_path = dir.join("b.pcapng");
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(true, LINKTYPE_IEEE802_11 as u16, &[]));
        data.extend_from_slice(&pcapng_packet(true, 0, 0, &body, Some(body.len() as u32 + 4)));
        fs::write(&pcapng_path, data).expect("write");
        assert!(read_pcap(&pcapng_path).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_reads_multiple_linktype_interfaces_from_one_file() {
        let dir = temp_dir("multi-if");
        let path = dir.join("a.pcapng");
        let body = beacon_body();
        let mut prism = Vec::new();
        push_u32(&mut prism, 0x41, true);
        push_u32(&mut prism, 144, true);
        prism.extend(std::iter::repeat_n(0u8, 136));
        let mut radiotap = Vec::new();
        radiotap.push(0);
        radiotap.push(0);
        push_u16(&mut radiotap, 8, true);
        push_u32(&mut radiotap, 0, true);
        let mut prism_packet = prism;
        prism_packet.extend_from_slice(&body);
        let mut radiotap_packet = radiotap;
        radiotap_packet.extend_from_slice(&body);
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(true, LINKTYPE_IEEE802_11 as u16, &[]));
        data.extend_from_slice(&pcapng_interface_block(true, LINKTYPE_PRISM_HEADER as u16, &[]));
        data.extend_from_slice(&pcapng_interface_block(
            true,
            LINKTYPE_IEEE802_11_RADIOTAP as u16,
            &[],
        ));
        data.extend_from_slice(&pcapng_packet(true, 0, 0, &body, None));
        data.extend_from_slice(&pcapng_packet(true, 1, 0, &prism_packet, None));
        data.extend_from_slice(&pcapng_packet(true, 2, 0, &radiotap_packet, None));
        fs::write(&path, data).expect("write");
        assert_eq!(frames_of(&path), vec![body.clone(), body.clone(), body]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_tolerates_timestamp_extremes() {
        let dir = temp_dir("ts-extremes");
        let body = beacon_body();
        // A u32::MAX second field plus a half second stays finite and exact.
        let mut huge = Vec::new();
        push_u32(&mut huge, PCAP_MAGIC, true);
        push_u16(&mut huge, 2, true);
        push_u16(&mut huge, 4, true);
        push_u32(&mut huge, 0, true);
        push_u32(&mut huge, 0, true);
        push_u32(&mut huge, SNAPLEN, true);
        push_u32(&mut huge, LINKTYPE_IEEE802_11, true);
        push_u32(&mut huge, u32::MAX, true);
        push_u32(&mut huge, 500_000, true);
        push_u32(&mut huge, body.len() as u32, true);
        push_u32(&mut huge, body.len() as u32, true);
        huge.extend_from_slice(&body);
        let frames = pcap_frames(&huge);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].1, 4_294_967_295.5);
        // A fraction beyond the unit simply adds whole seconds (baseline
        // tolerance: the fraction field is never validated).
        let mut odd = classic_pcap(LINKTYPE_IEEE802_11, &[]);
        push_u32(&mut odd, 100, true);
        push_u32(&mut odd, 2_500_000, true);
        push_u32(&mut odd, body.len() as u32, true);
        push_u32(&mut odd, body.len() as u32, true);
        odd.extend_from_slice(&body);
        let frames = pcap_frames(&odd);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].1, 102.5);
        // A negative pcapng timestamp offset subtracts from the epoch time.
        let mut offset_value = Vec::new();
        push_i64(&mut offset_value, -1000, true);
        let tsoffset = pcapng_option(true, PCAPNG_IF_TSOFFSET, &offset_value);
        let mut data = Vec::new();
        data.extend_from_slice(&pcapng_section(true));
        data.extend_from_slice(&pcapng_interface_block(
            true,
            LINKTYPE_IEEE802_11 as u16,
            &tsoffset,
        ));
        data.extend_from_slice(&pcapng_packet(true, 0, 250_000, &body, None));
        let frames = pcap_frames(&data);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].1, -999.75);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_yields_zero_length_packets() {
        let dir = temp_dir("zero-len");
        let records = [(Vec::new(), 0)];
        let data = classic_pcap(LINKTYPE_IEEE802_11, &records);
        let frames = pcap_frames(&data);
        assert_eq!(frames.len(), 1);
        assert!(frames[0].0.is_empty());
        assert_eq!(frames[0].1, 100.0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_pcap_of_missing_or_short_files_is_empty() {
        let dir = temp_dir("unreadable");
        let missing = read_pcap(&dir.join("nope.pcap"));
        assert!(missing.is_empty());
        let short = dir.join("short.pcap");
        fs::write(&short, [0u8; 10]).expect("write");
        assert!(read_pcap(&short).is_empty());
        assert!(pcap_frames(&[0u8; 3]).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
