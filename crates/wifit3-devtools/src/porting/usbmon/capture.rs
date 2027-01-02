//! Native pcap/pcapng frame reader for usbmon captures.
//!
//! Replaces `tshark -T fields -e frame.number -e frame.time_epoch` and the
//! display filters the Python replay baselines rely on: every packet record
//! is returned with its 1-based frame number, capture epoch and raw usbmon
//! record bytes. Both classic pcap (microsecond and nanosecond magic, both
//! byte orders) and pcapng (SHB/IDB/EPB, both byte orders, `if_tsresol` and
//! `if_tsoffset`) are supported. Only usbmon link types 189 (USB_LINUX) and
//! 220 (USB_LINUX_MMAPPED) are accepted; other link types return
//! [`UsbmonError::UnsupportedLinktype`] instead of silently misparsing.

use super::UsbmonError;

const LINKTYPE_USB_LINUX: u32 = 189;
const LINKTYPE_USB_LINUX_MMAPPED: u32 = 220;
const PCAP_MAGIC: u32 = 0xA1B2_C3D4;
const PCAP_MAGIC_NS: u32 = 0xA1B2_3C4D;
const PCAPNG_SHB: u32 = 0x0A0D_0D0A;
const PCAPNG_IDB: u32 = 1;
const PCAPNG_EPB: u32 = 6;
const PCAPNG_BOM: u32 = 0x1A2B_3C4D;
const PCAPNG_IF_TSRESOL: u16 = 9;
const PCAPNG_IF_TSOFFSET: u16 = 14;

/// One capture record before usbmon decoding.
#[derive(Debug, Clone, PartialEq)]
pub struct RawFrame {
    /// 1-based position across all packet records of the capture.
    pub number: usize,
    /// Capture timestamp in epoch seconds.
    pub epoch: f64,
    /// Record payload (for usbmon: the 64-byte `mon_bin_hdr` plus data).
    pub data: Vec<u8>,
}

fn malformed(offset: usize, reason: &'static str) -> UsbmonError {
    UsbmonError::MalformedCapture { offset, reason }
}

fn check_linktype(linktype: u32) -> Result<(), UsbmonError> {
    if linktype == LINKTYPE_USB_LINUX || linktype == LINKTYPE_USB_LINUX_MMAPPED {
        Ok(())
    } else {
        Err(UsbmonError::UnsupportedLinktype { linktype })
    }
}

fn read_u16(data: &[u8], offset: usize, little: bool) -> u16 {
    let bytes = [data[offset], data[offset + 1]];
    if little { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) }
}

fn read_u32(data: &[u8], offset: usize, little: bool) -> u32 {
    let bytes = [data[offset], data[offset + 1], data[offset + 2], data[offset + 3]];
    if little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) }
}

fn read_i64(data: &[u8], offset: usize, little: bool) -> i64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&data[offset..offset + 8]);
    if little { i64::from_le_bytes(bytes) } else { i64::from_be_bytes(bytes) }
}

/// Parses a capture (pcap or pcapng) into raw packet records.
pub fn parse_frames(data: &[u8]) -> Result<Vec<RawFrame>, UsbmonError> {
    if data.len() >= 4 && data[..4] == PCAPNG_SHB.to_le_bytes() {
        parse_pcapng(data)
    } else {
        parse_pcap(data)
    }
}

fn parse_pcap(data: &[u8]) -> Result<Vec<RawFrame>, UsbmonError> {
    if data.len() < 24 {
        return Err(malformed(0, "classic pcap header shorter than 24 bytes"));
    }
    let magic = &data[..4];
    let (little, units) = if *magic == PCAP_MAGIC.to_le_bytes() {
        (true, 1_000_000.0)
    } else if *magic == PCAP_MAGIC.to_be_bytes() {
        (false, 1_000_000.0)
    } else if *magic == PCAP_MAGIC_NS.to_le_bytes() {
        (true, 1_000_000_000.0)
    } else if *magic == PCAP_MAGIC_NS.to_be_bytes() {
        (false, 1_000_000_000.0)
    } else {
        return Err(malformed(0, "unknown pcap magic (not pcap/pcapng)"));
    };
    check_linktype(read_u32(data, 20, little) & 0xFFFF)?;

    let mut frames = Vec::new();
    let mut offset = 24usize;
    while offset < data.len() {
        if offset + 16 > data.len() {
            return Err(malformed(offset, "truncated pcap record header"));
        }
        let seconds = read_u32(data, offset, little) as f64;
        let fraction = read_u32(data, offset + 4, little) as f64;
        let incl_len = read_u32(data, offset + 8, little) as usize;
        offset += 16;
        if offset + incl_len > data.len() {
            return Err(UsbmonError::TruncatedRecord {
                frame: frames.len() + 1,
                needed: offset + incl_len - data.len(),
            });
        }
        frames.push(RawFrame {
            number: frames.len() + 1,
            epoch: seconds + fraction / units,
            data: data[offset..offset + incl_len].to_vec(),
        });
        offset += incl_len;
    }
    Ok(frames)
}

struct PcapngInterface {
    units_per_second: f64,
    ts_offset: f64,
}

fn parse_options(little: bool, body: &[u8], iface: &mut PcapngInterface) {
    let mut offset = 8usize;
    while offset + 4 <= body.len() {
        let code = read_u16(body, offset, little);
        let length = read_u16(body, offset + 2, little) as usize;
        if code == 0 {
            break;
        }
        let value_offset = offset + 4;
        if value_offset + length > body.len() {
            break;
        }
        if code == PCAPNG_IF_TSRESOL && length == 1 {
            let value = body[value_offset];
            iface.units_per_second = if value & 0x80 != 0 {
                2f64.powi((value & 0x7f) as i32)
            } else {
                10f64.powi(value as i32)
            };
        } else if code == PCAPNG_IF_TSOFFSET && length == 8 {
            iface.ts_offset = read_i64(body, value_offset, little) as f64;
        }
        offset = value_offset + length.div_ceil(4) * 4;
    }
}

fn parse_pcapng(data: &[u8]) -> Result<Vec<RawFrame>, UsbmonError> {
    let mut frames = Vec::new();
    let mut interfaces: Vec<PcapngInterface> = Vec::new();
    let mut little = true;
    let mut first = true;
    let mut offset = 0usize;

    while offset < data.len() {
        if offset + 12 > data.len() {
            return Err(malformed(offset, "truncated pcapng block header"));
        }
        let is_shb = data[offset..offset + 4] == PCAPNG_SHB.to_le_bytes();
        if is_shb {
            let bom = &data[offset + 8..offset + 12];
            if bom == PCAPNG_BOM.to_le_bytes() {
                little = true;
            } else if bom == PCAPNG_BOM.to_be_bytes() {
                little = false;
            } else {
                return Err(malformed(offset, "bad pcapng byte-order magic"));
            }
        } else if first {
            return Err(malformed(offset, "capture is not pcapng"));
        }
        first = false;
        let block_type = read_u32(data, offset, little);
        let block_len = read_u32(data, offset + 4, little) as usize;
        if block_len < 12 || offset + block_len > data.len() {
            return Err(malformed(offset, "invalid pcapng block length"));
        }
        let body = &data[offset + 8..offset + block_len - 4];
        if block_type == PCAPNG_SHB {
            interfaces.clear();
        } else if block_type == PCAPNG_IDB {
            if body.len() < 8 {
                return Err(malformed(offset, "pcapng IDB shorter than 8 bytes"));
            }
            let linktype = u32::from(read_u16(body, 0, little));
            check_linktype(linktype)?;
            let mut iface = PcapngInterface { units_per_second: 1_000_000.0, ts_offset: 0.0 };
            parse_options(little, body, &mut iface);
            interfaces.push(iface);
        } else if block_type == PCAPNG_EPB {
            if body.len() < 20 {
                return Err(malformed(offset, "pcapng EPB shorter than 20 bytes"));
            }
            let interface_id = read_u32(body, 0, little) as usize;
            let ts_high = u64::from(read_u32(body, 4, little));
            let ts_low = u64::from(read_u32(body, 8, little));
            let cap_len = read_u32(body, 12, little) as usize;
            if 20 + cap_len > body.len() {
                return Err(UsbmonError::TruncatedRecord {
                    frame: frames.len() + 1,
                    needed: 20 + cap_len - body.len(),
                });
            }
            let iface = interfaces
                .get(interface_id)
                .ok_or_else(|| malformed(offset, "EPB references an unknown interface"))?;
            let combined = (ts_high << 32) | ts_low;
            frames.push(RawFrame {
                number: frames.len() + 1,
                epoch: iface.ts_offset + combined as f64 / iface.units_per_second,
                data: body[20..20 + cap_len].to_vec(),
            });
        }
        offset += block_len;
    }
    Ok(frames)
}
