//! Builders for synthetic pcap/pcapng data used by the porting tests.
//!
//! Everything here is test-only: the builders produce exactly the block
//! layouts the real parsers expect, so the tests do not depend on any capture
//! file being present.

/// Appends `value` in the given byte order.
pub fn push_u32(out: &mut Vec<u8>, value: u32, little: bool) {
    let bytes = if little { value.to_le_bytes() } else { value.to_be_bytes() };
    out.extend_from_slice(&bytes);
}

/// Appends `value` in the given byte order.
pub fn push_u16(out: &mut Vec<u8>, value: u16, little: bool) {
    let bytes = if little { value.to_le_bytes() } else { value.to_be_bytes() };
    out.extend_from_slice(&bytes);
}

/// Appends `value` in the given byte order.
pub fn push_i64(out: &mut Vec<u8>, value: i64, little: bool) {
    let bytes = if little { value.to_le_bytes() } else { value.to_be_bytes() };
    out.extend_from_slice(&bytes);
}

/// One pcapng block: type, total length, padded body, trailing length.
pub fn block(little: bool, block_type: u32, body: &[u8]) -> Vec<u8> {
    let pad = (4 - body.len() % 4) % 4;
    let length = (12 + body.len() + pad) as u32;
    let mut out = Vec::with_capacity(length as usize);
    push_u32(&mut out, block_type, little);
    push_u32(&mut out, length, little);
    out.extend_from_slice(body);
    out.extend(std::iter::repeat_n(0u8, pad));
    push_u32(&mut out, length, little);
    out
}

/// Section Header Block carrying the byte-order magic and an unknown section
/// length.
pub fn section(little: bool) -> Vec<u8> {
    let mut body = Vec::new();
    push_u32(&mut body, 0x1A2B3C4D, little);
    push_u16(&mut body, 1, little);
    push_u16(&mut body, 0, little);
    push_i64(&mut body, -1, little);
    block(little, 0x0A0D0D0A, &body)
}

/// Interface Description Block. When `tsresol_micro` is set the
/// `if_tsresol` option (9) makes timestamps microsecond units.
pub fn interface(little: bool, linktype: u16, tsresol_micro: bool) -> Vec<u8> {
    let mut body = Vec::new();
    push_u16(&mut body, linktype, little);
    push_u16(&mut body, 0, little);
    push_u32(&mut body, 65535, little);
    if tsresol_micro {
        let mut option = Vec::new();
        push_u16(&mut option, 9, little); // if_tsresol
        push_u16(&mut option, 1, little);
        option.push(6);
        option.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&option);
    }
    block(little, 1, &body)
}

/// Enhanced Packet Block; `timestamp` is expressed in the interface's units
/// (microseconds when the interface declares `if_tsresol` 9).
pub fn epb(little: bool, interface_id: u32, timestamp: u64, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    push_u32(&mut body, interface_id, little);
    push_u32(&mut body, (timestamp >> 32) as u32, little);
    push_u32(&mut body, (timestamp & 0xFFFF_FFFF) as u32, little);
    push_u32(&mut body, data.len() as u32, little);
    push_u32(&mut body, data.len() as u32, little);
    body.extend_from_slice(data);
    block(little, 6, &body)
}

/// Classic pcap file with `(seconds, microseconds, data)` records.
pub fn classic_pcap(little: bool, linktype: u32, records: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, 0xA1B2C3D4, little);
    push_u16(&mut out, 2, little);
    push_u16(&mut out, 4, little);
    push_u32(&mut out, 0, little);
    push_u32(&mut out, 0, little);
    push_u32(&mut out, 65535, little);
    push_u32(&mut out, linktype, little);
    for (seconds, fraction, data) in records {
        push_u32(&mut out, *seconds, little);
        push_u32(&mut out, *fraction, little);
        push_u32(&mut out, data.len() as u32, little);
        push_u32(&mut out, data.len() as u32, little);
        out.extend_from_slice(data);
    }
    out
}

/// A usbmon-style payload at the offsets `peek_frame.py` reads: bytes 8..=13
/// are evt/xfer/ep/dev/bus, 40..=47 an optional setup packet and 64.. the
/// payload. Everything before byte 64 is zero otherwise.
pub fn usbmon_frame(
    evt: u8,
    xfer: u8,
    ep: u8,
    dev: u8,
    bus: u16,
    setup: Option<[u8; 8]>,
    payload: &[u8],
) -> Vec<u8> {
    let mut data = vec![0u8; 64 + payload.len()];
    data[8] = evt;
    data[9] = xfer;
    data[10] = ep;
    data[11] = dev;
    data[12..14].copy_from_slice(&bus.to_le_bytes());
    if let Some(setup) = setup {
        data[40..48].copy_from_slice(&setup);
    }
    data[64..].copy_from_slice(payload);
    data
}
