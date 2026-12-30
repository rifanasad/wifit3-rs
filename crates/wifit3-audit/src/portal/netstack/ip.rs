//! IPv4 parsing and building for the portal twin's data path.

use std::fmt;

const TTL: u8 = 64;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

/// The standard RFC 1071 one's-complement 16-bit checksum.
pub fn ip_checksum(data: &[u8]) -> u16 {
    let mut padded;
    let data = if data.len() % 2 == 1 {
        padded = data.to_vec();
        padded.push(0);
        padded.as_slice()
    } else {
        data
    };
    let mut total: u32 = 0;
    for i in (0..data.len()).step_by(2) {
        total += (data[i] as u32) << 8 | data[i + 1] as u32;
    }
    total = (total >> 16) + (total & 0xFFFF);
    while total >> 16 != 0 {
        total = (total >> 16) + (total & 0xFFFF);
    }
    (!total & 0xFFFF) as u16
}

/// A parsed IPv4 datagram: header fields plus payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4 {
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub proto: u8,
    pub payload: Vec<u8>,
}

impl fmt::Display for Ipv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{} -> {}.{}.{}.{} proto={}",
            self.src[0],
            self.src[1],
            self.src[2],
            self.src[3],
            self.dst[0],
            self.dst[1],
            self.dst[2],
            self.dst[3],
            self.proto
        )
    }
}

/// Parse an IPv4 header + payload, or `None` when the datagram is too short,
/// fragmented, or its header length / total length disagree with the buffer.
pub fn parse_ipv4(buf: &[u8]) -> Option<Ipv4> {
    if buf.len() < 20 {
        return None;
    }
    let ver_ihl = buf[0];
    if ver_ihl >> 4 != 4 {
        return None;
    }
    let ihl = (ver_ihl & 0x0F) as usize;
    if ihl < 5 || buf.len() < ihl * 4 {
        return None;
    }
    let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if total_len < ihl * 4 || total_len > buf.len() {
        return None;
    }
    if u16::from_be_bytes([buf[6], buf[7]]) & 0x3FFF != 0 {
        // MF set or fragment offset: not reassembled
        return None;
    }
    Some(Ipv4 {
        src: [buf[12], buf[13], buf[14], buf[15]],
        dst: [buf[16], buf[17], buf[18], buf[19]],
        proto: buf[9],
        payload: buf[ihl * 4..total_len].to_vec(),
    })
}

/// Build an IPv4 datagram: `20-byte header + payload`, checksummed.
pub fn build_ipv4(src: &[u8], dst: &[u8], proto: u8, payload: &[u8], ident: u16) -> Vec<u8> {
    let total_len: u16 = (20 + payload.len()) as u16;
    let mut header = Vec::with_capacity(20);
    header.extend_from_slice(&[
        0x45, // version + IHL
        0,    // DSCP + ECN
    ]);
    header.extend_from_slice(&total_len.to_be_bytes());
    header.extend_from_slice(&ident.to_be_bytes());
    header.extend_from_slice(&[0, 0]); // flags + fragment offset
    header.extend_from_slice(&[TTL, proto, 0, 0]); // checksum placeholder
    header.extend_from_slice(src);
    header.extend_from_slice(dst);
    let checksum = ip_checksum(&header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    let mut out = header;
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_matches_baseline() {
        // The baseline's `ip_checksum(b"")` = 0xFFFF
        assert_eq!(ip_checksum(&[]), 0xFFFF);
        // Verified against the Python baseline: even-length input, no padding.
        assert_eq!(ip_checksum(b"1234567890"), 0xF5FA);
    }

    #[test]
    fn parse_ipv4_rejects_short_and_wrong_version() {
        assert!(parse_ipv4(&[0u8; 19]).is_none());
        // Version 5, not 4.
        assert!(
            parse_ipv4(&[0x55, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_none()
        );
    }

    #[test]
    fn parse_ipv4_rejects_fragments() {
        // MF flag set
        let mut buf = [0u8; 20];
        buf[0] = 0x45;
        buf[2] = 20;
        buf[6] = 0x20; // MF
        assert!(parse_ipv4(&buf).is_none());
    }

    #[test]
    fn build_then_parse_roundtrips() {
        let src = [10, 42, 42, 1];
        let dst = [10, 42, 42, 2];
        let payload = b"hello";
        let pkt = build_ipv4(&src, &dst, PROTO_UDP, payload, 1);
        let parsed = parse_ipv4(&pkt).expect("parse");
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.proto, PROTO_UDP);
        assert_eq!(parsed.payload, payload);
    }
}
