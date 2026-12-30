//! UDP parsing and building for the portal twin's data path.

use super::ip::ip_checksum;

const PROTO_UDP: u8 = 17;

/// A parsed UDP datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Udp {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

/// Parse a UDP header + payload, or `None` when the datagram is too short
/// or its declared length disagrees with the buffer.
pub fn parse_udp(buf: &[u8]) -> Option<Udp> {
    if buf.len() < 8 {
        return None;
    }
    let src_port = u16::from_be_bytes([buf[0], buf[1]]);
    let dst_port = u16::from_be_bytes([buf[2], buf[3]]);
    let length = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    if length < 8 || length > buf.len() {
        return None;
    }
    Some(Udp { src_port, dst_port, payload: buf[8..length].to_vec() })
}

/// Build a UDP datagram with checksum, addressed for delivery from `src_ip:src_port`
/// to `dst_ip:dst_port`.
pub fn build_udp(
    src_ip: &[u8],
    src_port: u16,
    dst_ip: &[u8],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let length: u16 = (8 + payload.len()) as u16;
    let mut header = Vec::with_capacity(8);
    header.extend_from_slice(&src_port.to_be_bytes());
    header.extend_from_slice(&dst_port.to_be_bytes());
    header.extend_from_slice(&length.to_be_bytes());
    header.extend_from_slice(&[0, 0]); // checksum placeholder

    let mut pseudo = Vec::with_capacity(12);
    pseudo.extend_from_slice(src_ip);
    pseudo.extend_from_slice(dst_ip);
    pseudo.push(0);
    pseudo.push(PROTO_UDP);
    pseudo.extend_from_slice(&length.to_be_bytes());
    let checksum = ip_checksum(&[pseudo.as_slice(), &header, payload].concat());
    let checksum = if checksum == 0 { 0xFFFF } else { checksum };

    let mut out = header;
    out[6..8].copy_from_slice(&checksum.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_udp_rejects_short_and_bad_length() {
        assert!(parse_udp(&[0u8; 7]).is_none());
        let mut buf = [0u8; 8];
        buf[4..6].copy_from_slice(&(9u16).to_be_bytes()); // length > buffer
        assert!(parse_udp(&buf).is_none());
    }

    #[test]
    fn build_then_parse_roundtrips() {
        let src_ip = [10, 42, 42, 1];
        let dst_ip = [10, 42, 42, 2];
        let payload = b"dns-query";
        let pkt = build_udp(&src_ip, 67, &dst_ip, 68, payload);
        let parsed = parse_udp(&pkt).expect("parse");
        assert_eq!(parsed.src_port, 67);
        assert_eq!(parsed.dst_port, 68);
        assert_eq!(parsed.payload, payload);
    }
}
