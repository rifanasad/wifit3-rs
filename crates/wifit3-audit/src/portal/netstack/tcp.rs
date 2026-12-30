//! TCP parsing and building for the portal twin's data path.

use super::ip::ip_checksum;

pub const PROTO_TCP: u8 = 6;
pub const TCP_WINDOW: u16 = 65535;

pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_SYN: u8 = 0x02;
pub const FLAG_RST: u8 = 0x04;
pub const FLAG_PSH: u8 = 0x08;
pub const FLAG_ACK: u8 = 0x10;

/// A parsed TCP segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSegment {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload: Vec<u8>,
}

/// Parse a TCP header + payload, or `None` when malformed.
pub fn parse_tcp(buf: &[u8]) -> Option<TcpSegment> {
    if buf.len() < 20 {
        return None;
    }
    let src_port = u16::from_be_bytes([buf[0], buf[1]]);
    let dst_port = u16::from_be_bytes([buf[2], buf[3]]);
    let seq = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let ack = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let data_offset = (buf[12] >> 4) as usize;
    if data_offset < 5 || buf.len() < data_offset * 4 {
        return None;
    }
    Some(TcpSegment {
        src_port,
        dst_port,
        seq,
        ack,
        flags: buf[13],
        payload: buf[data_offset * 4..].to_vec(),
    })
}

/// Build a TCP segment with checksum.
// The baseline's signature is exactly these eight values.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp(
    src_ip: &[u8],
    dst_ip: &[u8],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let data_offset: u8 = 5 << 4;
    let mut header = Vec::with_capacity(20);
    header.extend_from_slice(&src_port.to_be_bytes());
    header.extend_from_slice(&dst_port.to_be_bytes());
    header.extend_from_slice(&seq.to_be_bytes());
    header.extend_from_slice(&ack.to_be_bytes());
    header.extend_from_slice(&[data_offset, flags]);
    header.extend_from_slice(&TCP_WINDOW.to_be_bytes());
    header.extend_from_slice(&[0, 0]); // checksum placeholder
    header.extend_from_slice(&[0, 0]); // urgent pointer

    let mut pseudo = Vec::with_capacity(12);
    pseudo.extend_from_slice(src_ip);
    pseudo.extend_from_slice(dst_ip);
    pseudo.push(0);
    pseudo.push(PROTO_TCP);
    pseudo.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    let checksum = ip_checksum(&[pseudo.as_slice(), &header, payload].concat());
    let checksum = if checksum == 0 { 0xFFFF } else { checksum };

    let mut out = header;
    out[16..18].copy_from_slice(&checksum.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tcp_rejects_short_and_bad_offset() {
        assert!(parse_tcp(&[0u8; 19]).is_none());
        let mut buf = [0u8; 20];
        buf[12] = 0x40; // data_offset = 4 (< 5)
        assert!(parse_tcp(&buf).is_none());
    }

    #[test]
    fn build_then_parse_roundtrips() {
        let src_ip = [10, 42, 42, 1];
        let dst_ip = [10, 42, 42, 2];
        let payload = b"HTTP/1.1 200 OK";
        let pkt = build_tcp(&src_ip, &dst_ip, 80, 12345, 1000, 2000, FLAG_SYN | FLAG_ACK, payload);
        let parsed = parse_tcp(&pkt).expect("parse");
        assert_eq!(parsed.src_port, 80);
        assert_eq!(parsed.dst_port, 12345);
        assert_eq!(parsed.seq, 1000);
        assert_eq!(parsed.ack, 2000);
        assert_eq!(parsed.flags, FLAG_SYN | FLAG_ACK);
        assert_eq!(parsed.payload, payload);
    }
}
