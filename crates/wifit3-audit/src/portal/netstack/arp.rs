//! ARP parsing and building for the portal twin's data path.

/// A parsed ARP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arp {
    pub oper: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: [u8; 4],
    pub target_mac: [u8; 6],
    pub target_ip: [u8; 4],
}

/// Parse an ARP packet, or `None` when malformed.
pub fn parse_arp(buf: &[u8]) -> Option<Arp> {
    if buf.len() < 28 {
        return None;
    }
    let htype = u16::from_be_bytes([buf[0], buf[1]]);
    let ptype = u16::from_be_bytes([buf[2], buf[3]]);
    let hlen = buf[4];
    let plen = buf[5];
    let oper = u16::from_be_bytes([buf[6], buf[7]]);
    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
        return None;
    }
    let mut sender_mac = [0u8; 6];
    sender_mac.copy_from_slice(&buf[8..14]);
    let mut sender_ip = [0u8; 4];
    sender_ip.copy_from_slice(&buf[14..18]);
    let mut target_mac = [0u8; 6];
    target_mac.copy_from_slice(&buf[18..24]);
    let mut target_ip = [0u8; 4];
    target_ip.copy_from_slice(&buf[24..28]);
    Some(Arp { oper, sender_mac, sender_ip, target_mac, target_ip })
}

/// Build an ARP "is-at" reply: `our_mac` owns `our_ip`.
pub fn build_arp_reply(
    our_mac: &[u8],
    our_ip: &[u8],
    sender_mac: &[u8],
    sender_ip: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(28);
    out.extend_from_slice(&[0, 1]); // htype = Ethernet
    out.extend_from_slice(&[0x08, 0]); // ptype = IPv4
    out.push(6); // hlen
    out.push(4); // plen
    out.extend_from_slice(&[0, 2]); // oper = reply
    out.extend_from_slice(our_mac);
    out.extend_from_slice(our_ip);
    out.extend_from_slice(sender_mac);
    out.extend_from_slice(sender_ip);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_arp_rejects_short_and_wrong_type() {
        assert!(parse_arp(&[0u8; 27]).is_none());
        let mut buf = [0u8; 28];
        buf[2..4].copy_from_slice(&[0x08, 0x06]); // wrong ptype (ARP, not IPv4)
        assert!(parse_arp(&buf).is_none());
    }

    #[test]
    fn build_then_parse_roundtrips() {
        let our_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let our_ip = [10, 42, 42, 1];
        let sender_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let sender_ip = [10, 42, 42, 2];
        let pkt = build_arp_reply(&our_mac, &our_ip, &sender_mac, &sender_ip);
        let parsed = parse_arp(&pkt).expect("parse");
        assert_eq!(parsed.oper, 2);
        // An is-at reply: the sender is us, the target is the requester.
        assert_eq!(parsed.sender_mac, our_mac);
        assert_eq!(parsed.sender_ip, our_ip);
        assert_eq!(parsed.target_mac, sender_mac);
        assert_eq!(parsed.target_ip, sender_ip);
    }
}
