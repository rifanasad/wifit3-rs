//! DHCP parsing and building for the portal twin's data path.

pub const DHCP_OFFER: u8 = 2;
pub const DHCP_DECLINE: u8 = 4;
pub const DHCP_ACK: u8 = 5;
pub const DHCP_NAK: u8 = 6;
pub const DHCP_RELEASE: u8 = 7;
pub const DHCP_INFORM: u8 = 8;

pub const OP_BOOTREQUEST: u8 = 1;
pub const OP_BOOTREPLY: u8 = 2;

pub const OPT_MASK: u8 = 1;
pub const OPT_ROUTER: u8 = 3;
pub const OPT_DNS: u8 = 6;
pub const OPT_REQ_IP: u8 = 50;
pub const OPT_LEASE: u8 = 51;
pub const OPT_MSG_TYPE: u8 = 53;
pub const OPT_SERVER_ID: u8 = 54;
pub const OPT_CAPTIVE_PORTAL: u8 = 114;
pub const OPT_END: u8 = 255;
pub const DHCP_MAGIC: &[u8] = b"\x63\x82\x53\x63";

/// A parsed DHCP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcp {
    pub op: u8,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: [u8; 4],
    pub chaddr: [u8; 6],
    pub msg_type: Option<u8>,
    pub requested_ip: Option<[u8; 4]>,
}

/// Parse a DHCP request, or `None` when malformed.
pub fn parse_dhcp(buf: &[u8]) -> Option<Dhcp> {
    if buf.len() < 240 {
        return None;
    }
    if &buf[236..240] != DHCP_MAGIC {
        return None;
    }
    let mut msg_type: Option<u8> = None;
    let mut requested_ip: Option<[u8; 4]> = None;
    let mut ptr = 240;
    while ptr + 1 < buf.len() {
        let code = buf[ptr];
        if code == OPT_END {
            break;
        }
        if code == 0 {
            // pad
            ptr += 1;
            continue;
        }
        if ptr + 2 > buf.len() {
            break;
        }
        let length = buf[ptr + 1] as usize;
        if ptr + 2 + length > buf.len() {
            break;
        }
        let value = &buf[ptr + 2..ptr + 2 + length];
        if code == OPT_MSG_TYPE && !value.is_empty() {
            msg_type = Some(value[0]);
        } else if code == OPT_REQ_IP && value.len() == 4 {
            let mut rip = [0u8; 4];
            rip.copy_from_slice(value);
            requested_ip = Some(rip);
        }
        ptr += 2 + length;
    }
    let mut ciaddr = [0u8; 4];
    ciaddr.copy_from_slice(&buf[12..16]);
    let mut chaddr = [0u8; 6];
    chaddr.copy_from_slice(&buf[28..34]);
    Some(Dhcp {
        op: buf[0],
        xid: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        flags: u16::from_be_bytes([buf[10], buf[11]]),
        ciaddr,
        chaddr,
        msg_type,
        requested_ip,
    })
}

/// One DHCP option: `(code, value)`.
fn dhcp_opt(code: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + value.len());
    out.push(code);
    out.push(value.len() as u8);
    out.extend_from_slice(value);
    out
}

/// Build a DHCP BOOTREPLY with the offered/acked address and router config.
// The baseline's signature is exactly these nine values.
#[allow(clippy::too_many_arguments)]
pub fn build_dhcp_reply(
    msg_type: u8,
    client: &Dhcp,
    yiaddr: &[u8],
    server_ip: &[u8],
    netmask: &[u8],
    router: &[u8],
    dns: &[u8],
    lease_s: u32,
    captive_url: &[u8],
) -> Vec<u8> {
    let mut chaddr = [0u8; 16];
    chaddr[..6].copy_from_slice(&client.chaddr);
    let mut out = Vec::with_capacity(300);
    out.push(OP_BOOTREPLY); // op
    out.push(1); // htype
    out.push(6); // hlen
    out.push(0); // hops
    out.extend_from_slice(&client.xid.to_be_bytes()); // xid
    out.extend_from_slice(&[0, 0]); // secs
    out.extend_from_slice(&client.flags.to_be_bytes()); // flags
    out.extend_from_slice(&[0, 0, 0, 0]); // ciaddr (zero in reply)
    out.extend_from_slice(yiaddr); // yiaddr
    out.extend_from_slice(&[0, 0, 0, 0]); // siaddr
    out.extend_from_slice(&[0, 0, 0, 0]); // giaddr
    out.extend_from_slice(&chaddr); // chaddr (16 bytes)
    out.extend_from_slice(&[0u8; 64]); // sname
    out.extend_from_slice(&[0u8; 128]); // file
    out.extend_from_slice(DHCP_MAGIC); // magic cookie
    out.extend_from_slice(&dhcp_opt(OPT_MSG_TYPE, &[msg_type]));
    out.extend_from_slice(&dhcp_opt(OPT_MASK, netmask));
    out.extend_from_slice(&dhcp_opt(OPT_ROUTER, router));
    out.extend_from_slice(&dhcp_opt(OPT_DNS, dns));
    out.extend_from_slice(&dhcp_opt(OPT_LEASE, &lease_s.to_be_bytes()));
    out.extend_from_slice(&dhcp_opt(OPT_SERVER_ID, server_ip));
    if !captive_url.is_empty() {
        out.extend_from_slice(&dhcp_opt(OPT_CAPTIVE_PORTAL, captive_url));
    }
    out.push(OPT_END);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dhcp_rejects_short_and_bad_magic() {
        assert!(parse_dhcp(&[0u8; 239]).is_none());
        let mut buf = [0u8; 240];
        buf[236..240].copy_from_slice(b"\x00\x00\x00\x00"); // bad magic
        assert!(parse_dhcp(&buf).is_none());
    }

    #[test]
    fn parse_dhcp_extracts_fields() {
        let mut buf = [0u8; 300];
        buf[0] = OP_BOOTREQUEST;
        buf[4..8].copy_from_slice(&0x12345678u32.to_be_bytes());
        buf[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast flag
        buf[12..16].copy_from_slice(&[0, 0, 0, 0]); // ciaddr
        buf[28..34].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        buf[236..240].copy_from_slice(DHCP_MAGIC);
        // option 53 (msg type) = 1 (DISCOVER), then option 50 (req ip)
        buf[240] = 53;
        buf[241] = 1;
        buf[242] = 1; // DISCOVER
        buf[243] = 50; // option 50 (req ip)
        buf[244] = 4;
        buf[245..249].copy_from_slice(&[10, 42, 42, 5]);
        buf[249] = OPT_END;
        let parsed = parse_dhcp(&buf).expect("parse");
        assert_eq!(parsed.op, OP_BOOTREQUEST);
        assert_eq!(parsed.xid, 0x12345678);
        assert_eq!(parsed.flags, 0x8000);
        assert_eq!(parsed.msg_type, Some(1));
        assert_eq!(parsed.requested_ip, Some([10, 42, 42, 5]));
    }

    #[test]
    fn build_dhcp_reply_has_magic_and_options() {
        let client = Dhcp {
            op: OP_BOOTREQUEST,
            xid: 0x12345678,
            flags: 0,
            ciaddr: [0, 0, 0, 0],
            chaddr: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            msg_type: Some(1),
            requested_ip: None,
        };
        let reply = build_dhcp_reply(
            DHCP_OFFER,
            &client,
            &[10, 42, 42, 2],
            &[10, 42, 42, 1],
            &[255, 255, 255, 0],
            &[10, 42, 42, 1],
            &[10, 42, 42, 1],
            3600,
            b"http://10.42.42.1/",
        );
        assert_eq!(reply[0], OP_BOOTREPLY);
        assert_eq!(&reply[236..240], DHCP_MAGIC);
        assert!(reply.ends_with(&[OPT_END]));
    }
}
