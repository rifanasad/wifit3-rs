//! DNS parsing and building for the portal twin's data path.

const QTYPE_A: u16 = 1;

/// The parsed DNS question section: `(qname_offset, qtype, question_end_offset)`.
pub struct DnsQuery {
    pub qname_start: usize,
    pub qtype: u16,
    pub qend: usize,
}

/// Parse a DNS query, reporting only the question-section offsets and type.
/// The question section is echoed verbatim in the response.
pub fn parse_dns_query(buf: &[u8]) -> Option<DnsQuery> {
    if buf.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount < 1 {
        return None;
    }
    let mut ptr = 12;
    let qname_start = ptr;
    while ptr < buf.len() {
        let length = buf[ptr] as usize;
        if length == 0 {
            ptr += 1;
            break;
        }
        if length & 0xC0 != 0 {
            // compression pointer inside a question: malformed
            return None;
        }
        if ptr + 1 + length > buf.len() {
            return None;
        }
        ptr += 1 + length;
    }
    if ptr + 4 > buf.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([buf[ptr], buf[ptr + 1]]);
    Some(DnsQuery { qname_start, qtype, qend: ptr + 4 })
}

/// Build a DNS response: one A answer pointing at `ip`, or an empty NOERROR answer.
pub fn build_dns_response(query: &[u8], qend: usize, ip: &[u8]) -> Option<Vec<u8>> {
    if qend < 16 || query.len() < qend {
        return None;
    }
    let qtype = u16::from_be_bytes([query[qend - 4], query[qend - 3]]);
    let mut header = query[0..2].to_vec();
    header.extend_from_slice(&[0x81, 0x80]); // QR, opcode, AA, TC, RD, RA, Z, RCODE = NOERROR
    let ancount = if qtype == QTYPE_A { 1 } else { 0 };
    header.extend_from_slice(&[1, 0]); // qdcount = 1
    header.extend_from_slice(&[ancount, 0]); // ancount
    header.extend_from_slice(&[0, 0]); // nscount
    header.extend_from_slice(&[0, 0]); // arcount

    let mut answer = Vec::new();
    if qtype == QTYPE_A {
        answer.extend_from_slice(&[0xC0, 0x0C]); // name pointer to question
        answer.extend_from_slice(&[0, QTYPE_A as u8]); // type A
        answer.extend_from_slice(&[0, 1]); // class IN
        answer.extend_from_slice(&[0, 0, 1, 44]); // TTL = 300
        answer.extend_from_slice(&[0, 4]); // rdlength = 4
        answer.extend_from_slice(ip);
    }

    let mut out = header;
    out.extend_from_slice(&query[12..qend]);
    out.extend_from_slice(&answer);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dns_query_rejects_short_and_no_questions() {
        assert!(parse_dns_query(&[0u8; 11]).is_none());
        let mut buf = [0u8; 12];
        buf[4..6].copy_from_slice(&[0, 0]); // qdcount = 0
        assert!(parse_dns_query(&buf).is_none());
    }

    #[test]
    fn build_dns_response_for_a_record() {
        // Query for "example.com" type A
        let mut query = Vec::new();
        query.extend_from_slice(&[0x12, 0x34]); // id
        query.extend_from_slice(&[0x01, 0x00]); // flags
        query.extend_from_slice(&[0, 1]); // qdcount
        query.extend_from_slice(&[0, 0]); // ancount
        query.extend_from_slice(&[0, 0]); // nscount
        query.extend_from_slice(&[0, 0]); // arcount
        query.push(7); // length of "example"
        query.extend_from_slice(b"example");
        query.push(3); // length of "com"
        query.extend_from_slice(b"com");
        query.push(0); // root
        query.extend_from_slice(&[0, 1]); // type A
        query.extend_from_slice(&[0, 1]); // class IN
        let qend = query.len();
        let ip = [10, 42, 42, 1];
        let resp = build_dns_response(&query, qend, &ip).expect("response");
        assert_eq!(&resp[0..2], &[0x12, 0x34]); // same id
        assert_eq!(resp[2], 0x81); // QR set
        assert_eq!(resp[3], 0x80); // NOERROR
    }
}
