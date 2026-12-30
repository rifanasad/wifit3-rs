//! HTTP parsing and building for the portal twin's data path.

use std::collections::BTreeMap;

/// A parsed HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: Vec<u8>,
    pub target: Vec<u8>,
    pub headers: BTreeMap<Vec<u8>, Vec<u8>>,
    pub body: Vec<u8>,
    pub complete: bool,
}

/// Parse an HTTP request when its header block is complete.
/// `complete` reports whether the body (per Content-Length) has fully arrived.
/// Header names are lowercased and names/values whitespace-trimmed, as the
/// baseline's `partition` + `strip()` + `lower()` does; a missing header block
/// is `None`.
pub fn parse_http_request(buf: &[u8]) -> Option<HttpRequest> {
    let sep = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = &buf[..sep];
    let rest = &buf[sep + 4..];
    let lines = split_crlf(head);
    let request_line: Vec<&[u8]> = lines[0].splitn(3, |b| *b == b' ').collect();
    if request_line.len() < 2 {
        return None;
    }
    let mut headers: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for line in &lines[1..] {
        if let Some(pos) = line.iter().position(|b| *b == b':') {
            let name: Vec<u8> =
                trim_ws(&line[..pos]).iter().map(|b| b.to_ascii_lowercase()).collect();
            if !name.is_empty() {
                headers.insert(name, trim_ws(&line[pos + 1..]).to_vec());
            }
        }
    }
    let content_length: usize = headers
        .get(&b"content-length"[..])
        .and_then(|v| String::from_utf8_lossy(v).parse::<usize>().ok())
        .unwrap_or(0);
    let content_length = content_length.min(1 << 20);
    let body = rest[..content_length.min(rest.len())].to_vec();
    let complete = rest.len() >= content_length;
    Some(HttpRequest {
        method: request_line[0].to_vec(),
        target: request_line[1].to_vec(),
        headers,
        body,
        complete,
    })
}

/// Split on `\r\n`, keeping the baseline's `head.split(b"\r\n")` shape.
fn split_crlf(head: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    while let Some(pos) = head[start..].windows(2).position(|w| w == b"\r\n") {
        out.push(&head[start..start + pos]);
        start += pos + 2;
    }
    out.push(&head[start..]);
    out
}

/// The baseline's `bytes.strip()`: trim ASCII whitespace from both ends.
fn trim_ws(s: &[u8]) -> &[u8] {
    let is_ws = |b: u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n');
    let start = s.iter().position(|b| !is_ws(*b)).unwrap_or(s.len());
    let end = s.iter().rposition(|b| !is_ws(*b)).map_or(start, |p| p + 1);
    &s[start..end]
}

/// Build an HTTP response.
pub fn build_http_response(
    status: &[u8],
    body: &[u8],
    content_type: &[u8],
    extra: &[(&[u8], &[u8])],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend_from_slice(status);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(b"Content-Type: ");
    out.extend_from_slice(content_type);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(b"Content-Length: ");
    out.extend_from_slice(&body.len().to_string().into_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(b"Connection: close\r\n");
    out.extend_from_slice(b"Cache-Control: no-store, no-cache, must-revalidate\r\n");
    for (name, value) in extra {
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_http_request_extracts_fields() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: 10.42.42.1\r\nContent-Length: 5\r\n\r\nhello";
        let parsed = parse_http_request(req).expect("parse");
        assert_eq!(parsed.method, b"GET");
        assert_eq!(parsed.target, b"/index.html");
        assert_eq!(parsed.headers.get(&b"host"[..]), Some(&b"10.42.42.1".to_vec()));
        assert_eq!(parsed.body, b"hello");
        assert!(parsed.complete);
    }

    #[test]
    fn parse_http_request_incomplete_body() {
        let req = b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nab";
        let parsed = parse_http_request(req).expect("parse");
        assert_eq!(parsed.body, b"ab");
        assert!(!parsed.complete);
    }

    #[test]
    fn build_http_response_has_headers() {
        let resp = build_http_response(b"200 OK", b"hi", b"text/html", &[]);
        assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(resp.windows(19).any(|w| w == b"Content-Length: 2\r\n"));
        assert!(resp.ends_with(b"\r\n\r\nhi"));
    }
}
