//! Core types and shared framing for the EAP method-handler seam (Pass 1 cleartext core;
//! Pass 2.3a MSCHAPv2). The per-method handlers live in ``gtc_handler.rs``, ``md5_handler.rs``
//! and ``mschapv2_handler.rs``; MSCHAPv2 wire layouts live in ``mschapv2.rs``.
//!
//! Byte layouts come from the eaphammer hostapd fork, not guessed:
//!
//! - GTC request data is the ASCII prompt ``Password``. The response carries the plaintext
//!   password as its entire payload.
//! - MD5 request data is Value-Size(1)=16 + Challenge(16). The response is Value-Size(1)=16 +
//!   Hash(16), where Hash = MD5(Id || password || challenge) per RFC 1994.
//! - MSCHAPv2 request data is op_code(1)=1, mschapv2_id(1)=EAP identifier, ms_length(2 BE),
//!   value_size(1)=16, auth_challenge(16), server_id(N). The response's crackable value is the
//!   8-byte ChallengeHash = SHA1(peer_challenge || auth_challenge || username)[:8].
//!
//! Capture model is log-then-always-Success (EAPHammer-PARITY ADR 6): no password is ever
//! verified here.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(test)]
use wifit3_crypto::md5;
use wifit3_protocol::eap::EAP_REQUEST;

use crate::eap::packet::{self, EapMessage, EapParseError, build_eap};

/// Re-export the packet-level method Type constants so callers can write
/// ``crate::eap::inner::EAP_TYPE_*`` without reaching into the packet module directly.
pub use packet::{EAP_TYPE_GTC, EAP_TYPE_IDENTITY, EAP_TYPE_MD5, EAP_TYPE_MSCHAPV2, EAP_TYPE_NAK};

/// MD5 challenge length (eap_server_md5.c CHALLENGE_LEN).
pub const MD5_CHALLENGE_LEN: usize = 16;
/// MD5 value size (CHAP_MD5_LEN, chap.h): the Value-Size octet and the hash length.
pub const MD5_VALUE_SIZE: u8 = 16;

// MSCHAPv2 framing (eap_server_mschapv2.c:108-140, :306-330; RFC 2759).
pub const MSCHAPV2_OP_CHALLENGE: u8 = 1;
pub const MSCHAPV2_OP_RESPONSE: u8 = 2;
pub const MSCHAPV2_OP_SUCCESS: u8 = 3;
pub const MSCHAPV2_CHALLENGE_LEN: usize = 16;
pub const MSCHAPV2_NT_RESPONSE_LEN: usize = 24;
pub const MSCHAPV2_RESERVED_LEN: usize = 8;
pub const MSCHAPV2_VALUE_SIZE: u8 = 49;
pub const MSCHAPV2_HEADER_LEN: usize = 4;
pub const MSCHAPV2_MIN_RESPONSE_LEN: usize = MSCHAPV2_HEADER_LEN + 1 + MSCHAPV2_VALUE_SIZE as usize; // 54
pub const MSCHAPV2_CHALLENGE_HASH_LEN: usize = 8;
pub const MSCHAPV2_AUTH_RESPONSE_LEN: usize = 20;
/// Server-id length must fit in the 16-bit ms_length field.
pub const MSCHAPV2_MAX_SERVER_ID: usize = 255;

/// GTC prompt sent to the supplicant; the response payload is the password.
const GTC_PROMPT: &[u8] = b"Password";

/// One captured credential record. ``secret`` holds the method's captured value: plaintext
/// password for GTC, the MD5 CHAP hash for MD5, the username bytes for Identity, and the 24-byte
/// NT response for MSCHAPv2.
///
/// Supporting fields are per method (all default to empty so every record stays constructible):
///
/// - ``challenge``/``identifier``: MD5 - offline cracking
///   (``$chap$<id>*<hash>*<challenge>``) needs both.
/// - ``peer_challenge``/``auth_challenge``/``challenge_hash``: MSCHAPv2 - the crackable value is
///   the 8-byte ChallengeHash. ``identifier`` is the EAP identifier of the answered request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    pub method: String,
    pub username: Option<String>,
    pub secret: Vec<u8>,
    pub raw_eap: Vec<u8>,
    pub challenge: Vec<u8>,
    pub identifier: u8,
    pub peer_challenge: Vec<u8>,
    pub auth_challenge: Vec<u8>,
    pub challenge_hash: Vec<u8>,
}

impl Capture {
    pub fn new(method: &str, username: Option<String>, secret: Vec<u8>, raw_eap: Vec<u8>) -> Self {
        Self {
            method: method.to_string(),
            username,
            secret,
            raw_eap,
            challenge: Vec::new(),
            identifier: 0,
            peer_challenge: Vec::new(),
            auth_challenge: Vec::new(),
            challenge_hash: Vec::new(),
        }
    }
}

/// A small xorshift128+ PRNG seeded from the wall clock. Good enough for EAP challenges
/// (nonces that only need to be unpredictable to a supplicant on the same LAN); it is *not*
/// suitable for certificate key material, which lives behind the TLS seam anyway
/// (see ``crate::eap::tls_bridge``).
struct FastRng(u64, u64);

impl FastRng {
    fn seed_from_time() -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let mut s0 = now.as_nanos() as u64;
        let mut s1 = now.subsec_nanos() as u64;
        if s0 == 0 {
            s0 = 0x9E3779B97F4A7C15;
        }
        if s1 == 0 {
            s1 = 0xBF58476D1CE4E5B9;
        }
        Self(s0, s1)
    }
    fn next_u64(&mut self) -> u64 {
        let s0 = self.0;
        let mut s1 = self.1;
        let result = s0.wrapping_add(s1);
        s1 ^= s0;
        self.0 = s0.rotate_left(55) ^ s1 ^ (s1 << 14);
        self.1 = s1.rotate_left(36);
        result
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            for (i, b) in v.iter().enumerate() {
                if i < chunk.len() {
                    chunk[i] = *b;
                }
            }
        }
    }
}

/// Fresh 16-byte MD5 challenge (eap_server_md5.c:55 uses the CSPRNG for the same field).
pub fn new_md5_challenge() -> Vec<u8> {
    let mut rng = FastRng::seed_from_time();
    let mut out = vec![0u8; MD5_CHALLENGE_LEN];
    rng.fill(&mut out);
    out
}

/// Fresh 16-byte MSCHAPv2 AuthenticatorChallenge (eap_server_mschapv2.c:105-107).
pub fn new_mschapv2_challenge() -> Vec<u8> {
    let mut rng = FastRng::seed_from_time();
    let mut out = vec![0u8; MSCHAPV2_CHALLENGE_LEN];
    rng.fill(&mut out);
    out
}

/// Shared EAP Identifier allocator (the engine's and the PEAP handler's inner space both
/// use one): random-first / ``(id + 1) & 0xff`` per RFC 3748 4.1, behind a Mutex so a
/// ``HandlerContext`` closure can own an ``Arc`` clone of it and stay ``Send``.
#[derive(Debug)]
pub struct IdAllocator(Mutex<(u8, bool)>);

impl IdAllocator {
    /// Seed the first identifier; the first ``next()`` returns it unchanged, later
    /// calls increment with 8-bit wrap.
    pub fn new(seed: u8) -> Self {
        Self(Mutex::new((seed, false)))
    }

    /// Seed from the wall clock (the baseline's ``os.urandom(1)[0]``).
    pub fn from_time() -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        Self::new((now.subsec_nanos() % 256) as u8)
    }

    pub fn next(&self) -> u8 {
        let mut guard = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if guard.1 {
            guard.0 = guard.0.wrapping_add(1);
        }
        guard.1 = true;
        guard.0
    }
}

/// Engine-owned view of one exchange that a method handler may read while building frames.
///
/// ``username`` is the Identity captured earlier in the exchange (None until then).
/// ``next_identifier`` allocates the next EAP Identifier from the engine, preserving the RFC
/// 3748 4.1 random-first / ``(id + 1) & 0xff`` wrap rule.
pub struct HandlerContext {
    pub username: Option<String>,
    pub next_identifier: Box<dyn Fn() -> u8 + Send>,
}

impl HandlerContext {
    pub fn new(username: Option<String>, next_identifier: Box<dyn Fn() -> u8 + Send>) -> Self {
        Self { username, next_identifier }
    }

    /// Allocate the next EAP Identifier (the boxed allocator the engine/handler installed).
    pub fn next_identifier(&self) -> u8 {
        (self.next_identifier)()
    }
}

/// One method handler's verdict for a single supplicant Response.
///
/// ``frames`` are EAP-Requests to send next; ``captures`` are credential records produced by
/// this response; ``terminal`` means the method finished and the engine answers EAP-Success.
/// ``next_method`` asks the engine to start a different registered method instead of continuing
/// the current one (only meaningful with ``terminal=False``).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HandlerResult {
    pub frames: Vec<EapMessage>,
    pub captures: Vec<Capture>,
    pub terminal: bool,
    pub next_method: Option<u8>,
}

/// Method-handler seam: one negotiated EAP method Type, single- or multi-round.
pub trait MethodHandler: Send {
    /// Produce the method's first EAP-Request.
    fn build_request(&mut self, ctx: &HandlerContext) -> EapMessage;
    /// Consume one supplicant Response and return the next step.
    fn process_response(
        &mut self,
        msg: &EapMessage,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, EapParseError>;
    /// Tunnel observability for the responder's phase tracking (the baseline's
    /// `rec.handler.established`): PEAP overrides this with its bridge verdict;
    /// single-round methods have no tunnel and answer `false`.
    fn established(&self) -> bool {
        false
    }
}

/// EAP-Request/Identity with empty data (hostapd sends none unless a request-id text is
/// configured, eap_server_identity.c:57-64).
pub fn build_identity_request(identifier: u8) -> EapMessage {
    EapMessage { code: EAP_REQUEST, identifier, eap_type: EAP_TYPE_IDENTITY, data: Vec::new() }
}

/// EAP-Request/GTC carrying the ASCII prompt the supplicant answers with its password.
pub fn build_gtc_request(identifier: u8) -> EapMessage {
    EapMessage { code: EAP_REQUEST, identifier, eap_type: EAP_TYPE_GTC, data: GTC_PROMPT.to_vec() }
}

/// EAP-Request/MD5: Value-Size(1)=16 + Challenge(16), per eap_server_md5.c:70-71.
pub fn build_md5_request(identifier: u8, challenge: &[u8]) -> EapMessage {
    if challenge.len() != MD5_CHALLENGE_LEN {
        panic!("MD5 challenge must be {MD5_CHALLENGE_LEN} bytes, got {}", challenge.len());
    }
    let mut data = vec![MD5_VALUE_SIZE];
    data.extend_from_slice(challenge);
    EapMessage { code: EAP_REQUEST, identifier, eap_type: EAP_TYPE_MD5, data }
}

/// Identity response: the data is the username. Empty data is rejected - fail closed.
pub fn handle_identity_response(msg: &EapMessage) -> Result<Capture, EapParseError> {
    if msg.data.is_empty() {
        return Err(EapParseError("empty EAP-Response/Identity".to_string()));
    }
    let username = String::from_utf8_lossy(&msg.data).to_string();
    Ok(Capture::new("identity", Some(username), msg.data.clone(), raw_eap(msg)))
}

/// GTC response: the entire payload is the plaintext password (rlen >= 1 required).
pub fn handle_gtc_response(
    msg: &EapMessage,
    username: Option<&str>,
) -> Result<Capture, EapParseError> {
    if msg.data.is_empty() {
        return Err(EapParseError("EAP-Response/GTC with empty password".to_string()));
    }
    Ok(Capture::new("gtc", username.map(|s| s.to_string()), msg.data.clone(), raw_eap(msg)))
}

/// MD5 response: Value-Size(1)=16 + Hash(16). The challenge and the request identifier come
/// from the server side so the capture carries them for offline cracking.
pub fn handle_md5_response(
    msg: &EapMessage,
    challenge: &[u8],
    identifier: u8,
    username: Option<&str>,
) -> Result<Capture, EapParseError> {
    let data = &msg.data;
    if data.len() < 1 + MD5_VALUE_SIZE as usize {
        return Err(EapParseError(format!("EAP-Response/MD5 too short: {} bytes", data.len())));
    }
    if data[0] != MD5_VALUE_SIZE {
        return Err(EapParseError(format!(
            "EAP-Response/MD5 Value-Size {} != {}",
            data[0], MD5_VALUE_SIZE
        )));
    }
    Ok(Capture {
        method: "md5".to_string(),
        username: username.map(|s| s.to_string()),
        secret: data[1..1 + MD5_VALUE_SIZE as usize].to_vec(),
        challenge: challenge.to_vec(),
        identifier,
        peer_challenge: Vec::new(),
        auth_challenge: Vec::new(),
        challenge_hash: Vec::new(),
        raw_eap: raw_eap(msg),
    })
}

/// Drop a ``DOMAIN\\`` prefix: cut at the FIRST backslash and keep everything after it.
pub fn strip_domain(name: &[u8]) -> Vec<u8> {
    match name.iter().position(|&b| b == b'\\') {
        Some(index) => name[index + 1..].to_vec(),
        None => name.to_vec(),
    }
}

/// Re-serialize the client message that produced a capture (lossless: parse_eap already trimmed
/// any link-layer padding past the EAP Length).
fn raw_eap(msg: &EapMessage) -> Vec<u8> {
    build_eap(msg.code, msg.identifier, msg.eap_type, &msg.data)
        .expect("EapMessage is valid by construction")
}

// MD5 hash helper for the test suites: hash the chunks concatenated, which is exactly
// what CHAP MD5 (RFC 1994) hashes — Id || secret || challenge. The md5 handler itself
// never hashes (the client does); tests build expected hashes with this.
#[cfg(test)]
pub(crate) fn md5_hash(chunks: &[&[u8]]) -> [u8; 16] {
    let mut joined = Vec::new();
    for chunk in chunks {
        joined.extend_from_slice(chunk);
    }
    md5(&joined)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eap::packet::{build_eap, parse_eap};
    use wifit3_protocol::eap::EAP_RESPONSE;

    const CHALLENGE: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const PASSWORD: &[u8] = b"hunter2";

    #[test]
    fn build_identity_request_is_empty_data() {
        let msg = build_identity_request(0x3C);
        assert_eq!((msg.eap_type, msg.data.as_slice()), (EAP_TYPE_IDENTITY, &b""[..]));
    }

    #[test]
    fn build_gtc_request_carries_the_password_prompt() {
        let msg = build_gtc_request(1);
        assert_eq!((msg.eap_type, msg.data.as_slice()), (EAP_TYPE_GTC, &b"Password"[..]));
    }

    #[test]
    fn build_md5_request_framing() {
        let msg = build_md5_request(9, CHALLENGE);
        assert_eq!(msg.eap_type, EAP_TYPE_MD5);
        let mut expected = vec![MD5_VALUE_SIZE];
        expected.extend_from_slice(CHALLENGE);
        assert_eq!(msg.data, expected);
    }

    #[test]
    #[should_panic(expected = "MD5 challenge must be 16 bytes")]
    fn build_md5_request_rejects_wrong_challenge_length() {
        build_md5_request(1, &[0u8; 15]);
    }

    #[test]
    fn new_md5_challenge_is_16_bytes() {
        let a = new_md5_challenge();
        let b = new_md5_challenge();
        assert_eq!(a.len(), MD5_CHALLENGE_LEN);
        assert_ne!(a, b);
    }

    #[test]
    fn handle_identity_response_captures_username() {
        let raw = build_eap(EAP_RESPONSE, 4, EAP_TYPE_IDENTITY, b"alice").unwrap();
        let msg = parse_eap(&raw).unwrap();
        let capture = handle_identity_response(&msg).unwrap();
        assert_eq!(capture.method, "identity");
        assert_eq!(capture.username.as_deref(), Some("alice"));
        assert_eq!(capture.secret, b"alice");
        assert_eq!(capture.raw_eap, raw);
    }

    #[test]
    fn handle_identity_response_rejects_empty_data() {
        let raw = build_eap(EAP_RESPONSE, 4, EAP_TYPE_IDENTITY, b"").unwrap();
        let msg = parse_eap(&raw).unwrap();
        assert!(handle_identity_response(&msg).is_err());
    }

    #[test]
    fn handle_gtc_response_captures_plaintext() {
        let raw = build_eap(EAP_RESPONSE, 5, EAP_TYPE_GTC, PASSWORD).unwrap();
        let msg = parse_eap(&raw).unwrap();
        let capture = handle_gtc_response(&msg, Some("alice")).unwrap();
        assert_eq!(capture.method, "gtc");
        assert_eq!(capture.username.as_deref(), Some("alice"));
        assert_eq!(capture.secret, PASSWORD);
    }

    #[test]
    fn handle_gtc_response_rejects_empty_password() {
        let raw = build_eap(EAP_RESPONSE, 5, EAP_TYPE_GTC, b"").unwrap();
        let msg = parse_eap(&raw).unwrap();
        assert!(handle_gtc_response(&msg, Some("alice")).is_err());
    }

    #[test]
    fn handle_md5_response_framing_and_capture() {
        let chap_hash = md5_hash(&[&[&[0x11u8][..], PASSWORD, CHALLENGE].concat()]);
        let mut data = vec![MD5_VALUE_SIZE];
        data.extend_from_slice(&chap_hash);
        let raw = build_eap(EAP_RESPONSE, 0x11, EAP_TYPE_MD5, &data).unwrap();
        let msg = parse_eap(&raw).unwrap();
        let capture = handle_md5_response(&msg, CHALLENGE, 0x11, Some("bob")).unwrap();
        assert_eq!(capture.method, "md5");
        assert_eq!(capture.username.as_deref(), Some("bob"));
        assert_eq!(capture.secret, chap_hash);
        assert_eq!(capture.challenge, CHALLENGE);
        assert_eq!(capture.identifier, 0x11);
    }

    #[test]
    fn handle_md5_response_rejects_bad_value_size() {
        let raw = build_eap(EAP_RESPONSE, 2, EAP_TYPE_MD5, &[24u8; 1]).unwrap();
        let msg = parse_eap(&raw).unwrap();
        assert!(handle_md5_response(&msg, CHALLENGE, 2, Some("bob")).is_err());
    }

    #[test]
    fn handle_md5_response_rejects_short_payload() {
        let mut data = vec![MD5_VALUE_SIZE];
        data.extend_from_slice(&[0u8; 15]);
        let raw = build_eap(EAP_RESPONSE, 2, EAP_TYPE_MD5, &data).unwrap();
        let msg = parse_eap(&raw).unwrap();
        assert!(handle_md5_response(&msg, CHALLENGE, 2, Some("bob")).is_err());
    }

    #[test]
    fn md5_hash_semantics_match_chap_md5() {
        let identifier = 0xAB;
        let joined = [&[identifier][..], PASSWORD, CHALLENGE].concat();
        let chap_hash = md5_hash(&[&joined]);
        let mut data = vec![MD5_VALUE_SIZE];
        data.extend_from_slice(&chap_hash);
        let raw = build_eap(EAP_RESPONSE, identifier, EAP_TYPE_MD5, &data).unwrap();
        let msg = parse_eap(&raw).unwrap();
        let capture = handle_md5_response(&msg, CHALLENGE, identifier, None).unwrap();
        assert_eq!(capture.secret, chap_hash);
    }

    #[test]
    fn strip_domain_behaviour() {
        assert_eq!(strip_domain(b"CORP\\alice"), b"alice");
        assert_eq!(strip_domain(b"alice"), b"alice");
        assert_eq!(strip_domain(b"a\\b\\c"), b"b\\c");
        assert_eq!(strip_domain(b"CORP\\"), b"");
    }

    #[test]
    fn new_mschapv2_challenge_is_16_bytes() {
        let a = new_mschapv2_challenge();
        let b = new_mschapv2_challenge();
        assert_eq!(a.len(), MSCHAPV2_CHALLENGE_LEN);
        assert_ne!(a, b);
    }
}
