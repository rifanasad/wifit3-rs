//! EAP message layer (RFC 3748 section 4): build/parse Code, Identifier, Length, Type, Data.
//!
//! Port of `eap/packet.py`. Header layout:
//!
//! ```text
//! Code (1) | Identifier (1) | Length (2, big-endian) | Type (1) | Data
//! ```
//!
//! Request/Response carry Type+Data (Length = 5 + len(Data)); Success/Failure
//! carry neither, so their Length is 4.

use std::fmt;

use wifit3_protocol::eap::{EAP_FAILURE, EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS, method_name};

/// IETF method Type numbers used by the Pass-1 cleartext strategies.
pub const EAP_TYPE_IDENTITY: u8 = 1;
/// Response only: supplicant lists the methods it will accept.
pub const EAP_TYPE_NAK: u8 = 3;
pub const EAP_TYPE_MD5: u8 = 4;
pub const EAP_TYPE_GTC: u8 = 6;

/// Pass-2 tunneled-method Types and the inner MSCHAPv2 method.
pub const EAP_TYPE_TLS: u8 = 13;
pub const EAP_TYPE_TTLS: u8 = 21;
pub const EAP_TYPE_PEAP: u8 = 25;
pub const EAP_TYPE_MSCHAPV2: u8 = 26;
pub const EAP_TYPE_FAST: u8 = 43;

const EAP_HEADER_LEN: usize = 4;
const TYPE_OFFSET: usize = 4;
const MAX_EAP_LEN: usize = 0xFFFF;
const VALID_CODES: [u8; 4] = [EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS, EAP_FAILURE];

/// A malformed or truncated EAP message: bad Code, inconsistent Length, or short buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EapParseError(pub String);

impl fmt::Display for EapParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EapParseError {}

/// One parsed EAP message. `eap_type` is 0 for Success/Failure, which carry no Type octet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EapMessage {
    pub code: u8,
    pub identifier: u8,
    pub eap_type: u8,
    pub data: Vec<u8>,
}

impl EapMessage {
    /// Human-readable method name for the Type octet, if assigned.
    pub fn method_name(&self) -> Option<&'static str> {
        method_name(Some(self.eap_type))
    }
}

/// Serialize one EAP message. Returns an error string on inputs RFC 3748 cannot
/// represent (unknown Code, payload on Success/Failure, out-of-range fields,
/// Length over 16 bits).
pub fn build_eap(code: u8, identifier: u8, eap_type: u8, data: &[u8]) -> Result<Vec<u8>, String> {
    if !VALID_CODES.contains(&code) {
        return Err(format!("invalid EAP code {code}"));
    }
    if code == EAP_SUCCESS || code == EAP_FAILURE {
        if !data.is_empty() {
            return Err("EAP Success/Failure must not carry data".to_string());
        }
        let mut out = Vec::with_capacity(EAP_HEADER_LEN);
        out.push(code);
        out.push(identifier);
        out.extend_from_slice(&(EAP_HEADER_LEN as u16).to_be_bytes());
        return Ok(out);
    }
    if code == EAP_REQUEST || code == EAP_RESPONSE {
        // identifier and eap_type are u8 so range checks are structurally guaranteed.
    }
    let total = EAP_HEADER_LEN + 1 + data.len();
    if total > MAX_EAP_LEN {
        return Err(format!("EAP message too long: {total} bytes"));
    }
    let mut out = Vec::with_capacity(total);
    out.push(code);
    out.push(identifier);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.push(eap_type);
    out.extend_from_slice(data);
    Ok(out)
}

/// Parse one EAP message; octets past the declared Length are link-layer padding
/// and are dropped. Fail-closed on anything RFC 3748 cannot represent.
pub fn parse_eap(raw: &[u8]) -> Result<EapMessage, EapParseError> {
    if raw.len() < EAP_HEADER_LEN {
        return Err(EapParseError(format!(
            "EAP message shorter than {EAP_HEADER_LEN}-byte header: {}",
            raw.len()
        )));
    }
    let code = raw[0];
    if !VALID_CODES.contains(&code) {
        return Err(EapParseError(format!("invalid EAP code {code}")));
    }
    let identifier = raw[1];
    let length = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    if length < EAP_HEADER_LEN {
        return Err(EapParseError(format!(
            "EAP length {length} below header size {EAP_HEADER_LEN}"
        )));
    }
    if length > raw.len() {
        return Err(EapParseError(format!(
            "EAP length {length} exceeds buffer size {}",
            raw.len()
        )));
    }
    if code == EAP_SUCCESS || code == EAP_FAILURE {
        if length != EAP_HEADER_LEN {
            return Err(EapParseError(format!(
                "EAP code {code} must have length {EAP_HEADER_LEN}, got {length}"
            )));
        }
        return Ok(EapMessage { code, identifier, eap_type: 0, data: Vec::new() });
    }
    if length < EAP_HEADER_LEN + 1 {
        return Err(EapParseError(format!(
            "EAP code {code} length {length} below Type-bearing minimum 5"
        )));
    }
    Ok(EapMessage {
        code,
        identifier,
        eap_type: raw[TYPE_OFFSET],
        data: raw[TYPE_OFFSET + 1..length].to_vec(),
    })
}
