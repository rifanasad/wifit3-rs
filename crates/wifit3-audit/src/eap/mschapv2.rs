//! MSCHAPv2 wire layouts and response validation (eap_server_mschapv2.c:108-140, :306-330;
//! RFC 2759 8.2). No TLS here: this is a plain inner-method handler a PEAP tunnel will drive.

use crate::eap::packet::{EapMessage, EapParseError, build_eap};
use wifit3_crypto::sha1;
use wifit3_protocol::eap::EAP_REQUEST;

use crate::eap::inner::{
    MSCHAPV2_AUTH_RESPONSE_LEN, MSCHAPV2_CHALLENGE_HASH_LEN, MSCHAPV2_CHALLENGE_LEN,
    MSCHAPV2_HEADER_LEN, MSCHAPV2_MAX_SERVER_ID, MSCHAPV2_MIN_RESPONSE_LEN,
    MSCHAPV2_NT_RESPONSE_LEN, MSCHAPV2_OP_CHALLENGE, MSCHAPV2_OP_RESPONSE, MSCHAPV2_OP_SUCCESS,
    MSCHAPV2_RESERVED_LEN, MSCHAPV2_VALUE_SIZE, strip_domain,
};

/// EAP-Request/MSCHAPv2 Challenge, byte layout per eap_server_mschapv2.c:108-140::
/// ```text
///
///     op_code(1)=1 | mschapv2_id(1)=identifier | ms_length(2 BE) | value_size(1)=16 |
///     auth_challenge(16) | server_id(N)
/// ```
///
/// ``ms_length`` covers the whole method data including its own 4-byte header.
/// Panics on inputs the wire format cannot represent (server_id > 255 bytes).
pub fn build_mschapv2_challenge_request(
    identifier: u8,
    auth_challenge: &[u8],
    server_id: &[u8],
) -> EapMessage {
    if auth_challenge.len() != MSCHAPV2_CHALLENGE_LEN {
        panic!(
            "MSCHAPv2 auth challenge must be {MSCHAPV2_CHALLENGE_LEN} bytes, got {}",
            auth_challenge.len()
        );
    }
    if server_id.len() > MSCHAPV2_MAX_SERVER_ID {
        panic!(
            "MSCHAPv2 server id must be <= {MSCHAPV2_MAX_SERVER_ID} bytes, got {}",
            server_id.len()
        );
    }
    let ms_length =
        MSCHAPV2_HEADER_LEN as u16 + 1 + MSCHAPV2_CHALLENGE_LEN as u16 + server_id.len() as u16;
    let mut data = Vec::with_capacity(ms_length as usize);
    data.push(MSCHAPV2_OP_CHALLENGE);
    data.push(identifier);
    data.extend_from_slice(&ms_length.to_be_bytes());
    data.push(MSCHAPV2_CHALLENGE_LEN as u8);
    data.extend_from_slice(auth_challenge);
    data.extend_from_slice(server_id);
    EapMessage { code: EAP_REQUEST, identifier, eap_type: super::packet::EAP_TYPE_MSCHAPV2, data }
}

/// EAP-Request/MSCHAPv2 Success, byte layout per eap_server_mschapv2.c:143-180::
/// ```text
///
///     op_code(1)=3 | mschapv2_id(1)=response id | ms_length(2 BE) | "S=" + 40 uppercase hex |
///     " M=OK"
/// ```
///
/// ``mschapv2_id`` echoes the ``mschapv2_id`` of the peer's response, not the EAP identifier.
/// ``auth_response`` is the 20-byte Authenticator Response of RFC 2759 8.7; callers that never
/// verify the password pass any 20 bytes. Panics when ``auth_response`` is not exactly 20 bytes.
pub fn build_mschapv2_success_request(
    identifier: u8,
    mschapv2_id: u8,
    auth_response: &[u8],
) -> EapMessage {
    if auth_response.len() != MSCHAPV2_AUTH_RESPONSE_LEN {
        panic!(
            "MSCHAPv2 auth response must be {MSCHAPV2_AUTH_RESPONSE_LEN} bytes, got {}",
            auth_response.len()
        );
    }
    let mut body = b"S=".to_vec();
    body.extend_from_slice(
        &auth_response.iter().map(|b| format!("{:02X}", b)).collect::<String>().into_bytes(),
    );
    body.extend_from_slice(b" M=OK");
    let ms_length = MSCHAPV2_HEADER_LEN as u16 + body.len() as u16;
    let mut data = Vec::with_capacity(ms_length as usize);
    data.push(MSCHAPV2_OP_SUCCESS);
    data.push(mschapv2_id);
    data.extend_from_slice(&ms_length.to_be_bytes());
    data.extend_from_slice(&body);
    EapMessage { code: EAP_REQUEST, identifier, eap_type: super::packet::EAP_TYPE_MSCHAPV2, data }
}

/// MSCHAPv2 response validation and capture, per eap_server_mschapv2.c:300-330::
/// ```text
///
///     op_code(1)=2 | mschapv2_id(1) | ms_length(2 BE) | value_size(1)=49 |
///     peer_challenge(16) | reserved(8) | nt_response(24) | flags(1) | name(rest)
/// ```
///
/// The captured value is ChallengeHash = SHA1(peer_challenge || auth_challenge ||
/// domain-stripped name)[:8]. No MSCHAPv2 crypto (MD4/DES) is required server-side.
pub fn handle_mschapv2_response(
    msg: &EapMessage,
    auth_challenge: &[u8],
) -> Result<crate::eap::inner::Capture, EapParseError> {
    if auth_challenge.len() != MSCHAPV2_CHALLENGE_LEN {
        return Err(EapParseError(
            "MSCHAPv2 response before a 16-byte auth challenge was built".to_string(),
        ));
    }
    let data = &msg.data;
    if data.len() < MSCHAPV2_MIN_RESPONSE_LEN {
        return Err(EapParseError(format!(
            "EAP-Response/MSCHAPv2 too short: {} bytes",
            data.len()
        )));
    }
    if data[0] != MSCHAPV2_OP_RESPONSE {
        return Err(EapParseError(format!(
            "EAP-Response/MSCHAPv2 op_code {} != {}",
            data[0], MSCHAPV2_OP_RESPONSE
        )));
    }
    if data[4] != MSCHAPV2_VALUE_SIZE {
        return Err(EapParseError(format!(
            "EAP-Response/MSCHAPv2 value_size {} != {}",
            data[4], MSCHAPV2_VALUE_SIZE
        )));
    }
    let peer_challenge = data[5..5 + MSCHAPV2_CHALLENGE_LEN].to_vec();
    let nt_start = 5 + MSCHAPV2_CHALLENGE_LEN + MSCHAPV2_RESERVED_LEN;
    let nt_response = data[nt_start..nt_start + MSCHAPV2_NT_RESPONSE_LEN].to_vec();
    let name = data[MSCHAPV2_MIN_RESPONSE_LEN..].to_vec();
    let user = strip_domain(&name);
    let challenge_hash = sha1(&[&peer_challenge, auth_challenge, &user].concat())
        [..MSCHAPV2_CHALLENGE_HASH_LEN]
        .to_vec();
    Ok(crate::eap::inner::Capture {
        method: "mschapv2".to_string(),
        username: Some(String::from_utf8_lossy(&user).to_string()),
        secret: nt_response,
        raw_eap: raw_eap(msg),
        challenge: Vec::new(),
        identifier: msg.identifier,
        peer_challenge,
        auth_challenge: auth_challenge.to_vec(),
        challenge_hash,
    })
}

/// Re-serialize the client message that produced a capture.
fn raw_eap(msg: &EapMessage) -> Vec<u8> {
    build_eap(msg.code, msg.identifier, msg.eap_type, &msg.data)
        .expect("EapMessage is valid by construction")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eap::inner::HandlerContext;
    use crate::eap::packet::{EAP_TYPE_MSCHAPV2, parse_eap};
    use wifit3_protocol::eap::EAP_RESPONSE;

    const AUTH_CHALLENGE: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const PEER_CHALLENGE: &[u8] = &[16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31];
    const NT_RESPONSE: &[u8] =
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23];

    #[test]
    fn challenge_layout_is_byte_for_byte() {
        let server_id = b"wifit3";
        let msg = build_mschapv2_challenge_request(0x2A, AUTH_CHALLENGE, server_id);
        let ms_length =
            MSCHAPV2_HEADER_LEN as u16 + 1 + MSCHAPV2_CHALLENGE_LEN as u16 + server_id.len() as u16;
        assert_eq!(msg.eap_type, EAP_TYPE_MSCHAPV2);
        assert_eq!(msg.identifier, 0x2A);
        assert_eq!(msg.data.len(), ms_length as usize);
        assert_eq!(msg.data[0], MSCHAPV2_OP_CHALLENGE);
        assert_eq!(msg.data[1], 0x2A);
        assert_eq!(u16::from_be_bytes([msg.data[2], msg.data[3]]), ms_length);
        assert_eq!(msg.data[4], MSCHAPV2_CHALLENGE_LEN as u8);
        assert_eq!(&msg.data[5..21], AUTH_CHALLENGE);
        assert_eq!(&msg.data[21..], server_id);
        let raw = build_eap(msg.code, msg.identifier, msg.eap_type, &msg.data).unwrap();
        assert_eq!(u16::from_be_bytes([raw[2], raw[3]]), 5 + ms_length);
    }

    #[test]
    fn success_layout_is_byte_for_byte() {
        let auth_response = (0..20u8).collect::<Vec<_>>();
        let msg = build_mschapv2_success_request(0x2A, 0x17, &auth_response);
        assert_eq!(msg.data[0], MSCHAPV2_OP_SUCCESS);
        assert_eq!(msg.data[1], 0x17);
        assert_eq!(msg.data.len(), 51);
        assert_eq!(&msg.data[4..], b"S=000102030405060708090A0B0C0D0E0F10111213 M=OK");
    }

    #[test]
    #[should_panic(expected = "MSCHAPv2 auth response must be 20 bytes")]
    fn success_rejects_wrong_length() {
        build_mschapv2_success_request(1, 2, b"short");
    }

    #[test]
    fn handler_captures_nt_and_challenge_hash() {
        let req_id = 0x33u8;
        let _msg = build_mschapv2_challenge_request(req_id, AUTH_CHALLENGE, b"wifit3");
        let peer = PEER_CHALLENGE.to_vec();
        let nt = NT_RESPONSE.to_vec();
        let mut data = Vec::new();
        data.push(MSCHAPV2_OP_RESPONSE);
        data.push(req_id);
        let ms_len = (MSCHAPV2_HEADER_LEN + 1 + MSCHAPV2_VALUE_SIZE as usize + 5) as u16;
        data.extend_from_slice(&ms_len.to_be_bytes());
        data.push(MSCHAPV2_VALUE_SIZE);
        data.extend_from_slice(&peer);
        data.extend_from_slice(&[0u8; 8]);
        data.extend_from_slice(&nt);
        data.push(0);
        data.extend_from_slice(b"alice");
        let parsed =
            parse_eap(&build_eap(EAP_RESPONSE, req_id, EAP_TYPE_MSCHAPV2, &data).unwrap()).unwrap();
        let capture = handle_mschapv2_response(&parsed, AUTH_CHALLENGE).unwrap();
        let expected = sha1(&[&peer, AUTH_CHALLENGE, b"alice"].concat())[..8].to_vec();
        assert_eq!(capture.method, "mschapv2");
        assert_eq!(capture.username.as_deref(), Some("alice"));
        assert_eq!(capture.secret, nt);
        assert_eq!(capture.peer_challenge, peer);
        assert_eq!(capture.auth_challenge, AUTH_CHALLENGE);
        assert_eq!(capture.challenge_hash, expected);
        assert_eq!(capture.identifier, req_id);
    }

    #[test]
    fn domain_prefix_stripped_before_hash() {
        let req_id = 0x44u8;
        let _msg = build_mschapv2_challenge_request(req_id, AUTH_CHALLENGE, b"wifit3");
        let peer = PEER_CHALLENGE.to_vec();
        let nt = NT_RESPONSE.to_vec();
        let mut data = Vec::new();
        data.push(MSCHAPV2_OP_RESPONSE);
        data.push(req_id);
        let ms_len = (MSCHAPV2_HEADER_LEN + 1 + MSCHAPV2_VALUE_SIZE as usize + 11) as u16;
        data.extend_from_slice(&ms_len.to_be_bytes());
        data.push(MSCHAPV2_VALUE_SIZE);
        data.extend_from_slice(&peer);
        data.extend_from_slice(&[0u8; 8]);
        data.extend_from_slice(&nt);
        data.push(0);
        data.extend_from_slice(b"CORP\\alice");
        let parsed =
            parse_eap(&build_eap(EAP_RESPONSE, req_id, EAP_TYPE_MSCHAPV2, &data).unwrap()).unwrap();
        let capture = handle_mschapv2_response(&parsed, AUTH_CHALLENGE).unwrap();
        assert_eq!(capture.username.as_deref(), Some("alice"));
        assert_eq!(capture.challenge_hash, sha1(&[&peer, AUTH_CHALLENGE, b"alice"].concat())[..8]);
    }

    #[test]
    fn rejects_before_challenge() {
        let mut data = Vec::new();
        data.push(MSCHAPV2_OP_RESPONSE);
        data.push(0x66);
        data.extend_from_slice(&(MSCHAPV2_MIN_RESPONSE_LEN as u16).to_be_bytes());
        data.push(MSCHAPV2_VALUE_SIZE);
        data.extend_from_slice(PEER_CHALLENGE);
        data.extend_from_slice(&[0u8; 8]);
        data.extend_from_slice(NT_RESPONSE);
        data.push(0);
        data.extend_from_slice(b"alice");
        let parsed =
            parse_eap(&build_eap(EAP_RESPONSE, 0x66, EAP_TYPE_MSCHAPV2, &data).unwrap()).unwrap();
        let ctx = HandlerContext { username: None, next_identifier: Box::new(|| 0) };
        let _ = ctx;
        // No auth challenge was ever built -> fail closed.
        let result = handle_mschapv2_response(&parsed, &[]);
        assert!(result.is_err());
    }
}
