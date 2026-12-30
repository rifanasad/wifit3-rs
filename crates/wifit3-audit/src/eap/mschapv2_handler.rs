//! EAP-MSCHAPv2 handler (RFC 2759): one Challenge request, then the response's NT response and
//! ChallengeHash are captured with no password verification (log-then-always-Success, ADR 6).

use crate::eap::inner::{
    HandlerContext, HandlerResult, MSCHAPV2_CHALLENGE_LEN, MSCHAPV2_MAX_SERVER_ID, MethodHandler,
    new_mschapv2_challenge,
};
use crate::eap::mschapv2::build_mschapv2_challenge_request;

/// EAP-MSCHAPv2: one Challenge request, then capture. ``server_id`` is the ASCII name appended
/// to the Challenge; must be ASCII and fit in 255 bytes.
pub struct Mschapv2Handler {
    server_id: Vec<u8>,
    auth_challenge: Vec<u8>,
}

impl Mschapv2Handler {
    pub fn new(server_id: &str) -> Result<Self, crate::eap::packet::EapParseError> {
        let encoded = server_id.as_bytes().to_vec();
        // hostapd's sm->server_id is ASCII (eap_server_mschapv2.c:126); a non-ASCII id
        // cannot be encoded the way the wire format carries it.
        if !encoded.iter().all(|b| b.is_ascii()) {
            return Err(crate::eap::packet::EapParseError(format!(
                "MSCHAPv2 server id must be ASCII: {server_id:?}"
            )));
        }
        if encoded.len() > MSCHAPV2_MAX_SERVER_ID {
            return Err(crate::eap::packet::EapParseError(format!(
                "MSCHAPv2 server id must be <= {} bytes, got {}",
                MSCHAPV2_MAX_SERVER_ID,
                encoded.len()
            )));
        }
        Ok(Self { server_id: encoded, auth_challenge: Vec::new() })
    }
}

impl MethodHandler for Mschapv2Handler {
    fn build_request(&mut self, ctx: &HandlerContext) -> crate::eap::packet::EapMessage {
        self.auth_challenge = new_mschapv2_challenge();
        build_mschapv2_challenge_request(
            ctx.next_identifier(),
            &self.auth_challenge,
            &self.server_id,
        )
    }
    fn process_response(
        &mut self,
        msg: &crate::eap::packet::EapMessage,
        _ctx: &HandlerContext,
    ) -> Result<HandlerResult, crate::eap::packet::EapParseError> {
        if self.auth_challenge.len() != MSCHAPV2_CHALLENGE_LEN {
            return Err(crate::eap::packet::EapParseError(
                "MSCHAPv2 response before a 16-byte auth challenge was built".to_string(),
            ));
        }
        let capture = crate::eap::mschapv2::handle_mschapv2_response(msg, &self.auth_challenge)?;
        Ok(HandlerResult { captures: vec![capture], terminal: true, ..Default::default() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eap::inner::EAP_TYPE_MSCHAPV2;
    use crate::eap::mschapv2::build_mschapv2_success_request;
    use crate::eap::packet::{build_eap, parse_eap};
    use wifit3_protocol::eap::EAP_RESPONSE;

    const PEER_CHALLENGE: &[u8] = &[16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31];
    const NT_RESPONSE: &[u8] =
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23];

    #[test]
    fn handler_build_request_uses_a_fresh_random_challenge() {
        let mut handler = Mschapv2Handler::new("wifit3").unwrap();
        let ctx = HandlerContext { username: None, next_identifier: Box::new(|| 0x10) };
        let first = handler.build_request(&ctx);
        let second = handler.build_request(&ctx);
        let chal_a = &first.data[5..21];
        let chal_b = &second.data[5..21];
        assert_eq!(chal_a.len(), MSCHAPV2_CHALLENGE_LEN);
        assert_ne!(chal_a, chal_b);
        assert_eq!(&first.data[21..], b"wifit3");
    }

    #[test]
    fn server_id_is_configurable_and_validated() {
        let mut handler = Mschapv2Handler::new("radius01").unwrap();
        let ctx = HandlerContext { username: None, next_identifier: Box::new(|| 7) };
        let msg = handler.build_request(&ctx);
        assert_eq!(&msg.data[21..], b"radius01");
        let ms_len = (crate::eap::inner::MSCHAPV2_HEADER_LEN
            + 1
            + crate::eap::inner::MSCHAPV2_CHALLENGE_LEN
            + 8) as u16;
        assert_eq!(u16::from_be_bytes([msg.data[2], msg.data[3]]), ms_len);

        assert!(Mschapv2Handler::new(&"x".repeat(256)).is_err());
        assert!(Mschapv2Handler::new("café").is_err());
    }

    #[test]
    fn process_response_captures_nt_and_challenge_hash() {
        let mut handler = Mschapv2Handler::new("wifit3").unwrap();
        let ctx = HandlerContext { username: None, next_identifier: Box::new(|| 0x33) };
        let req = handler.build_request(&ctx);
        let auth_challenge = &req.data[5..21];
        let mut data = Vec::new();
        data.push(crate::eap::inner::MSCHAPV2_OP_RESPONSE);
        data.push(req.identifier);
        let ms_len = (crate::eap::inner::MSCHAPV2_HEADER_LEN
            + 1
            + crate::eap::inner::MSCHAPV2_VALUE_SIZE as usize
            + 5) as u16;
        data.extend_from_slice(&ms_len.to_be_bytes());
        data.push(crate::eap::inner::MSCHAPV2_VALUE_SIZE);
        data.extend_from_slice(PEER_CHALLENGE);
        data.extend_from_slice(&[0u8; 8]);
        data.extend_from_slice(NT_RESPONSE);
        data.push(0);
        data.extend_from_slice(b"alice");
        let msg =
            parse_eap(&build_eap(EAP_RESPONSE, req.identifier, EAP_TYPE_MSCHAPV2, &data).unwrap())
                .unwrap();
        let result = handler.process_response(&msg, &ctx).unwrap();
        assert!(result.terminal);
        assert_eq!(result.frames.len(), 0);
        assert_eq!(result.captures.len(), 1);
        let cap = &result.captures[0];
        let expected =
            wifit3_crypto::sha1(&[PEER_CHALLENGE, auth_challenge, b"alice"].concat())[..8].to_vec();
        assert_eq!(cap.method, "mschapv2");
        assert_eq!(cap.username.as_deref(), Some("alice"));
        assert_eq!(cap.secret, NT_RESPONSE);
        assert_eq!(cap.peer_challenge, PEER_CHALLENGE);
        assert_eq!(cap.auth_challenge, auth_challenge);
        assert_eq!(cap.challenge_hash, expected);
        assert_eq!(cap.identifier, req.identifier);
    }

    #[test]
    fn domain_prefix_is_stripped_before_challenge_hash() {
        let mut handler = Mschapv2Handler::new("wifit3").unwrap();
        let ctx = HandlerContext { username: None, next_identifier: Box::new(|| 0x44) };
        let req = handler.build_request(&ctx);
        let auth_challenge = &req.data[5..21];
        let mut data = Vec::new();
        data.push(crate::eap::inner::MSCHAPV2_OP_RESPONSE);
        data.push(req.identifier);
        let ms_len = (crate::eap::inner::MSCHAPV2_HEADER_LEN
            + 1
            + crate::eap::inner::MSCHAPV2_VALUE_SIZE as usize
            + 11) as u16;
        data.extend_from_slice(&ms_len.to_be_bytes());
        data.push(crate::eap::inner::MSCHAPV2_VALUE_SIZE);
        data.extend_from_slice(PEER_CHALLENGE);
        data.extend_from_slice(&[0u8; 8]);
        data.extend_from_slice(NT_RESPONSE);
        data.push(0);
        data.extend_from_slice(b"CORP\\alice");
        let msg =
            parse_eap(&build_eap(EAP_RESPONSE, req.identifier, EAP_TYPE_MSCHAPV2, &data).unwrap())
                .unwrap();
        let result = handler.process_response(&msg, &ctx).unwrap();
        let cap = &result.captures[0];
        assert_eq!(cap.username.as_deref(), Some("alice"));
        assert_eq!(
            cap.challenge_hash,
            wifit3_crypto::sha1(&[PEER_CHALLENGE, auth_challenge, b"alice"].concat())[..8]
        );
    }

    #[test]
    fn process_response_before_build_request_fails_closed() {
        let mut handler = Mschapv2Handler::new("wifit3").unwrap();
        let ctx = HandlerContext { username: None, next_identifier: Box::new(|| 0x66) };
        let mut data = Vec::new();
        data.push(crate::eap::inner::MSCHAPV2_OP_RESPONSE);
        data.push(0x66);
        data.extend_from_slice(
            &(crate::eap::inner::MSCHAPV2_MIN_RESPONSE_LEN as u16).to_be_bytes(),
        );
        data.push(crate::eap::inner::MSCHAPV2_VALUE_SIZE);
        data.extend_from_slice(PEER_CHALLENGE);
        data.extend_from_slice(&[0u8; 8]);
        data.extend_from_slice(NT_RESPONSE);
        data.push(0);
        data.extend_from_slice(b"alice");
        let msg =
            parse_eap(&build_eap(EAP_RESPONSE, 0x66, EAP_TYPE_MSCHAPV2, &data).unwrap()).unwrap();
        assert!(handler.process_response(&msg, &ctx).is_err());
    }

    #[test]
    fn success_request_byte_layout() {
        let auth_response = (0..20u8).collect::<Vec<_>>();
        let msg = build_mschapv2_success_request(0x2A, 0x17, &auth_response);
        assert_eq!(msg.data[0], crate::eap::inner::MSCHAPV2_OP_SUCCESS);
        assert_eq!(msg.data[1], 0x17);
        assert_eq!(msg.data.len(), 51);
        assert_eq!(&msg.data[4..], b"S=000102030405060708090A0B0C0D0E0F10111213 M=OK");
    }

    #[test]
    #[should_panic(expected = "MSCHAPv2 auth response must be 20 bytes")]
    fn success_rejects_wrong_length() {
        build_mschapv2_success_request(1, 2, b"short");
    }
}
