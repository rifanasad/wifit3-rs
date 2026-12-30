//! EAP-MD5 handler (RFC 3748 5.4 / RFC 1994): one challenge, the response hash is captured
//! together with the challenge and the request identifier for offline cracking.

use crate::eap::inner::{
    HandlerContext, HandlerResult, MethodHandler, build_md5_request, new_md5_challenge,
};

/// EAP-MD5: one challenge, the response hash is captured together with the challenge and the
/// request identifier for offline cracking.
pub struct Md5Handler {
    challenge: Vec<u8>,
}

impl Default for Md5Handler {
    fn default() -> Self {
        Self { challenge: new_md5_challenge() }
    }
}

impl Md5Handler {
    pub fn new() -> Self {
        Self::default()
    }
}

impl MethodHandler for Md5Handler {
    fn build_request(&mut self, ctx: &HandlerContext) -> crate::eap::packet::EapMessage {
        self.challenge = new_md5_challenge();
        build_md5_request(ctx.next_identifier(), &self.challenge)
    }
    fn process_response(
        &mut self,
        msg: &crate::eap::packet::EapMessage,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, crate::eap::packet::EapParseError> {
        let capture = crate::eap::inner::handle_md5_response(
            msg,
            &self.challenge,
            msg.identifier,
            ctx.username.as_deref(),
        )?;
        Ok(HandlerResult { captures: vec![capture], terminal: true, ..Default::default() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eap::inner::{EAP_TYPE_MD5, MD5_CHALLENGE_LEN, new_md5_challenge};
    use crate::eap::packet::{build_eap, parse_eap};
    use wifit3_protocol::eap::EAP_RESPONSE;

    const PASSWORD: &[u8] = b"hunter2";

    fn md5(data: &[u8]) -> [u8; 16] {
        let mut out = [0u8; 16];
        out.copy_from_slice(&crate::eap::inner::md5_hash(&[data])[..]);
        out
    }

    #[test]
    fn md5_handler_terminal_on_capture() {
        let mut handler = Md5Handler::new();
        let ctx = HandlerContext { username: None, next_identifier: Box::new(|| 1) };
        let req = handler.build_request(&ctx);
        assert_eq!(req.eap_type, EAP_TYPE_MD5);
        let chap_hash = md5(&[&[req.identifier][..], PASSWORD, &req.data[1..17]].concat());
        let mut data = vec![crate::eap::inner::MD5_VALUE_SIZE];
        data.extend_from_slice(&chap_hash);
        let raw = build_eap(EAP_RESPONSE, req.identifier, EAP_TYPE_MD5, &data).unwrap();
        let msg = parse_eap(&raw).unwrap();
        let result = handler.process_response(&msg, &ctx).unwrap();
        assert!(result.terminal);
        assert_eq!(result.captures[0].method, "md5");
        assert_eq!(result.captures[0].secret, chap_hash);
        assert_eq!(result.captures[0].challenge, &req.data[1..17]);
        assert_eq!(result.captures[0].identifier, req.identifier);
    }

    #[test]
    fn build_request_uses_a_fresh_challenge() {
        let mut handler = Md5Handler::new();
        let ctx = HandlerContext { username: None, next_identifier: Box::new(|| 0x10) };
        let first = handler.build_request(&ctx);
        let second = handler.build_request(&ctx);
        let chal_a = &first.data[1..17];
        let chal_b = &second.data[1..17];
        assert_eq!(chal_a.len(), MD5_CHALLENGE_LEN);
        assert_ne!(chal_a, chal_b);
    }

    #[test]
    fn handler_state_is_per_instance() {
        let mut a = Md5Handler::new();
        let mut b = Md5Handler::new();
        let ctx = HandlerContext { username: None, next_identifier: Box::new(|| 0) };
        let ra = a.build_request(&ctx);
        let rb = b.build_request(&ctx);
        assert_ne!(&ra.data[1..17], &rb.data[1..17]);
    }

    #[test]
    fn new_md5_challenge_is_16_random_bytes() {
        let x = new_md5_challenge();
        let y = new_md5_challenge();
        assert_eq!(x.len(), MD5_CHALLENGE_LEN);
        assert_ne!(x, y);
    }
}
