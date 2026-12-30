//! EAP-GTC handler (RFC 3748 5.4): one ``Password`` prompt, the response payload is the password.

use crate::eap::inner::{HandlerContext, HandlerResult, MethodHandler, build_gtc_request};

/// EAP-GTC: one ``Password`` prompt, the response payload is the password.
pub struct GtcHandler;

impl MethodHandler for GtcHandler {
    fn build_request(&mut self, ctx: &HandlerContext) -> crate::eap::packet::EapMessage {
        build_gtc_request(ctx.next_identifier())
    }
    fn process_response(
        &mut self,
        msg: &crate::eap::packet::EapMessage,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, crate::eap::packet::EapParseError> {
        let capture = crate::eap::inner::handle_gtc_response(msg, ctx.username.as_deref())?;
        Ok(HandlerResult { captures: vec![capture], terminal: true, ..Default::default() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eap::inner::{EAP_TYPE_GTC, build_identity_request};
    use crate::eap::packet::{build_eap, parse_eap};
    use wifit3_protocol::eap::EAP_RESPONSE;

    const PASSWORD: &[u8] = b"hunter2";

    #[test]
    fn gtc_handler_terminal_on_capture() {
        let mut handler = GtcHandler;
        let ctx =
            HandlerContext { username: Some("alice".to_string()), next_identifier: Box::new(|| 1) };
        let req = handler.build_request(&ctx);
        assert_eq!(req.eap_type, EAP_TYPE_GTC);
        let raw = build_eap(EAP_RESPONSE, req.identifier, EAP_TYPE_GTC, PASSWORD).unwrap();
        let msg = parse_eap(&raw).unwrap();
        let result = handler.process_response(&msg, &ctx).unwrap();
        assert!(result.terminal);
        assert_eq!(result.captures.len(), 1);
        assert_eq!(result.captures[0].method, "gtc");
        assert_eq!(result.captures[0].secret, PASSWORD);
        assert_eq!(result.captures[0].username.as_deref(), Some("alice"));
    }

    #[test]
    fn gtc_build_request_uses_context_identifier() {
        let mut handler = GtcHandler;
        let ctx = HandlerContext { username: None, next_identifier: Box::new(|| 0x42) };
        let req = handler.build_request(&ctx);
        assert_eq!(req.identifier, 0x42);
    }

    #[test]
    fn gtc_rejects_empty_password() {
        let mut handler = GtcHandler;
        let ctx = HandlerContext { username: None, next_identifier: Box::new(|| 1) };
        let req = handler.build_request(&ctx);
        let raw = build_eap(EAP_RESPONSE, req.identifier, EAP_TYPE_GTC, b"").unwrap();
        let msg = parse_eap(&raw).unwrap();
        assert!(handler.process_response(&msg, &ctx).is_err());
    }

    #[test]
    fn identity_build_request_is_empty_data() {
        let msg = build_identity_request(0x3C);
        assert!(msg.data.is_empty());
    }
}
