//! Rogue-AP EAP server state machine (Pass 1 cleartext core; Pass 2 multi-round seam).
//!
//! Synchronous, pure state machine: no I/O, no async runtime, no hardware. ``start()`` yields
//! the first frame to inject (EAP-Request/Identity); each supplicant frame goes through
//! ``process()``, which returns the frames to inject plus any captures.
//!
//! Flow (hostapd eap_server.c model): Identity response -> offer the first strategy method ->
//! supplicant answers with the method or EAP-Response/NAK (prune, offer the next) -> the method
//! handler returns continuation frames (``terminal=False``: keep the current method, or start
//! the handler-requested ``next_method``) or a terminal capture -> EAP-Success. Dispatch is a
//! registry keyed by EAP method Type and the engine loop is flat, so a multi-round method such
//! as PEAP owns its TLS tunnel and inner-method exchange inside its own handler and the engine
//! never learns about nesting.
//!
//! Capture model is log-then-always-Success (EAPHammer-PARITY ADR 6): the client never sees a
//! Failure that leaks our identity. Every malformed input fails closed to
//! ``EngineState::Failure`` with the reason on ``last_error``; bounds on negotiation rounds,
//! requests, and stale responses keep a broken or hostile supplicant from looping the machine.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use wifit3_protocol::eap::{EAP_RESPONSE, EAP_SUCCESS};

use crate::eap::eapol0::{extract_eap, wrap_eap};
use crate::eap::inner::{
    Capture, EAP_TYPE_GTC, EAP_TYPE_IDENTITY, EAP_TYPE_MD5, HandlerContext, IdAllocator,
    MethodHandler, build_identity_request,
};
use crate::eap::packet::{EAP_TYPE_NAK, EAP_TYPE_PEAP, EapMessage, build_eap, parse_eap};
use crate::eap::strategy::{NEGOTIATION_STRATEGY_NAMES, negotiation_strategy, next_method};

// Fail-closed bounds against a broken or hostile supplicant.
const MAX_NEGOTIATION_ROUNDS: usize = 16; // method offers before giving up
const MAX_REQUESTS: usize = 64; // requests before giving up
const MAX_STALE_RESPONSES: usize = 8; // identifier mismatches in a row before desync

/// Negotiated method Type -> per-exchange handler factory. The engine builds one handler
/// instance per exchange, so a stateful multi-round handler never leaks state between
/// supplicants. Pass 2 plugs its outer PEAP/TTLS handler in here and the engine loop needs
/// no change.
pub type MethodFactory = Box<dyn Fn() -> Box<dyn MethodHandler> + Send>;

/// Default method handler factories: GTC, MD5 and PEAP (PEAP needs a real TLS bridge behind
/// the seam; see ``crate::eap::tls_bridge`` - the live TLS gap).
pub fn default_method_handlers() -> Vec<(u8, MethodFactory)> {
    vec![
        (
            EAP_TYPE_GTC,
            Box::new(|| -> Box<dyn MethodHandler> {
                Box::new(crate::eap::gtc_handler::GtcHandler)
            }),
        ),
        (
            EAP_TYPE_MD5,
            Box::new(|| -> Box<dyn MethodHandler> {
                Box::new(crate::eap::md5_handler::Md5Handler::new())
            }),
        ),
        (
            EAP_TYPE_PEAP,
            Box::new(|| -> Box<dyn MethodHandler> {
                Box::new(crate::eap::peap::PeapHandler::fake())
            }),
        ),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineState {
    Init,        // before start()
    Identity,    // Identity request sent, awaiting the response
    Negotiating, // method offered, awaiting a response or NAK
    Captured,    // credential captured, Success being sent (transient)
    Success,     // Success sent, exchange over
    Failure,     // failed closed, exchange over
}

#[derive(Debug, Clone)]
pub struct EngineResult {
    pub tx_frames: Vec<Vec<u8>>,
    pub captures: Vec<Capture>,
    pub state: EngineState,
    pub done: bool,
}

/// One supplicant's EAP exchange: cleartext method negotiation and credential capture.
///
/// ``captures`` is the cumulative list of everything captured so far;
/// ``EngineResult.captures`` carries only the captures a single ``process()`` call produced.
/// ``last_error`` records why the exchange failed (None while it is alive). ``handlers``
/// extends/overrides the built-in method handler factories; every factory is called once per
/// engine so handlers may hold per-exchange state (MD5 challenge, PEAP tunnel).
pub struct EapEngine {
    bssid: [u8; 6],
    client: [u8; 6],
    methods: Vec<u8>,
    handlers: HashMap<u8, Box<dyn MethodHandler>>,
    state: EngineState,
    id_alloc: Arc<IdAllocator>,
    outstanding_id: Option<u8>,
    offered: Option<u8>,
    tried: BTreeSet<u8>,
    supported: Option<BTreeSet<u8>>,
    username: Option<String>,
    rounds: usize,
    requests: usize,
    stale: usize,
    captures: Vec<Capture>,
    method_captured: bool,
    pub last_error: Option<String>,
}

impl EapEngine {
    pub fn new(
        bssid: &[u8],
        client: &[u8],
        strategy: &str,
        handlers: Option<HashMap<u8, MethodFactory>>,
    ) -> Result<Self, String> {
        if bssid.len() != 6 || client.len() != 6 {
            return Err("bssid and client must be 6-byte MAC addresses".to_string());
        }
        let methods = negotiation_strategy(strategy).ok_or_else(|| {
            let mut known: Vec<&str> = NEGOTIATION_STRATEGY_NAMES.to_vec();
            known.sort_unstable();
            format!("unknown strategy {strategy:?}; known: {}", known.join(", "))
        })?;
        let mut handler_instances: HashMap<u8, Box<dyn MethodHandler>> = HashMap::new();
        for (method_type, factory) in default_method_handlers() {
            handler_instances.insert(method_type, factory());
        }
        if let Some(extra) = handlers {
            for (method_type, factory) in extra {
                handler_instances.insert(method_type, factory());
            }
        }
        Ok(Self {
            bssid: bssid.try_into().expect("length checked above"),
            client: client.try_into().expect("length checked above"),
            methods: methods.to_vec(),
            handlers: handler_instances,
            state: EngineState::Init,
            // RFC 3748 4.1: random first identifier (time-derived seed).
            id_alloc: Arc::new(IdAllocator::from_time()),
            outstanding_id: None,
            offered: None,
            tried: BTreeSet::new(),
            supported: None,
            username: None,
            rounds: 0,
            requests: 0,
            stale: 0,
            captures: Vec::new(),
            method_captured: false,
            last_error: None,
        })
    }

    pub fn state(&self) -> EngineState {
        self.state
    }

    pub fn captures(&self) -> Vec<Capture> {
        self.captures.clone()
    }

    /// Tunnel observability for the responder's phase tracking (the baseline's
    /// `rec.handler.established`): the `established()` verdict of the handler registered
    /// for `method_type`, or `None` when no handler is registered for it.
    pub fn handler_established(&self, method_type: u8) -> Option<bool> {
        self.handlers.get(&method_type).map(|h| h.established())
    }

    /// Begin the exchange: EAP-Request/Identity, wrapped for injection AP->client.
    pub fn start(&mut self) -> Vec<u8> {
        self.state = EngineState::Identity;
        self.build_request(build_identity_request(self.id_alloc.next()))
    }

    /// Feed one raw 802.11 data frame from the radio; never raises, never hangs.
    pub fn process(&mut self, rx_frame: &[u8]) -> EngineResult {
        if matches!(self.state, EngineState::Success | EngineState::Failure) {
            return EngineResult {
                tx_frames: Vec::new(),
                captures: Vec::new(),
                state: self.state,
                done: true,
            };
        }
        if self.state == EngineState::Init {
            return self.fail("process() called before start()");
        }
        let body = match extract_eap(rx_frame) {
            Some(b) => b,
            None => return self.fail("frame carries no well-formed EAPOL-EAP payload"),
        };
        let msg = match parse_eap(&body) {
            Ok(m) => m,
            Err(exc) => return self.fail(format!("malformed EAP: {exc}")),
        };
        if msg.code != EAP_RESPONSE {
            return self
                .fail(format!("expected EAP Response from supplicant, got code {}", msg.code));
        }
        if Some(msg.identifier) != self.outstanding_id {
            // Stale or retransmitted response: hostapd discards it and keeps waiting
            // (DISCARD -> IDLE, eap_server.c:1284-1291). Bounded so a desynced peer cannot
            // pin the machine.
            self.stale += 1;
            if self.stale > MAX_STALE_RESPONSES {
                return self.fail("too many responses with a mismatched identifier");
            }
            return EngineResult {
                tx_frames: Vec::new(),
                captures: Vec::new(),
                state: self.state,
                done: false,
            };
        }
        self.stale = 0;
        match self.state {
            EngineState::Identity => self.on_identity(&msg),
            EngineState::Negotiating => self.on_negotiating(&msg),
            _ => self.fail("unexpected state while processing response"),
        }
    }

    /// Per-call handler view: current username and the engine's identifier allocator (an
    /// ``Arc`` clone, so the closure stays ``Send`` and borrows nothing).
    fn context(&self) -> HandlerContext {
        let alloc = Arc::clone(&self.id_alloc);
        HandlerContext::new(self.username.clone(), Box::new(move || alloc.next()))
    }

    fn build_request(&mut self, msg: EapMessage) -> Vec<u8> {
        self.requests += 1;
        self.outstanding_id = Some(msg.identifier);
        let raw = build_eap(msg.code, msg.identifier, msg.eap_type, &msg.data)
            .expect("engine message is valid");
        wrap_eap(&raw, false, &self.bssid, &self.client)
    }

    fn on_identity(&mut self, msg: &EapMessage) -> EngineResult {
        if msg.eap_type != EAP_TYPE_IDENTITY {
            return self.fail(format!("expected Identity response, got EAP type {}", msg.eap_type));
        }
        let capture = match crate::eap::inner::handle_identity_response(msg) {
            Ok(c) => c,
            Err(exc) => return self.fail(exc.to_string()),
        };
        self.captures.push(capture.clone());
        self.username = capture.username.clone();
        self.state = EngineState::Negotiating;
        self.offer_next(Some(vec![capture]))
    }

    fn on_negotiating(&mut self, msg: &EapMessage) -> EngineResult {
        if msg.eap_type == EAP_TYPE_NAK {
            return self.on_nak(msg);
        }
        if msg.eap_type == self.offered.unwrap_or(0) {
            return self.on_method_response(msg);
        }
        self.fail(format!(
            "unexpected EAP type {} while offer {:?} outstanding",
            msg.eap_type, self.offered
        ))
    }

    fn on_nak(&mut self, msg: &EapMessage) -> EngineResult {
        // A NAK means "not this method"; remember the supplicant's accepted list and prune.
        // An empty NAK list leaves nothing supported, which fails closed below.
        let offered = self.offered.expect("NAK is only dispatched while an offer is outstanding");
        self.tried.insert(offered);
        self.supported = Some(msg.data.iter().copied().collect());
        self.offer_next(None)
    }

    fn on_method_response(&mut self, msg: &EapMessage) -> EngineResult {
        let offered = self.offered.expect("only dispatched while an offer is outstanding");
        let ctx = self.context();
        let Some(handler) = self.handlers.get_mut(&offered) else {
            return self.fail(format!("no handler for EAP method type {offered}"));
        };
        let result = match handler.process_response(msg, &ctx) {
            Ok(r) => r,
            Err(exc) => return self.fail(exc.to_string()),
        };
        if result.terminal {
            if !result.frames.is_empty() || result.next_method.is_some() {
                return self.fail("terminal method result must not carry frames or next_method");
            }
            if result.captures.is_empty() && !self.method_captured {
                return self.fail("method handler produced no capture");
            }
            self.captures.extend(result.captures.clone());
            if !result.captures.is_empty() {
                self.method_captured = true;
            }
            // Log-then-always-Success (ADR 6): the captured value is the deliverable; never
            // verify, never send a Failure. Success echoes the identifier of the request it
            // answers.
            self.state = EngineState::Captured;
            let success = wrap_eap(
                &build_eap(EAP_SUCCESS, msg.identifier, 0, &[]).expect("success is valid"),
                false,
                &self.bssid,
                &self.client,
            );
            self.state = EngineState::Success;
            return EngineResult {
                tx_frames: vec![success],
                captures: result.captures,
                state: EngineState::Success,
                done: true,
            };
        }
        if result.next_method.is_some() && !result.frames.is_empty() {
            return self.fail("method handler returned both frames and next_method");
        }
        if result.next_method.is_none() && result.frames.is_empty() {
            return self.fail("method handler produced no continuation frame");
        }
        self.captures.extend(result.captures.clone());
        if !result.captures.is_empty() {
            self.method_captured = true;
        }
        if let Some(next_method) = result.next_method {
            // The handler is done with its method (hostapd METHOD_END -> PROPOSE_METHOD):
            // prune it and offer the method it asked for, still under the round bound.
            self.tried.insert(offered);
            return self.offer_method(next_method, Some(result.captures));
        }
        // CONTINUE (hostapd methodState CONTINUE -> METHOD_REQUEST): same offered method,
        // the handler built the next request itself.
        self.continue_method(result.frames, Some(result.captures))
    }

    fn continue_method(
        &mut self,
        frames: Vec<EapMessage>,
        captures: Option<Vec<Capture>>,
    ) -> EngineResult {
        if self.requests + frames.len() > MAX_REQUESTS {
            return self.fail(format!("request budget of {MAX_REQUESTS} exhausted"));
        }
        let mut tx_frames = Vec::new();
        for frame in &frames {
            tx_frames.push(self.build_request(frame.clone()));
        }
        EngineResult {
            tx_frames,
            captures: captures.unwrap_or_default(),
            state: self.state,
            done: false,
        }
    }

    fn offer_next(&mut self, captures: Option<Vec<Capture>>) -> EngineResult {
        if self.rounds >= MAX_NEGOTIATION_ROUNDS {
            return self.fail(format!("negotiation exceeded {MAX_NEGOTIATION_ROUNDS} rounds"));
        }
        if self.requests >= MAX_REQUESTS {
            return self.fail(format!("request budget of {MAX_REQUESTS} exhausted"));
        }
        let supported: Option<Vec<u8>> =
            self.supported.as_ref().map(|s| s.iter().copied().collect());
        let method = next_method(&self.methods, &self.tried, supported.as_deref());
        match method {
            Some(method) => self.offer_method(method, captures),
            None => self.fail("no mutually supported method left".to_string()),
        }
    }

    fn offer_method(&mut self, method: u8, captures: Option<Vec<Capture>>) -> EngineResult {
        if self.rounds >= MAX_NEGOTIATION_ROUNDS {
            return self.fail(format!("negotiation exceeded {MAX_NEGOTIATION_ROUNDS} rounds"));
        }
        if self.requests >= MAX_REQUESTS {
            return self.fail(format!("request budget of {MAX_REQUESTS} exhausted"));
        }
        let ctx = self.context();
        let Some(handler) = self.handlers.get_mut(&method) else {
            return self.fail(format!("no handler for EAP method type {method}"));
        };
        self.rounds += 1;
        self.offered = Some(method);
        let msg = handler.build_request(&ctx);
        EngineResult {
            tx_frames: vec![self.build_request(msg)],
            captures: captures.unwrap_or_default(),
            state: self.state,
            done: false,
        }
    }

    fn fail(&mut self, reason: impl Into<String>) -> EngineResult {
        self.state = EngineState::Failure;
        self.last_error = Some(reason.into());
        // No EAP-Failure frame on purpose: it would tell the supplicant the exchange died,
        // and the Pass-3 campaign deauths the client instead (EAPHammer-PARITY ADR 6).
        EngineResult {
            tx_frames: Vec::new(),
            captures: Vec::new(),
            state: EngineState::Failure,
            done: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eap::inner::{EAP_TYPE_GTC, EAP_TYPE_MD5};
    use crate::eap::packet::EapMessage;
    use wifit3_protocol::eap::{EAP_REQUEST, EAP_RESPONSE};

    const BSSID: &[u8; 6] = &[0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    const CLIENT: &[u8; 6] = &[0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn eap_of(frame: &[u8]) -> EapMessage {
        let body = extract_eap(frame).expect("frame carries EAPOL-EAP");
        parse_eap(&body).expect("well-formed EAP")
    }

    fn supplicant(msg: &EapMessage) -> Vec<u8> {
        wrap_eap(
            &build_eap(msg.code, msg.identifier, msg.eap_type, &msg.data).expect("valid"),
            true,
            BSSID,
            CLIENT,
        )
    }

    fn engine() -> EapEngine {
        EapEngine::new(BSSID, CLIENT, "cleartext", None).unwrap()
    }

    #[test]
    fn start_frame_is_identity_request() {
        let mut eng = engine();
        let frame = eng.start();
        let msg = eap_of(&frame);
        assert_eq!(msg.code, EAP_REQUEST);
        assert_eq!(msg.eap_type, EAP_TYPE_IDENTITY);
        assert!(msg.data.is_empty());
        assert_eq!(eng.state(), EngineState::Identity);
    }

    #[test]
    fn identity_then_gtc_end_to_end() {
        let mut eng = engine();
        let frame = eng.start();
        let req = eap_of(&frame);
        let result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: req.identifier,
            eap_type: EAP_TYPE_IDENTITY,
            data: b"alice".to_vec(),
        }));
        assert_eq!(result.state, EngineState::Negotiating);
        assert!(!result.done);
        let offer = eap_of(&result.tx_frames[0]);
        assert_eq!(offer.eap_type, EAP_TYPE_GTC);
        assert_eq!(offer.data, b"Password");

        let result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: offer.identifier,
            eap_type: EAP_TYPE_GTC,
            data: b"s3cr3t".to_vec(),
        }));
        assert_eq!(result.state, EngineState::Success);
        assert!(result.done);
        assert_eq!(result.captures[0].method, "gtc");
        assert_eq!(result.captures[0].secret, b"s3cr3t");
        let success = eap_of(&result.tx_frames[0]);
        assert_eq!(success.code, EAP_SUCCESS);
        assert_eq!(success.identifier, offer.identifier);
        assert_eq!(eng.captures()[0].method, "identity");
        assert_eq!(eng.captures()[1].method, "gtc");
        assert_eq!(eng.state(), EngineState::Success);
    }

    #[test]
    fn nak_prunes_gtc_then_md5_end_to_end() {
        let mut eng = engine();
        let frame = eng.start();
        let req = eap_of(&frame);
        let id_result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: req.identifier,
            eap_type: EAP_TYPE_IDENTITY,
            data: b"alice".to_vec(),
        }));
        // The NAK answers the GTC offer, so it carries the offer's identifier.
        let gtc_offer = eap_of(&id_result.tx_frames[0]);
        let result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: gtc_offer.identifier,
            eap_type: EAP_TYPE_NAK,
            data: vec![EAP_TYPE_MD5],
        }));
        assert_eq!(result.state, EngineState::Negotiating);
        let offer = eap_of(&result.tx_frames[0]);
        assert_eq!(offer.eap_type, EAP_TYPE_MD5);
        assert_eq!(offer.data[0], 16);
        let challenge = &offer.data[1..];
        assert_eq!(challenge.len(), 16);

        let joined = [&[offer.identifier][..], b"s3cr3t", challenge].concat();
        let chap_hash = crate::eap::inner::md5_hash(&[&joined]);
        let mut data = vec![16u8];
        data.extend_from_slice(&chap_hash);
        let result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: offer.identifier,
            eap_type: EAP_TYPE_MD5,
            data,
        }));
        assert_eq!(result.state, EngineState::Success);
        assert_eq!(result.captures[0].method, "md5");
    }

    #[test]
    fn malformed_eap_fails_closed() {
        let mut eng = engine();
        eng.start();
        let result = eng.process(&wrap_eap(&[0x09, 0x00, 0x00, 0x05, 0x01], true, BSSID, CLIENT));
        assert_eq!(result.state, EngineState::Failure);
        assert!(result.done);
        assert!(result.tx_frames.is_empty());
        assert!(eng.last_error.is_some());
    }

    #[test]
    fn non_eapol_frame_fails_closed() {
        let mut eng = engine();
        eng.start();
        let result = eng.process(&[0u8; 40]);
        assert_eq!(result.state, EngineState::Failure);
        assert!(eng.last_error.is_some());
    }

    #[test]
    fn truncated_eap_fails_closed() {
        let mut eng = engine();
        eng.start();
        // EAP Length field claims 100 bytes but the body carries only 5 (the baseline's
        // test_truncated_eap_fails_closed recipe).
        let result = eng.process(&wrap_eap(&[0x02, 0x00, 0x00, 0x64, 0x01], true, BSSID, CLIENT));
        assert_eq!(result.state, EngineState::Failure);
        assert!(eng.last_error.as_deref().unwrap().contains("exceeds"));
    }

    #[test]
    fn stale_identifier_is_ignored_then_recovers() {
        let mut eng = engine();
        let frame = eng.start();
        let req = eap_of(&frame);
        let stale = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: req.identifier.wrapping_add(1),
            eap_type: EAP_TYPE_IDENTITY,
            data: b"alice".to_vec(),
        }));
        assert_eq!(stale.state, EngineState::Identity);
        assert!(!stale.done);
        assert!(stale.tx_frames.is_empty());

        let result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: req.identifier,
            eap_type: EAP_TYPE_IDENTITY,
            data: b"alice".to_vec(),
        }));
        assert_eq!(result.state, EngineState::Negotiating);
    }

    #[test]
    fn process_before_start_fails() {
        let mut eng = engine();
        let result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: 0,
            eap_type: EAP_TYPE_IDENTITY,
            data: b"x".to_vec(),
        }));
        assert_eq!(result.state, EngineState::Failure);
        assert!(eng.last_error.as_deref() == Some("process() called before start()"));
    }

    #[test]
    fn terminal_state_is_idempotent() {
        let mut eng = engine();
        let frame = eng.start();
        let req = eap_of(&frame);
        let id_result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: req.identifier,
            eap_type: EAP_TYPE_IDENTITY,
            data: b"alice".to_vec(),
        }));
        let gtc_offer = eap_of(&id_result.tx_frames[0]);
        let result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: gtc_offer.identifier,
            eap_type: EAP_TYPE_GTC,
            data: b"s3cr3t".to_vec(),
        }));
        assert_eq!(result.state, EngineState::Success);
        assert!(result.done);
        let again = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: 0,
            eap_type: EAP_TYPE_IDENTITY,
            data: b"x".to_vec(),
        }));
        assert_eq!(again.state, EngineState::Success);
        assert!(again.done);
        assert!(again.tx_frames.is_empty());
        assert!(again.captures.is_empty());
    }

    #[test]
    fn unknown_strategy_raises() {
        assert!(EapEngine::new(BSSID, CLIENT, "nope", None).is_err());
    }

    #[test]
    fn bad_mac_raises() {
        assert!(EapEngine::new(&[1u8; 5], CLIENT, "cleartext", None).is_err());
        assert!(EapEngine::new(BSSID, &[1u8; 7], "cleartext", None).is_err());
    }

    #[test]
    fn empty_nak_list_fails_closed() {
        let mut eng = engine();
        let frame = eng.start();
        let req = eap_of(&frame);
        let id_result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: req.identifier,
            eap_type: EAP_TYPE_IDENTITY,
            data: b"alice".to_vec(),
        }));
        let gtc_offer = eap_of(&id_result.tx_frames[0]);
        let result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: gtc_offer.identifier,
            eap_type: EAP_TYPE_NAK,
            data: Vec::new(),
        }));
        assert_eq!(result.state, EngineState::Failure);
    }

    #[test]
    fn unexpected_method_type_fails_closed() {
        let mut eng = engine();
        let frame = eng.start();
        let req = eap_of(&frame);
        let id_result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: req.identifier,
            eap_type: EAP_TYPE_IDENTITY,
            data: b"alice".to_vec(),
        }));
        let gtc_offer = eap_of(&id_result.tx_frames[0]);
        // An MD5 response while GTC is offered: fail closed.
        let result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: gtc_offer.identifier,
            eap_type: EAP_TYPE_MD5,
            data: vec![16; 17],
        }));
        assert_eq!(result.state, EngineState::Failure);
    }

    #[test]
    fn client_sending_request_code_fails_closed() {
        let mut eng = engine();
        let frame = eng.start();
        let req = eap_of(&frame);
        let result = eng.process(&supplicant(&EapMessage {
            code: EAP_REQUEST,
            identifier: req.identifier,
            eap_type: EAP_TYPE_IDENTITY,
            data: Vec::new(),
        }));
        assert_eq!(result.state, EngineState::Failure);
    }

    #[test]
    fn empty_identity_fails_closed() {
        let mut eng = engine();
        let frame = eng.start();
        let req = eap_of(&frame);
        let result = eng.process(&supplicant(&EapMessage {
            code: EAP_RESPONSE,
            identifier: req.identifier,
            eap_type: EAP_TYPE_IDENTITY,
            data: Vec::new(),
        }));
        assert_eq!(result.state, EngineState::Failure);
    }
}
