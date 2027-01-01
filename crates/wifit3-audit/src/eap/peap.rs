//! PEAP outer method: TLS tunnel plus in-tunnel inner EAP negotiation (Pass 2.3b).
//!
//! The TLS connection itself lives behind the [`TlsBridge`] seam
//! ([`crate::eap::tls_bridge`]): the workspace has no TLS crate, so a real handshake is a
//! known gap. [`PeapHandler::fake`] builds a handler over [`FakeTlsBridge`] for tests and
//! engine-pure campaigns; a real bridge would be injected by the Phase 11/6 driver once a
//! TLS stack is available.
//!
//! Ground truth is the eaphammer hostapd fork:
//!
//! - PEAP Start is a one-octet EAP-TLS data field, `START | version` (PEAPv1). A peer that
//!   answers with a different version is rejected; only PEAPv1 completes here.
//! - One fragment per EAP-Request; the peer releases the next fragment with a one-octet ack
//!   carrying only the PEAP version.
//! - Phase 2 rides the same TLS connection as application data: the inner EAP exchange is
//!   written through `write_app` and read back through `read_app`.
//! - Inner negotiation mirrors the outer one: EAP-Request/Identity in-tunnel, then the first
//!   inner method of the configured inner strategy, pruning on NAK.
//! - Canonical shutdown after an MSCHAPv2 capture: MSCHAPv2 Success request in-tunnel, then the
//!   inner EAP-Success, then the outer EAP-Success.
//!
//! The MSCHAPv2 Success carries an unverifiable Authenticator Response (20 random octets): a
//! real supplicant rejects it, so the exchange ends after the credential was captured.
//!
//! Typed differences vs live Python:
//!
//! - Certificate provisioning (`cert.load_or_create`, lazy on first ClientHello) has no Rust
//!   counterpart yet: the workspace cannot do RSA keygen/X.509 without a bigint stack, and
//!   nothing could consume a certificate without a TLS stack. [`PeapHandler`] takes the
//!   bridge ready-made instead; see [`crate::eap::cert`] for the typed gap.
//! - The outbound fragmenters live on the handler (the bridge seam exposes accessors but the
//!   wire version is the handler's knowledge), not on the bridge as in `peap.py`.
//! - `force_version` is `Option<u8>`: `None` accepts the peer's version (the baseline's `-1`).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use wifit3_protocol::eap::{EAP_FAILURE, EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS};

use crate::eap::inner::{
    Capture, HandlerContext, HandlerResult, IdAllocator, MSCHAPV2_AUTH_RESPONSE_LEN,
    MSCHAPV2_OP_SUCCESS, MethodHandler,
};
use crate::eap::mschapv2::build_mschapv2_success_request;
use crate::eap::packet::{
    EAP_TYPE_GTC, EAP_TYPE_IDENTITY, EAP_TYPE_MD5, EAP_TYPE_MSCHAPV2, EAP_TYPE_NAK, EAP_TYPE_PEAP,
    EapMessage, EapParseError, build_eap, parse_eap,
};
use crate::eap::strategy::{get_inner_strategy, next_method};
use crate::eap::tls_bridge::{
    DEFAULT_MAX_FRAGMENT, DEFAULT_PHASE2_MAX_FRAGMENT, EAP_TLS_FLAGS_START, EAP_TLS_VERSION_MASK,
    FakeTlsBridge, TlsBridge, TlsFragmenter,
};

/// PEAP version forced for the tunnel (1 is PEAPv1, no crypto-binding TLV).
pub const PEAP_VERSION: u8 = 1;
const EAP_HEADER_LEN: usize = 4;
const MAX_INNER_BUFFER: usize = 0xFFFF;

/// PEAP exchange states (hostapd `eap_server_peap.c` state machine, collapsed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// The Start octet was sent, waiting for the TLS ClientHello.
    Start,
    /// The ClientHello arrived, the TLS handshake is in flight.
    Handshake,
    /// The tunnel is up and EAP-Request/Identity went inside it.
    InnerIdentity,
    /// An inner method is offered and its challenge/response loop is running.
    InnerMethod,
    /// The MSCHAPv2 Success request went inside the tunnel; waiting for the peer's
    /// one-octet `[op=3]` echo.
    InnerSuccess,
    /// The inner EAP-Success went inside the tunnel; waiting for the peer's last word.
    InnerTerm,
}

/// One PEAP exchange: a TLS tunnel that carries the inner EAP negotiation.
///
/// One instance per exchange and one TLS connection per instance. The handler owns both
/// directions of the EAP-TLS framing: every EAP-Request/PEAP it returns carries exactly one
/// fragment; a client ack (a one-octet EAP-Response/PEAP holding only the PEAP version)
/// releases the next queued fragment.
pub struct PeapHandler {
    methods: Vec<u8>,
    wire_version: u8,
    inner_handlers: HashMap<u8, Box<dyn MethodHandler>>,
    inner_username: Option<String>,
    inner_offered: Option<u8>,
    inner_tried: BTreeSet<u8>,
    #[allow(dead_code)]
    inner_supported: Option<BTreeSet<u8>>,
    inner_outstanding: Option<u8>,
    inner_alloc: Arc<IdAllocator>,
    /// Inner plaintext not yet a complete EAP message.
    inner_rx: Vec<u8>,
    phase: Phase,
    bridge: Box<dyn TlsBridge>,
    /// Inbound reassembly: one instance, because a message may span several fragments.
    frag: TlsFragmenter,
    /// Outbound fragmentation: handshake limit, then the phase-2 limit once established.
    out_frag: TlsFragmenter,
    phase2_frag: TlsFragmenter,
    /// EAP-TLS data fields (flags octet included) waiting for an ack.
    out_queue: Vec<Vec<u8>>,
}

impl PeapHandler {
    /// Build a handler over a [`FakeTlsBridge`] (no real TLS). Used by tests and by
    /// engine-pure campaigns; the exchange will progress through the framing states but no
    /// real cipher is ever established.
    pub fn fake() -> Self {
        Self::with_bridge(Box::new(FakeTlsBridge::new()), "balanced", None)
            .expect("the fake handler configuration is valid")
    }

    /// Build a handler over an injected [`TlsBridge`] (the real TLS seam).
    ///
    /// `force_version` is the PEAP version the Start octet advertises and the version a peer
    /// must answer with; `None` accepts the peer's version, which in practice must still be 1
    /// because only the PEAPv1 success path exists. PEAPv0 needs the result and
    /// crypto-binding TLVs this pass does not implement, so `Some(0)` is rejected.
    pub fn with_bridge(
        bridge: Box<dyn TlsBridge>,
        inner_strategy: &str,
        force_version: Option<u8>,
    ) -> Result<Self, String> {
        let strategy = get_inner_strategy(inner_strategy)?;
        if let Some(version) = force_version {
            if version != PEAP_VERSION {
                return Err(format!(
                    "force_version must be {PEAP_VERSION} (PEAPv1) or None (accept the peer's \
                     version); PEAPv0 needs the result and crypto-binding TLVs this pass does \
                     not implement, got {version}"
                ));
            }
            if strategy.peap_version != version {
                return Err(format!(
                    "inner strategy {inner_strategy:?} is defined for PEAPv{}, but \
                     force_version is {version}",
                    strategy.peap_version
                ));
            }
        }
        let wire_version = force_version.unwrap_or(PEAP_VERSION);
        let mut inner_handlers: HashMap<u8, Box<dyn MethodHandler>> = HashMap::new();
        inner_handlers.insert(EAP_TYPE_GTC, Box::new(crate::eap::gtc_handler::GtcHandler));
        inner_handlers.insert(EAP_TYPE_MD5, Box::new(crate::eap::md5_handler::Md5Handler::new()));
        inner_handlers.insert(
            EAP_TYPE_MSCHAPV2,
            Box::new(
                crate::eap::mschapv2_handler::Mschapv2Handler::new("wifit3")
                    .map_err(|e| e.to_string())?,
            ),
        );
        let frag =
            TlsFragmenter::new(DEFAULT_MAX_FRAGMENT, wire_version).map_err(|e| e.to_string())?;
        let out_frag =
            TlsFragmenter::new(DEFAULT_MAX_FRAGMENT, wire_version).map_err(|e| e.to_string())?;
        let phase2_frag = TlsFragmenter::new(DEFAULT_PHASE2_MAX_FRAGMENT, wire_version)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            methods: strategy.methods.to_vec(),
            wire_version,
            inner_handlers,
            inner_username: None,
            inner_offered: None,
            inner_tried: BTreeSet::new(),
            inner_supported: None,
            inner_outstanding: None,
            inner_alloc: Arc::new(IdAllocator::from_time()),
            inner_rx: Vec::new(),
            phase: Phase::Start,
            bridge,
            frag,
            out_frag,
            phase2_frag,
            out_queue: Vec::new(),
        })
    }

    /// True once the TLS handshake completed (the tunnel is carrying phase-2 data).
    pub fn established(&self) -> bool {
        self.bridge.established()
    }

    /// Negotiated cipher-suite name, or `None` before the tunnel exists.
    pub fn cipher(&self) -> Option<String> {
        self.bridge.cipher()
    }

    /// Negotiated TLS protocol version, or `None` before the tunnel exists.
    pub fn version(&self) -> Option<String> {
        self.bridge.version()
    }

    /// Consume one EAP-Response/PEAP and return the next frame of the tunnel.
    fn process_peap(
        &mut self,
        msg: &EapMessage,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, EapParseError> {
        if msg.eap_type != EAP_TYPE_PEAP {
            return Err(EapParseError(format!(
                "expected EAP-Response/PEAP, got EAP type {}",
                msg.eap_type
            )));
        }
        if self.phase == Phase::Start {
            self.accept_peer_version(&msg.data)?;
            self.phase = Phase::Handshake;
        } else {
            if msg.data.is_empty() {
                return Err(EapParseError("empty EAP-Response/PEAP data field".to_string()));
            }
            self.check_wire_version(&msg.data)?;
        }
        if self.is_ack(&msg.data) {
            // The peer's TLS ACK is its last word after the inner EAP-Success
            // (peap_outer_success=2, eap_peer_peap.c:887-891): the shutdown is complete.
            if self.phase == Phase::InnerTerm && self.out_queue.is_empty() {
                return Ok(HandlerResult { terminal: true, ..Default::default() });
            }
            return self.next_frame(ctx);
        }
        let complete = self.receive_tls(&msg.data)?;
        let Some(complete) = complete else {
            // Fragment not complete: ask for the rest (eap_server_tls_build_ack).
            return self.ack(ctx);
        };
        self.feed(&complete)?;
        match self.phase {
            Phase::Handshake => {
                let tls_out = self.handshake()?;
                self.queue_tls(tls_out)?;
                if self.bridge.established() {
                    self.phase = Phase::InnerIdentity;
                    let identity = self.build_inner_identity()?;
                    let records = self.write_app(&identity)?;
                    self.queue_tls(records)?;
                }
                self.next_frame(ctx)
            }
            Phase::InnerTerm => self.on_inner_term(ctx),
            _ => self.on_inner(ctx),
        }
    }

    // --- tunnel -------------------------------------------------------------------------------

    /// Validate the version the peer answered the Start octet with
    /// (eap_server_peap.c:1162-1178). Only PEAPv1 completes here.
    fn accept_peer_version(&mut self, data: &[u8]) -> Result<(), EapParseError> {
        if data.len() < 2 {
            return Err(EapParseError(
                "PEAP Start was answered without a TLS ClientHello".to_string(),
            ));
        }
        let peer_version = data[0] & EAP_TLS_VERSION_MASK;
        if peer_version != PEAP_VERSION {
            return Err(EapParseError(format!(
                "peer answered PEAP with version {peer_version}; only PEAPv{PEAP_VERSION} is \
                 implemented"
            )));
        }
        self.wire_version = peer_version;
        self.frag.version = peer_version;
        self.out_frag.version = peer_version;
        self.phase2_frag.version = peer_version;
        Ok(())
    }

    /// Every response after Start must carry the negotiated version (`proc_version`).
    fn check_wire_version(&self, data: &[u8]) -> Result<(), EapParseError> {
        let version = data[0] & EAP_TLS_VERSION_MASK;
        if version != self.wire_version {
            return Err(EapParseError(format!(
                "peer sent PEAP version {version} after negotiating version {}",
                self.wire_version
            )));
        }
        Ok(())
    }

    /// True for a bare flags octet (the PEAP version): the peer's fragment acknowledgement.
    /// A zero-length field is not an ack and is rejected instead of releasing a fragment.
    fn is_ack(&self, data: &[u8]) -> bool {
        data.len() == 1 && data[0] == self.wire_version
    }

    /// Reassemble one inbound EAP-TLS data field (flags octet included) or `None` if partial.
    fn receive_tls(&mut self, payload: &[u8]) -> Result<Option<Vec<u8>>, EapParseError> {
        self.frag
            .receive(payload)
            .map_err(|e| EapParseError(format!("malformed EAP-TLS fragment: {e}")))
    }

    /// Hand complete TLS record bytes to the inbound BIO.
    fn feed(&mut self, tls_bytes: &[u8]) -> Result<(), EapParseError> {
        self.bridge.feed(tls_bytes).map_err(|e| EapParseError(e.to_string()))
    }

    /// Fragment one TLS flight onto the outbound queue (phase-2 limit once established).
    fn queue_tls(&mut self, tls_bytes: Vec<u8>) -> Result<(), EapParseError> {
        if tls_bytes.is_empty() {
            return Ok(());
        }
        let fragmenter = if self.bridge.established() { &self.phase2_frag } else { &self.out_frag };
        let frames = fragmenter
            .fragment(&tls_bytes)
            .map_err(|e| EapParseError(format!("cannot fragment TLS output: {e}")))?;
        self.out_queue.extend(frames);
        Ok(())
    }

    /// Advance the handshake; return the TLS bytes produced so far.
    fn handshake(&mut self) -> Result<Vec<u8>, EapParseError> {
        self.bridge.handshake().map_err(|e| EapParseError(e.to_string()))
    }

    /// Encrypt inner plaintext; return the TLS records to fragment and send.
    fn write_app(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, EapParseError> {
        self.bridge.write_app(plaintext).map_err(|e| EapParseError(e.to_string()))
    }

    // --- inner EAP ------------------------------------------------------------------------------

    fn inner_context(&self) -> HandlerContext {
        let alloc = Arc::clone(&self.inner_alloc);
        HandlerContext::new(self.inner_username.clone(), Box::new(move || alloc.next()))
    }

    fn build_inner_identity(&mut self) -> Result<Vec<u8>, EapParseError> {
        let id = self.inner_alloc.next();
        self.inner_outstanding = Some(id);
        build_eap(EAP_REQUEST, id, EAP_TYPE_IDENTITY, &[]).map_err(EapParseError)
    }

    /// Read one inner EAP message out of the tunnel and answer it.
    fn on_inner(&mut self, ctx: &HandlerContext) -> Result<HandlerResult, EapParseError> {
        let (inner, _closed) = self.read_inner(false)?;
        match inner {
            // Nothing but TLS handshake/alert records (e.g. the peer's Finished).
            None => self.next_frame(ctx),
            Some(inner) => self.handle_inner(inner, ctx),
        }
    }

    /// Drain the tunnel and return `(message, closed)`.
    ///
    /// `message` is one complete inner EAP message, or `None` if none is due. `closed` is
    /// true when the peer closed the TLS stream cleanly; only [`Phase::InnerTerm`] passes
    /// `allow_close=true`, where that close ends the exchange. A message whose remainder has
    /// not arrived by the end of the drain fails closed instead of stalling, and two messages
    /// in one round is a protocol violation (a peer cannot answer a request it has not
    /// received yet).
    fn read_inner(
        &mut self,
        allow_close: bool,
    ) -> Result<(Option<EapMessage>, bool), EapParseError> {
        let mut closed = false;
        loop {
            match self
                .bridge
                .read_app()
                .map_err(|e| EapParseError(format!("TLS read failed: {e}")))?
            {
                None => break,
                Some(chunk) if chunk.is_empty() => {
                    if !allow_close {
                        return Err(EapParseError(
                            "the inner TLS stream closed before the exchange finished".to_string(),
                        ));
                    }
                    closed = true;
                    break;
                }
                Some(chunk) => {
                    self.inner_rx.extend_from_slice(&chunk);
                    if self.inner_rx.len() > MAX_INNER_BUFFER {
                        return Err(EapParseError("inner EAP buffer limit exceeded".to_string()));
                    }
                }
            }
        }
        if self.inner_rx.is_empty() {
            return Ok((None, closed));
        }
        if self.inner_rx.len() < EAP_HEADER_LEN {
            return Err(EapParseError(format!(
                "truncated inner EAP message: {} bytes",
                self.inner_rx.len()
            )));
        }
        let length = u16::from_be_bytes([self.inner_rx[2], self.inner_rx[3]]) as usize;
        if !(EAP_HEADER_LEN..=self.inner_rx.len()).contains(&length) {
            return Err(EapParseError(format!(
                "inner EAP Length {length} does not fit {} bytes",
                self.inner_rx.len()
            )));
        }
        let raw: Vec<u8> = self.inner_rx.drain(..length).collect();
        if !self.inner_rx.is_empty() {
            return Err(EapParseError(
                "more than one inner EAP message in a single round".to_string(),
            ));
        }
        Ok((Some(parse_eap(&raw)?), closed))
    }

    fn handle_inner(
        &mut self,
        inner: EapMessage,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, EapParseError> {
        if self.phase == Phase::InnerSuccess {
            if inner.code == EAP_FAILURE {
                // The peer rejected the Success request outright: the credential is already
                // captured (log-then-always-Success, ADR 6), so the exchange still ends in
                // the outer EAP-Success.
                return Ok(HandlerResult { terminal: true, ..Default::default() });
            }
            return self.on_inner_success_response(inner, ctx);
        }
        if inner.code != EAP_RESPONSE {
            return Err(EapParseError(format!(
                "expected an inner EAP Response, got code {}",
                inner.code
            )));
        }
        if inner.identifier != self.inner_outstanding.unwrap_or(0) {
            return Err(EapParseError(format!(
                "inner response identifier {} does not answer {:?}",
                inner.identifier, self.inner_outstanding
            )));
        }
        if self.phase == Phase::InnerIdentity {
            self.on_inner_identity(inner, ctx)
        } else {
            self.on_inner_method(inner, ctx)
        }
    }

    /// Inner Identity: remember the username and offer the first inner method.
    fn on_inner_identity(
        &mut self,
        inner: EapMessage,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, EapParseError> {
        if inner.eap_type != EAP_TYPE_IDENTITY {
            return Err(EapParseError(format!(
                "expected inner EAP-Response/Identity, got type {}",
                inner.eap_type
            )));
        }
        if inner.data.is_empty() {
            return Err(EapParseError("empty inner EAP-Response/Identity".to_string()));
        }
        self.inner_username = Some(String::from_utf8_lossy(&inner.data).to_string());
        let method = next_method(&self.methods, &self.inner_tried, None)
            .ok_or_else(|| EapParseError("inner strategy has no method to offer".to_string()))?;
        self.offer_inner(method)?;
        self.next_frame(ctx)
    }

    /// Inner method loop: NAK pruning, capture, or a continuation the handler asked for.
    fn on_inner_method(
        &mut self,
        inner: EapMessage,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, EapParseError> {
        if inner.eap_type == EAP_TYPE_NAK {
            let offered =
                self.inner_offered.expect("NAK only dispatched while an offer is outstanding");
            self.inner_tried.insert(offered);
            self.inner_supported = Some(inner.data.iter().copied().collect());
            let supported: Vec<u8> =
                self.inner_supported.iter().flat_map(|s| s.iter().copied()).collect();
            let method = next_method(&self.methods, &self.inner_tried, Some(&supported))
                .ok_or_else(|| {
                    EapParseError("no mutually supported inner method left".to_string())
                })?;
            self.offer_inner(method)?;
            return self.next_frame(ctx);
        }
        if inner.eap_type != self.inner_offered.unwrap_or(0) {
            return Err(EapParseError(format!(
                "unexpected inner EAP type {} while {:?} is offered",
                inner.eap_type, self.inner_offered
            )));
        }
        let offered = self.inner_offered.expect("narrowed by the check above");
        let inner_ctx = self.inner_context();
        let handler = self.inner_handlers.get_mut(&offered).ok_or_else(|| {
            EapParseError(format!("no inner handler for EAP method type {offered}"))
        })?;
        let result = handler.process_response(&inner, &inner_ctx)?;
        if result.terminal {
            if !result.frames.is_empty() || result.next_method.is_some() {
                return Err(EapParseError(
                    "terminal inner result must not carry frames or next_method".to_string(),
                ));
            }
            if result.captures.is_empty() {
                return Err(EapParseError("inner method handler produced no capture".to_string()));
            }
            if offered == EAP_TYPE_MSCHAPV2 {
                return self.begin_mschapv2_shutdown(result.captures, ctx);
            }
            return Ok(HandlerResult {
                captures: result.captures,
                terminal: true,
                ..Default::default()
            });
        }
        if result.next_method.is_some() && !result.frames.is_empty() {
            return Err(EapParseError(
                "inner method handler returned both frames and next_method".to_string(),
            ));
        }
        if let Some(next) = result.next_method {
            // hostapd METHOD_END -> PROPOSE_METHOD: prune the finished method, offer the next.
            self.inner_tried.insert(offered);
            if self.inner_tried.contains(&next) {
                return Err(EapParseError(format!("inner method {next} is already tried")));
            }
            self.offer_inner(next)?;
            return self.next_frame(ctx);
        }
        if result.frames.is_empty() {
            return Err(EapParseError(
                "inner method handler produced no continuation frame".to_string(),
            ));
        }
        for frame in &result.frames {
            let raw = build_eap(frame.code, frame.identifier, frame.eap_type, &frame.data)
                .map_err(EapParseError)?;
            let records = self.write_app(&raw)?;
            self.queue_tls(records)?;
        }
        self.inner_outstanding = result.frames.last().map(|f| f.identifier);
        self.next_frame(ctx)
    }

    /// Build the first Request of `method` and push it into the tunnel.
    fn offer_inner(&mut self, method: u8) -> Result<(), EapParseError> {
        let ctx = self.inner_context();
        let handler = self.inner_handlers.get_mut(&method).ok_or_else(|| {
            EapParseError(format!("no inner handler for EAP method type {method}"))
        })?;
        let request = handler.build_request(&ctx);
        self.inner_offered = Some(method);
        self.inner_outstanding = Some(request.identifier);
        self.phase = Phase::InnerMethod;
        let raw = build_eap(request.code, request.identifier, request.eap_type, &request.data)
            .map_err(EapParseError)?;
        let records = self.write_app(&raw)?;
        self.queue_tls(records)
    }

    /// Canonical PEAP shutdown after an MSCHAPv2 capture: Success request in-tunnel.
    ///
    /// The captures are reported on this CONTINUE round; the terminal round carries none
    /// (the engine accepts a terminal with no captures once the exchange has captured).
    fn begin_mschapv2_shutdown(
        &mut self,
        captures: Vec<Capture>,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, EapParseError> {
        let mschapv2_id = captures.last().map(|c| c.identifier).unwrap_or(0);
        // S= is derived from the password hash (RFC 2759 8.7); a server without the password
        // cannot produce a value the peer accepts, so 20 random octets keep the frame
        // well-formed and observer-indistinguishable from eaphammer's dummy response.
        let auth_response =
            wifit3_crypto::dh::os_random(MSCHAPV2_AUTH_RESPONSE_LEN).map_err(|e| {
                EapParseError(format!("cannot build the MSCHAPv2 authenticator response: {e}"))
            })?;
        let request =
            build_mschapv2_success_request(self.inner_alloc.next(), mschapv2_id, &auth_response);
        self.phase = Phase::InnerSuccess;
        self.inner_outstanding = Some(request.identifier);
        let raw = build_eap(request.code, request.identifier, request.eap_type, &request.data)
            .map_err(EapParseError)?;
        let records = self.write_app(&raw)?;
        self.queue_tls(records)?;
        let mut frame = self.next_frame(ctx)?;
        frame.captures = captures;
        Ok(frame)
    }

    /// The peer's answer to EAP-Request/MSCHAPv2 Success: one octet, op_code=3.
    fn on_inner_success_response(
        &mut self,
        inner: EapMessage,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, EapParseError> {
        if inner.code != EAP_RESPONSE {
            return Err(EapParseError(format!(
                "expected an inner EAP Response, got code {}",
                inner.code
            )));
        }
        if inner.identifier != self.inner_outstanding.unwrap_or(0) {
            return Err(EapParseError(format!(
                "inner response identifier {} does not answer {:?}",
                inner.identifier, self.inner_outstanding
            )));
        }
        if inner.eap_type != EAP_TYPE_MSCHAPV2 {
            return Err(EapParseError(format!(
                "expected inner EAP-Response/MSCHAPv2, got EAP type {}",
                inner.eap_type
            )));
        }
        if inner.data != vec![MSCHAPV2_OP_SUCCESS] {
            return Err(EapParseError(format!(
                "MSCHAPv2 Success echo must be the single octet {MSCHAPV2_OP_SUCCESS}, got {}",
                inner.data.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")
            )));
        }
        // hostapd SUCCESS_REQ -> SUCCESS: the inner EAP-Success follows (phase2_term).
        let inner_id = self.inner_alloc.next();
        self.inner_outstanding = Some(inner_id);
        self.phase = Phase::InnerTerm;
        let raw = build_eap(EAP_SUCCESS, inner_id, 0, &[]).map_err(EapParseError)?;
        let records = self.write_app(&raw)?;
        self.queue_tls(records)?;
        self.next_frame(ctx)
    }

    /// The peer's last word after the inner EAP-Success (eap_peer_peap.c:864-908).
    ///
    /// Four acceptable endings: a clean TLS close, an encrypted EAP-Success echo carrying the
    /// inner identifier, an inner EAP-Failure, or the one-octet TLS ack handled in
    /// `process_peap` before this method runs. Anything else fails closed.
    fn on_inner_term(&mut self, _ctx: &HandlerContext) -> Result<HandlerResult, EapParseError> {
        let (inner, closed) = self.read_inner(true)?;
        match inner {
            Some(inner) if inner.code == EAP_FAILURE => {
                Ok(HandlerResult { terminal: true, ..Default::default() })
            }
            Some(inner) if inner.code == EAP_SUCCESS => {
                if inner.identifier == self.inner_outstanding.unwrap_or(0) {
                    Ok(HandlerResult { terminal: true, ..Default::default() })
                } else {
                    Err(EapParseError("inner EAP-Success identifier mismatch".to_string()))
                }
            }
            Some(_) => Err(EapParseError(
                "unexpected inner EAP code after the inner EAP-Success".to_string(),
            )),
            None if closed => Ok(HandlerResult { terminal: true, ..Default::default() }),
            None => Err(EapParseError(
                "expected the peer's final word after the inner EAP-Success".to_string(),
            )),
        }
    }

    // --- outbound framing -------------------------------------------------------------------------

    /// One-octet EAP-Request/PEAP flags field: asks for the rest of a fragmented TLS
    /// message. The data field is `peap_version` alone; a zero-length field makes strict
    /// supplicants ignore the frame.
    fn ack(&mut self, ctx: &HandlerContext) -> Result<HandlerResult, EapParseError> {
        Ok(HandlerResult {
            frames: vec![EapMessage {
                code: EAP_REQUEST,
                identifier: ctx.next_identifier(),
                eap_type: EAP_TYPE_PEAP,
                data: vec![self.wire_version],
            }],
            ..Default::default()
        })
    }

    /// Pop one queued EAP-TLS fragment into an EAP-Request/PEAP.
    fn next_frame(&mut self, ctx: &HandlerContext) -> Result<HandlerResult, EapParseError> {
        if self.out_queue.is_empty() {
            return Err(EapParseError("no EAP-TLS fragment is queued to answer with".to_string()));
        }
        let payload = self.out_queue.remove(0);
        Ok(HandlerResult {
            frames: vec![EapMessage {
                code: EAP_REQUEST,
                identifier: ctx.next_identifier(),
                eap_type: EAP_TYPE_PEAP,
                data: payload,
            }],
            ..Default::default()
        })
    }
}

impl MethodHandler for PeapHandler {
    /// The tunnel verdict, so the engine's registry can report it without knowing PEAP.
    fn established(&self) -> bool {
        PeapHandler::established(self)
    }

    /// EAP-Request/PEAP carrying the one-octet Start field `START | version`.
    fn build_request(&mut self, ctx: &HandlerContext) -> EapMessage {
        EapMessage {
            code: EAP_REQUEST,
            identifier: ctx.next_identifier(),
            eap_type: EAP_TYPE_PEAP,
            data: vec![EAP_TLS_FLAGS_START | self.wire_version],
        }
    }

    fn process_response(
        &mut self,
        msg: &EapMessage,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, EapParseError> {
        self.process_peap(msg, ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eap::tls_bridge::{
        EAP_TLS_FLAGS_LENGTH_INCLUDED, EAP_TLS_FLAGS_MORE_FRAGMENTS, TlsBridgeError,
    };
    use std::sync::{Arc, Mutex, MutexGuard};
    use wifit3_protocol::eap::{EAP_FAILURE, EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS};

    /// The scripted tunnel's state: the "cipher" is the identity function, so inner EAP
    /// plaintext written through `write_app` is recorded verbatim and whatever the test
    /// injects into `peer_outbox` comes back from `read_app`. This exercises the PEAP state
    /// machine and the EAP-TLS framing without — and standing in for — real TLS crypto.
    #[derive(Debug)]
    struct ScriptedTls {
        established: bool,
        /// Bytes `handshake()` produces (the test configures a large flight to exercise
        /// outbound fragmentation).
        handshake_payload: Vec<u8>,
        /// Everything `write_app` produced, in order (the test's view of the tunnel).
        written: Vec<Vec<u8>>,
        /// Inner plaintext the test injects for `read_app` to return, in order.
        peer_outbox: std::collections::VecDeque<Vec<u8>>,
    }

    impl Default for ScriptedTls {
        fn default() -> Self {
            Self {
                established: false,
                handshake_payload: b"fake-server-hello".to_vec(),
                written: Vec::new(),
                peer_outbox: std::collections::VecDeque::new(),
            }
        }
    }

    /// Shared handle: the handler owns one end (moved into the bridge), the test keeps the
    /// Arc for inspection and injection — a moved `Box<dyn TlsBridge>` is unreachable.
    #[derive(Clone)]
    struct SharedTlsBridge {
        state: Arc<Mutex<ScriptedTls>>,
        fragmenter: TlsFragmenter,
        phase2_fragmenter: TlsFragmenter,
    }

    impl SharedTlsBridge {
        fn new() -> (Self, Arc<Mutex<ScriptedTls>>) {
            let state = Arc::new(Mutex::new(ScriptedTls::default()));
            (
                Self {
                    state: Arc::clone(&state),
                    fragmenter: TlsFragmenter::new(DEFAULT_MAX_FRAGMENT, PEAP_VERSION)
                        .expect("valid fragment size"),
                    phase2_fragmenter: TlsFragmenter::new(
                        DEFAULT_PHASE2_MAX_FRAGMENT,
                        PEAP_VERSION,
                    )
                    .expect("valid fragment size"),
                },
                state,
            )
        }
        fn lock(&self) -> MutexGuard<'_, ScriptedTls> {
            self.state.lock().unwrap_or_else(|p| p.into_inner())
        }
    }

    impl TlsBridge for SharedTlsBridge {
        fn established(&self) -> bool {
            self.lock().established
        }
        fn cipher(&self) -> Option<String> {
            self.established().then(|| "SCRIPTED-IDENTITY".to_string())
        }
        fn version(&self) -> Option<String> {
            self.established().then(|| "TLS1.2".to_string())
        }
        fn fragmenter(&self) -> &TlsFragmenter {
            &self.fragmenter
        }
        fn phase2_fragmenter(&self) -> &TlsFragmenter {
            &self.phase2_fragmenter
        }
        fn feed(&mut self, _tls_bytes: &[u8]) -> Result<(), TlsBridgeError> {
            Ok(())
        }
        fn drain(&mut self) -> Vec<u8> {
            Vec::new()
        }
        fn handshake(&mut self) -> Result<Vec<u8>, TlsBridgeError> {
            let mut state = self.lock();
            state.established = true;
            Ok(state.handshake_payload.clone())
        }
        fn read_app(&mut self) -> Result<Option<Vec<u8>>, TlsBridgeError> {
            Ok(self.lock().peer_outbox.pop_front())
        }
        fn write_app(&mut self, data: &[u8]) -> Result<Vec<u8>, TlsBridgeError> {
            self.lock().written.push(data.to_vec());
            Ok(data.to_vec())
        }
    }

    fn ctx() -> HandlerContext {
        let alloc = IdAllocator::new(1);
        HandlerContext::new(None, Box::new(move || alloc.next()))
    }

    fn resp(identifier: u8, data: Vec<u8>) -> EapMessage {
        EapMessage { code: EAP_RESPONSE, identifier, eap_type: EAP_TYPE_PEAP, data }
    }

    /// One EAP-TLS data field carrying `payload` as a complete (unfragmented) message.
    fn tls_field(payload: &[u8]) -> Vec<u8> {
        let mut data = vec![PEAP_VERSION];
        data.extend_from_slice(payload);
        data
    }

    fn scripted() -> (PeapHandler, Arc<Mutex<ScriptedTls>>) {
        let (bridge, state) = SharedTlsBridge::new();
        let handler = PeapHandler::with_bridge(Box::new(bridge), "balanced", None).unwrap();
        (handler, state)
    }

    fn lock(state: &Arc<Mutex<ScriptedTls>>) -> MutexGuard<'_, ScriptedTls> {
        state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Drive Start -> ClientHello -> handshake until the tunnel is up; return the inner
    /// EAP-Request/Identity the tunnel just wrote (EAP bytes, flags octet stripped).
    fn tunnel_up(handler: &mut PeapHandler) -> Vec<u8> {
        let start = handler.build_request(&ctx());
        assert_eq!(start.data, vec![EAP_TLS_FLAGS_START | PEAP_VERSION]);
        // Peer answers Start with version 1 + a ClientHello-ish TLS payload.
        let mut client_hello = vec![PEAP_VERSION, 0x16, 0x03, 0x01];
        client_hello.extend_from_slice(b"hello");
        let result =
            handler.process_response(&resp(start.identifier, client_hello), &ctx()).unwrap();
        assert!(!result.frames.is_empty(), "the handshake queues a server hello");
        assert!(handler.established());
        assert_eq!(handler.phase, Phase::InnerIdentity);
        // Ack the server-hello fragment; the inner Identity request comes next.
        let result = handler
            .process_response(&resp(result.frames[0].identifier, vec![PEAP_VERSION]), &ctx())
            .unwrap();
        assert!(!result.frames.is_empty());
        // The frame data is an EAP-TLS data field: flags octet + inner EAP bytes.
        let data = &result.frames[0].data;
        assert_eq!(data[0] & EAP_TLS_VERSION_MASK, PEAP_VERSION);
        data[1..].to_vec()
    }

    /// Answer the inner Identity, then NAK the GTC offer away so MSCHAPv2 is offered.
    /// Leaves the handler on the MSCHAPv2 challenge (inner_outstanding = challenge id).
    /// Inner plaintext rides the tunnel as EAP-TLS fragments (the peer encrypts it), so
    /// each round sends `tls_field(...)`, never a bare ack.
    fn reach_mschapv2(handler: &mut PeapHandler, state: &Arc<Mutex<ScriptedTls>>) {
        tunnel_up(handler);
        let identity = build_eap(
            EAP_RESPONSE,
            handler.inner_outstanding.unwrap(),
            EAP_TYPE_IDENTITY,
            b"alice",
        )
        .unwrap();
        let identity_field = tls_field(&identity);
        lock(state).peer_outbox.push_back(identity);
        let result = handler.process_response(&resp(1, identity_field), &ctx()).unwrap();
        assert!(!result.frames.is_empty());
        assert_eq!(handler.inner_offered, Some(EAP_TYPE_GTC));
        let nak = build_eap(
            EAP_RESPONSE,
            handler.inner_outstanding.unwrap(),
            EAP_TYPE_NAK,
            &[EAP_TYPE_MSCHAPV2],
        )
        .unwrap();
        let nak_field = tls_field(&nak);
        lock(state).peer_outbox.push_back(nak);
        let result = handler.process_response(&resp(1, nak_field), &ctx()).unwrap();
        assert!(!result.frames.is_empty());
        assert_eq!(handler.inner_offered, Some(EAP_TYPE_MSCHAPV2));
    }

    /// A well-formed EAP-Response/MSCHAPv2 body answering the outstanding challenge.
    fn mschapv2_response(identifier: u8) -> Vec<u8> {
        let name = b"CORP\\alice";
        let mut body = vec![2u8, identifier];
        let ms_len = (4 + 1 + 49 + name.len()) as u16;
        body.extend_from_slice(&ms_len.to_be_bytes());
        body.push(49);
        body.extend_from_slice(&[7u8; 16]); // peer challenge
        body.extend_from_slice(&[0u8; 8]); // reserved
        body.extend_from_slice(&[9u8; 24]); // nt response
        body.push(0); // flags
        body.extend_from_slice(name);
        build_eap(EAP_RESPONSE, identifier, EAP_TYPE_MSCHAPV2, &body).unwrap()
    }

    #[test]
    fn build_request_is_the_start_octet() {
        let (mut handler, _state) = scripted();
        let req = handler.build_request(&ctx());
        assert_eq!(req.code, EAP_REQUEST);
        assert_eq!(req.eap_type, EAP_TYPE_PEAP);
        assert_eq!(req.data, vec![EAP_TLS_FLAGS_START | PEAP_VERSION]);
        assert!(!handler.established());
    }

    #[test]
    fn start_transitions_to_handshake_and_establishes_on_handshake() {
        let (mut handler, state) = scripted();
        let start = handler.build_request(&ctx());
        let result = handler
            .process_response(&resp(start.identifier, vec![PEAP_VERSION, 0x16]), &ctx())
            .unwrap();
        assert!(!result.frames.is_empty());
        assert_eq!(handler.phase, Phase::InnerIdentity);
        assert!(lock(&state).established);
        assert!(handler.established());
        assert_eq!(handler.cipher().as_deref(), Some("SCRIPTED-IDENTITY"));
        assert_eq!(handler.version().as_deref(), Some("TLS1.2"));
    }

    #[test]
    fn wrong_peer_version_is_rejected() {
        let (mut handler, _state) = scripted();
        let start = handler.build_request(&ctx());
        // Version 0 in a 2-octet field: PEAPv0 needs the TLVs this pass lacks.
        let result = handler.process_response(&resp(start.identifier, vec![0x00, 0x16]), &ctx());
        assert!(result.is_err());
        // A bare version-0 octet never even reaches the version check (no ClientHello).
        let start = handler.build_request(&ctx());
        let result = handler.process_response(&resp(start.identifier, vec![0x00]), &ctx());
        assert!(result.is_err());
    }

    #[test]
    fn start_without_a_client_hello_is_rejected() {
        let (mut handler, _state) = scripted();
        let start = handler.build_request(&ctx());
        let result = handler.process_response(
            &resp(start.identifier, vec![EAP_TLS_FLAGS_START | PEAP_VERSION]),
            &ctx(),
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("ClientHello"));
    }

    #[test]
    fn empty_response_after_start_is_rejected() {
        let (mut handler, _state) = scripted();
        let start = handler.build_request(&ctx());
        handler
            .process_response(&resp(start.identifier, vec![PEAP_VERSION, 0x16]), &ctx())
            .unwrap();
        let result = handler.process_response(&resp(start.identifier, Vec::new()), &ctx());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("empty EAP-Response/PEAP"));
    }

    #[test]
    fn peap_v0_is_rejected_at_construction() {
        let (bridge, _state) = SharedTlsBridge::new();
        let err = match PeapHandler::with_bridge(Box::new(bridge), "balanced", Some(0)) {
            Ok(_) => panic!("PEAPv0 must be rejected at construction"),
            Err(e) => e,
        };
        assert!(err.contains("PEAPv0"));
    }

    #[test]
    fn unknown_inner_strategy_is_rejected() {
        let (bridge, _state) = SharedTlsBridge::new();
        let err = match PeapHandler::with_bridge(Box::new(bridge), "nope", None) {
            Ok(_) => panic!("an unknown inner strategy must be rejected"),
            Err(e) => e,
        };
        assert!(err.contains("unknown inner strategy"));
    }

    #[test]
    fn tunnel_up_writes_the_inner_identity_request() {
        let (mut handler, _state) = scripted();
        let inner = tunnel_up(&mut handler);
        let msg = parse_eap(&inner).unwrap();
        assert_eq!(msg.code, EAP_REQUEST);
        assert_eq!(msg.eap_type, EAP_TYPE_IDENTITY);
        assert!(msg.data.is_empty());
    }

    #[test]
    fn inner_nak_prunes_to_the_next_method() {
        let (mut handler, state) = scripted();
        reach_mschapv2(&mut handler, &state);
        // The MSCHAPv2 challenge request was written into the tunnel.
        let written = lock(&state).written.clone();
        let last = written.last().expect("the challenge was written");
        let msg = parse_eap(last).unwrap();
        assert_eq!(msg.eap_type, EAP_TYPE_MSCHAPV2);
        assert_eq!(msg.data[0], 1); // op_code CHALLENGE
    }

    /// Run the MSCHAPv2 capture round: returns the CONTINUE result carrying the capture and
    /// the in-tunnel MSCHAPv2 Success request (phase is now InnerSuccess).
    fn capture_round(handler: &mut PeapHandler, state: &Arc<Mutex<ScriptedTls>>) -> HandlerResult {
        reach_mschapv2(handler, state);
        let response = mschapv2_response(handler.inner_outstanding.unwrap());
        let field = tls_field(&response);
        lock(state).peer_outbox.push_back(response);
        let result = handler.process_response(&resp(1, field), &ctx()).unwrap();
        assert!(!result.terminal);
        assert_eq!(result.captures.len(), 1);
        assert_eq!(result.captures[0].method, "mschapv2");
        assert_eq!(result.captures[0].username.as_deref(), Some("alice"));
        assert!(!result.frames.is_empty());
        assert_eq!(handler.phase, Phase::InnerSuccess);
        result
    }

    #[test]
    fn mschapv2_capture_drives_the_canonical_shutdown() {
        let (mut handler, state) = scripted();
        capture_round(&mut handler, &state);
        // The peer echoes the Success request with the single octet [op=3].
        let echo = build_eap(
            EAP_RESPONSE,
            handler.inner_outstanding.unwrap(),
            EAP_TYPE_MSCHAPV2,
            &[MSCHAPV2_OP_SUCCESS],
        )
        .unwrap();
        let echo_field = tls_field(&echo);
        lock(&state).peer_outbox.push_back(echo);
        let result = handler.process_response(&resp(1, echo_field), &ctx()).unwrap();
        assert!(!result.terminal);
        assert_eq!(handler.phase, Phase::InnerTerm);
        assert!(!result.frames.is_empty());
        // The peer's last word: an encrypted inner EAP-Success echo, same identifier.
        let success_id = handler.inner_outstanding.unwrap();
        let last_word = build_eap(EAP_SUCCESS, success_id, 0, &[]).unwrap();
        let last_field = tls_field(&last_word);
        lock(&state).peer_outbox.push_back(last_word);
        let result = handler.process_response(&resp(1, last_field), &ctx()).unwrap();
        assert!(result.terminal);
        assert!(result.captures.is_empty(), "the capture landed on the CONTINUE round");
    }

    #[test]
    fn shutdown_accepts_a_clean_tls_close() {
        let (mut handler, state) = scripted();
        capture_round(&mut handler, &state);
        // Force the phase to InnerTerm with the success request already queued, then the
        // peer closes the TLS stream cleanly (read_app yields b"").
        handler.phase = Phase::InnerTerm;
        lock(&state).peer_outbox.push_back(Vec::new());
        let result = handler.process_response(&resp(1, tls_field(&[0x01, 0x02])), &ctx()).unwrap();
        assert!(result.terminal);
    }

    #[test]
    fn shutdown_accepts_an_inner_failure_for_the_success_request() {
        let (mut handler, state) = scripted();
        capture_round(&mut handler, &state);
        // The peer rejects the unverifiable S= with an inner EAP-Failure: still terminal.
        let failure = build_eap(EAP_FAILURE, handler.inner_outstanding.unwrap(), 0, &[]).unwrap();
        let failure_field = tls_field(&failure);
        lock(&state).peer_outbox.push_back(failure);
        let result = handler.process_response(&resp(1, failure_field), &ctx()).unwrap();
        assert!(result.terminal);
        assert_eq!(handler.phase, Phase::InnerSuccess);
    }

    #[test]
    fn shutdown_rejects_a_wrong_echo_octet() {
        let (mut handler, state) = scripted();
        capture_round(&mut handler, &state);
        // [op=2] instead of [op=3]: fail closed, the credential is already captured.
        let bad_echo =
            build_eap(EAP_RESPONSE, handler.inner_outstanding.unwrap(), EAP_TYPE_MSCHAPV2, &[2])
                .unwrap();
        let bad_field = tls_field(&bad_echo);
        lock(&state).peer_outbox.push_back(bad_echo);
        let result = handler.process_response(&resp(1, bad_field), &ctx());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("single octet 3"));
    }

    #[test]
    fn shutdown_rejects_a_mismatched_echo_identifier() {
        let (mut handler, state) = scripted();
        capture_round(&mut handler, &state);
        // wrapping_add: the inner identifier allocator seeds from the wall clock
        // (IdAllocator::from_time), so the outstanding id can be 255 and a plain
        // `+ 1` would panic with an arithmetic overflow (~1 run in 256).
        let bad_echo = build_eap(
            EAP_RESPONSE,
            handler.inner_outstanding.unwrap().wrapping_add(1),
            EAP_TYPE_MSCHAPV2,
            &[MSCHAPV2_OP_SUCCESS],
        )
        .unwrap();
        let bad_field = tls_field(&bad_echo);
        lock(&state).peer_outbox.push_back(bad_echo);
        let result = handler.process_response(&resp(1, bad_field), &ctx());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("does not answer"));
    }

    #[test]
    fn shutdown_rejects_an_ack_while_the_echo_is_due() {
        let (mut handler, _state) = scripted();
        capture_round(&mut handler, &_state);
        // A bare ack instead of the [op=3] echo: nothing is queued to answer with.
        let result = handler.process_response(&resp(1, vec![PEAP_VERSION]), &ctx());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("no EAP-TLS fragment"));
    }

    #[test]
    fn shutdown_rejects_an_unexpected_inner_message_after_the_eap_success() {
        let (mut handler, state) = scripted();
        capture_round(&mut handler, &state);
        // Reach InnerTerm: echo [op=3], then the inner EAP-Success goes out.
        let echo = build_eap(
            EAP_RESPONSE,
            handler.inner_outstanding.unwrap(),
            EAP_TYPE_MSCHAPV2,
            &[MSCHAPV2_OP_SUCCESS],
        )
        .unwrap();
        let echo_field = tls_field(&echo);
        lock(&state).peer_outbox.push_back(echo);
        handler.process_response(&resp(1, echo_field), &ctx()).unwrap();
        assert_eq!(handler.phase, Phase::InnerTerm);
        // An inner Identity response instead of the Success echo: fail closed.
        let wrong = build_eap(
            EAP_RESPONSE,
            handler.inner_outstanding.unwrap(),
            EAP_TYPE_IDENTITY,
            b"alice",
        )
        .unwrap();
        let wrong_field = tls_field(&wrong);
        lock(&state).peer_outbox.push_back(wrong);
        let result = handler.process_response(&resp(1, wrong_field), &ctx());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("unexpected inner EAP code"));
    }

    #[test]
    fn large_handshake_flight_is_fragmented_one_frame_per_request() {
        let (mut handler, state) = scripted();
        lock(&state).handshake_payload = vec![0xAB; 3000];
        let start = handler.build_request(&ctx());
        let mut client_hello = vec![PEAP_VERSION, 0x16, 0x03, 0x01];
        client_hello.extend_from_slice(b"hello");
        let result =
            handler.process_response(&resp(start.identifier, client_hello), &ctx()).unwrap();
        // One fragment per round: the first frame carries LENGTH_INCLUDED + the total.
        let first = &result.frames[0].data;
        assert!(first[0] & EAP_TLS_FLAGS_LENGTH_INCLUDED != 0);
        assert!(first[0] & EAP_TLS_FLAGS_MORE_FRAGMENTS != 0);
        let declared = u32::from_be_bytes([first[1], first[2], first[3], first[4]]) as usize;
        assert_eq!(declared, 3000);
        // Drain the remaining fragments with acks; the last clears MORE_FRAGMENTS.
        let mut frames_seen = 1;
        loop {
            let result = handler
                .process_response(&resp(result.frames[0].identifier, vec![PEAP_VERSION]), &ctx())
                .unwrap();
            let data = &result.frames[0].data;
            frames_seen += 1;
            if data.len() == 1 {
                break; // the inner Identity EAP field: not a TLS continuation
            }
            if data[0] & EAP_TLS_FLAGS_MORE_FRAGMENTS == 0 {
                break;
            }
        }
        assert_eq!(frames_seen, 3, "3000 octets over 1398/1298 limits");
    }

    #[test]
    fn incomplete_client_fragment_is_acknowledged_with_the_version_octet() {
        let (mut handler, _state) = scripted();
        let payload = b"0123456789";
        let fragger = TlsFragmenter::new(10, PEAP_VERSION).unwrap();
        let frames = fragger.fragment(payload).unwrap();
        assert!(frames.len() > 1);
        let start = handler.build_request(&ctx());
        // First (incomplete) fragment: the handler asks for the rest with a version octet.
        let result =
            handler.process_response(&resp(start.identifier, frames[0].clone()), &ctx()).unwrap();
        assert_eq!(result.frames.len(), 1);
        assert_eq!(result.frames[0].data, vec![PEAP_VERSION]);
        // The completing fragment drives the handshake.
        let result =
            handler.process_response(&resp(start.identifier, frames[1].clone()), &ctx()).unwrap();
        assert!(handler.established());
        assert!(!result.frames.is_empty());
    }

    #[test]
    fn malformed_tls_fragment_is_rejected() {
        let (mut handler, _state) = scripted();
        let start = handler.build_request(&ctx());
        // A continuation fragment without a LENGTH_INCLUDED start is malformed.
        let result = handler.process_response(
            &resp(start.identifier, vec![PEAP_VERSION | EAP_TLS_FLAGS_MORE_FRAGMENTS, 0x01]),
            &ctx(),
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("malformed EAP-TLS fragment"));
    }
}
