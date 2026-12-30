//! EAP family primitives (Phase 9): packet, eapol0, strategy, inner, mschapv2,
//! gtc_handler, md5_handler, mschapv2_handler, engine, peap, tls_bridge (seam), cert.
//!
//! The rogue-AP EAP server surface (the baseline's `wifit3.eap` package): the pure state
//! machine ([`EapEngine`]), the method-handler seam ([`MethodHandler`] + the GTC/MD5/
//! MSCHAPv2 handlers), the PEAP outer method ([`PeapHandler`]) over the injectable TLS seam
//! ([`TlsBridge`]), and the certificate primitives ([`cert`]). Real TLS is a known gap: see
//! [`tls_bridge`] and [`cert`] for the typed seams and what the fakes cannot do.

pub mod cert;
pub mod eapol0;
pub mod engine;
pub mod gtc_handler;
pub mod inner;
pub mod md5_handler;
pub mod mschapv2;
pub mod mschapv2_handler;
pub mod packet;
pub mod peap;
pub mod strategy;
pub mod tls_bridge;

pub use packet::{
    EAP_TYPE_FAST, EAP_TYPE_GTC, EAP_TYPE_IDENTITY, EAP_TYPE_MD5, EAP_TYPE_MSCHAPV2, EAP_TYPE_NAK,
    EAP_TYPE_PEAP, EAP_TYPE_TLS, EAP_TYPE_TTLS, EapMessage, EapParseError, build_eap, parse_eap,
};

pub use eapol0::{extract_eap, wrap_eap};

pub use strategy::{
    InnerStrategy, NEGOTIATION_STRATEGY_NAMES, get_inner_strategy, inner_strategies,
    negotiation_strategy, next_method,
};

pub use inner::{
    Capture, HandlerContext, HandlerResult, IdAllocator, MD5_CHALLENGE_LEN, MD5_VALUE_SIZE,
    MSCHAPV2_AUTH_RESPONSE_LEN, MSCHAPV2_CHALLENGE_HASH_LEN, MSCHAPV2_CHALLENGE_LEN,
    MSCHAPV2_HEADER_LEN, MSCHAPV2_MAX_SERVER_ID, MSCHAPV2_MIN_RESPONSE_LEN,
    MSCHAPV2_NT_RESPONSE_LEN, MSCHAPV2_OP_CHALLENGE, MSCHAPV2_OP_RESPONSE, MSCHAPV2_OP_SUCCESS,
    MSCHAPV2_RESERVED_LEN, MSCHAPV2_VALUE_SIZE, MethodHandler, build_gtc_request,
    build_identity_request, build_md5_request, handle_gtc_response, handle_identity_response,
    handle_md5_response, new_md5_challenge, new_mschapv2_challenge, strip_domain,
};

pub use mschapv2::{
    build_mschapv2_challenge_request, build_mschapv2_success_request, handle_mschapv2_response,
};

pub use gtc_handler::GtcHandler;
pub use md5_handler::Md5Handler;
pub use mschapv2_handler::Mschapv2Handler;

pub use engine::{EapEngine, EngineResult, EngineState, MethodFactory, default_method_handlers};

pub use peap::{PEAP_VERSION, PeapHandler, Phase};

pub use tls_bridge::{
    CertBundle, DEFAULT_MAX_FRAGMENT, DEFAULT_PHASE2_MAX_FRAGMENT, EAP_TLS_FLAGS_LENGTH_INCLUDED,
    EAP_TLS_FLAGS_MORE_FRAGMENTS, EAP_TLS_FLAGS_START, EAP_TLS_VERSION_MASK, FakeTlsBridge,
    TlsBridge, TlsBridgeError, TlsFragmenter,
};

pub use cert::{
    CertError, DEFAULT_CERT_IDENTITY, cert_names_for, default_cert_dir, load_or_create,
    requested_sans, validated_common_name,
};
