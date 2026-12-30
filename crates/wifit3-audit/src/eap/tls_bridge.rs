//! TLS-over-EAP bridge seam (Phase 9).
//!
//! The workspace has NO TLS stack and no external TLS crate may be added (CI packaging gate).
//! Real TLS handshake is therefore a *known gap*, isolated behind this trait seam:
//!
//! - ``TlsBridge``: the trait every TLS-capable driver implements (feed/drain/handshake/
//!   read_app/write_app + fragmenters).
//! - ``FakeTlsBridge``: a no-op implementation for tests and for engine-pure campaigns that
//!   never complete a real handshake. It can never produce real cipher material, never verifies
//!   a certificate, and never talks to a real supplicant.
//! - ``TlsFragmenter``: the EAP-TLS framing of RFC 5216 / hostapd (flags octet, length
//!   included, more-fragments, version in low 3 bits). Pure std, fully testable.
//!
//! Typed difference vs live Python: the live ``tls_bridge.py`` drives a real ``ssl.SSLObject``
//! over ``ssl.MemoryBIO`` with pinned TLS 1.2 and real PEM certificates. Here there is no
//! OpenSSL binding; ``TlsBridge`` is injectable so the engine and PEAP handler never link a
//! TLS crate. Everything the seam cannot do (real handshake, real cipher, real cert chain) is
//! documented per-method below and in ``PEAP_TLS_GAP``.

/// EAP-TLS flags octet bits (RFC 5216 2.1, eap_tls_common.h:62-65).
pub const EAP_TLS_FLAGS_LENGTH_INCLUDED: u8 = 0x80;
pub const EAP_TLS_FLAGS_MORE_FRAGMENTS: u8 = 0x40;
pub const EAP_TLS_FLAGS_START: u8 = 0x20;
pub const EAP_TLS_VERSION_MASK: u8 = 0x07;

/// PEAPv0/v1; EAP-TLS itself always uses version 0.
pub const EAP_TLS_MAX_SUPPORTED_VERSION: u8 = 1;
/// hostapd caps a reassembled TLS message at 64 KiB.
pub const MAX_TLS_MESSAGE: usize = 65536;
/// Cap for TLS bytes waiting in the inbound BIO.
pub const MAX_PENDING_IN: usize = 256 * 1024;
/// 16-bit EAP Length minus the 5-byte Request/Response header.
pub const MAX_FRAGMENT: usize = 65530;
/// flags + 4-byte total length + at least one payload octet.
pub const MIN_FRAGMENT: usize = 6;
/// Default EAP-TLS handshake limit: keeps the enclosing EAP message inside one EAPOL frame.
pub const DEFAULT_MAX_FRAGMENT: usize = 1398;
/// Default phase-2 limit once the tunnel carries inner EAP.
pub const DEFAULT_PHASE2_MAX_FRAGMENT: usize = 1298;

/// A malformed EAP-TLS fragment or a failed TLS tunnel. Always fail closed on this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsBridgeError(pub String);

impl std::fmt::Display for TlsBridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TlsBridgeError {}

impl From<String> for TlsBridgeError {
    fn from(s: String) -> Self {
        Self(s)
    }
}

/// Certificate material handed to a TLS bridge. The workspace cannot generate or parse real
/// PEM/RSA without an external crate or the openssl CLI, so this is a plain data carrier.
/// Real provisioning (cert.load_or_create / RSA keygen / X.509 assembly) is a known gap;
/// tests inject an empty/synthetic bundle and the PEAP handler fails closed when a real bridge
/// cannot be built from it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CertBundle {
    pub ca_cert_pem: Vec<u8>,
    pub ca_key_pem: Vec<u8>,
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub chain_pem: Vec<u8>,
}

impl CertBundle {
    pub fn empty() -> Self {
        Self::default()
    }
}

/// EAP-TLS fragmenter/reassembler for one direction of one EAP method.
///
/// ``version`` is the low-three-bits field of the flags octet: 0 for EAP-TLS, 1 for PEAPv0/v1.
/// It is mutable so a PEAP handler can set it after construction, and revalidated on every
/// ``fragment`` call.
#[derive(Debug, Clone)]
pub struct TlsFragmenter {
    max: usize,
    pub version: u8,
    buffer: Vec<u8>,
    expected: Option<usize>,
}

impl TlsFragmenter {
    pub fn new(max_fragment: usize, version: u8) -> Result<Self, TlsBridgeError> {
        if !(MIN_FRAGMENT..=MAX_FRAGMENT).contains(&max_fragment) {
            return Err(TlsBridgeError(format!(
                "max_fragment must be in [{MIN_FRAGMENT}, {MAX_FRAGMENT}], got {max_fragment}"
            )));
        }
        if version > EAP_TLS_MAX_SUPPORTED_VERSION {
            return Err(TlsBridgeError(format!("unsupported EAP-TLS version {version}")));
        }
        Ok(Self { max: max_fragment, version, buffer: Vec::new(), expected: None })
    }

    pub fn max_fragment(&self) -> usize {
        self.max
    }

    pub fn complete(&self) -> bool {
        self.expected.is_none() && self.buffer.is_empty()
    }

    pub fn reset(&mut self) {
        self.buffer.clear();
        self.expected = None;
    }

    /// Split one TLS message into EAP-TLS data fields, hostapd order and flags.
    pub fn fragment(&self, payload: &[u8]) -> Result<Vec<Vec<u8>>, TlsBridgeError> {
        if payload.is_empty() {
            return Ok(Vec::new());
        }
        if payload.len() > MAX_TLS_MESSAGE {
            return Err(TlsBridgeError(format!(
                "TLS message of {} octets exceeds the {MAX_TLS_MESSAGE} cap",
                payload.len()
            )));
        }
        if self.version > EAP_TLS_MAX_SUPPORTED_VERSION {
            return Err(TlsBridgeError(format!("unsupported EAP-TLS version {}", self.version)));
        }

        if payload.len() < self.max {
            return Ok(vec![[&[self.version][..], payload].concat()]);
        }

        let total = payload.len();
        let mut frames = Vec::new();
        let mut offset = 0;
        while offset < total {
            let first = offset == 0;
            let overhead = if first { 5 } else { 1 };
            let chunk = &payload[offset..offset + (self.max - overhead).min(total - offset)];
            offset += chunk.len();
            let mut flags = self.version;
            if first {
                flags |= EAP_TLS_FLAGS_LENGTH_INCLUDED;
            }
            if offset < total {
                flags |= EAP_TLS_FLAGS_MORE_FRAGMENTS;
            }
            let mut frame = vec![flags];
            if first {
                frame.extend_from_slice(&(total as u32).to_be_bytes());
            }
            frame.extend_from_slice(chunk);
            frames.push(frame);
        }
        Ok(frames)
    }

    /// Feed one inbound EAP-TLS data field; return the payload once it is complete.
    /// A framing error also drops any partially reassembled message (the baseline's
    /// ``_reject`` resets before raising): a failed stream never resynchronises silently.
    pub fn receive(&mut self, data: &[u8]) -> Result<Option<Vec<u8>>, TlsBridgeError> {
        if data.is_empty() {
            return Err(self._reject("empty EAP-TLS fragment"));
        }
        if data.len() > MAX_TLS_MESSAGE {
            return Err(self._reject(&format!(
                "EAP-TLS fragment of {} octets exceeds the buffer cap",
                data.len()
            )));
        }

        let flags = data[0];
        let version = flags & EAP_TLS_VERSION_MASK;
        if version > EAP_TLS_MAX_SUPPORTED_VERSION {
            return Err(self._reject(&format!("unsupported EAP-TLS version {version}")));
        }
        let more = flags & EAP_TLS_FLAGS_MORE_FRAGMENTS != 0;
        let body = &data[1..];

        if flags & EAP_TLS_FLAGS_LENGTH_INCLUDED != 0 {
            if body.len() < 4 {
                return Err(
                    self._reject("LENGTH_INCLUDED fragment shorter than its 4-byte length field")
                );
            }
            let declared = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
            let body = &body[4..];
            if declared == 0 {
                return Err(self._reject("LENGTH_INCLUDED fragment declares a zero-length message"));
            }
            if declared > MAX_TLS_MESSAGE {
                return Err(self._reject(&format!(
                    "declared TLS message of {declared} octets exceeds the buffer cap"
                )));
            }
            if self.expected.is_some() {
                return Err(
                    self._reject("LENGTH_INCLUDED fragment while a message is already in progress")
                );
            }
            if body.len() > declared {
                return Err(self._reject("first fragment exceeds its declared total length"));
            }
            if !more {
                if body.len() != declared {
                    return Err(
                        self._reject("final fragment does not complete its declared length")
                    );
                }
                return Ok(Some(body.to_vec()));
            }
            self.buffer = body.to_vec();
            self.expected = Some(declared);
            return Ok(None);
        }

        if self.expected.is_none() {
            if more {
                return Err(self._reject("continuation fragment without a LENGTH_INCLUDED start"));
            }
            return Ok(Some(body.to_vec()));
        }

        let expected = self.expected.expect("checked above");
        if self.buffer.len() + body.len() > expected {
            return Err(self._reject("reassembled message exceeds the declared total length"));
        }
        self.buffer.extend_from_slice(body);
        if more {
            return Ok(None);
        }
        if self.buffer.len() != expected {
            return Err(self._reject("final fragment does not complete the declared total length"));
        }
        let payload = std::mem::take(&mut self.buffer);
        self.expected = None;
        Ok(Some(payload))
    }

    fn _reject(&mut self, reason: &str) -> TlsBridgeError {
        self.reset();
        TlsBridgeError(reason.to_string())
    }
}

/// One TLS server connection driven by EAP-TLS fragments, in memory.
pub trait TlsBridge: Send {
    /// True once the TLS handshake completed (the tunnel is carrying phase-2 data).
    fn established(&self) -> bool;
    /// Negotiated cipher-suite name, or None before the tunnel exists.
    fn cipher(&self) -> Option<String>;
    /// Negotiated protocol version, or None before the tunnel exists.
    fn version(&self) -> Option<String>;
    /// The EAP-TLS fragmenter for the outer method.
    fn fragmenter(&self) -> &TlsFragmenter;
    /// The phase-2 fragmenter (smaller limit once established).
    fn phase2_fragmenter(&self) -> &TlsFragmenter;
    /// Hand complete TLS record bytes (already reassembled) to the inbound BIO.
    fn feed(&mut self, tls_bytes: &[u8]) -> Result<(), TlsBridgeError>;
    /// Every TLS byte currently waiting to go out.
    fn drain(&mut self) -> Vec<u8>;
    /// Advance the handshake; return the TLS bytes produced so far.
    fn handshake(&mut self) -> Result<Vec<u8>, TlsBridgeError>;
    /// Read inner plaintext. Ok(None) = nothing available yet; Ok(Some(vec![])) = closed.
    fn read_app(&mut self) -> Result<Option<Vec<u8>>, TlsBridgeError>;
    /// Encrypt inner plaintext; return the TLS records to fragment and send.
    fn write_app(&mut self, data: &[u8]) -> Result<Vec<u8>, TlsBridgeError>;
}

/// No-op TLS bridge: no handshake, no cipher, no real records. Every phase-2 write is echoed
/// back as-is so the engine can exercise the framing loop without a TLS stack. ``handshake``
/// immediately marks the bridge established.
///
/// What this fake can NOT do (the real-TLS gap): no handshake, no cipher suites, no key
/// exchange, no certificate verification, no record encryption/decryption, no real inner
/// plaintext — ``read_app`` never yields peer data because there is no peer crypto. It exists
/// so the PEAP state machine and the engine can be tested end to end; a real supplicant
/// handshake against it fails at the first TLS record.
#[derive(Debug, Clone)]
pub struct FakeTlsBridge {
    established: bool,
    out_queue: Vec<u8>,
    fragmenter: TlsFragmenter,
    phase2_fragmenter: TlsFragmenter,
}

impl Default for FakeTlsBridge {
    fn default() -> Self {
        Self {
            established: false,
            out_queue: Vec::new(),
            fragmenter: TlsFragmenter::new(DEFAULT_MAX_FRAGMENT, 0)
                .expect("default fragment size is valid"),
            phase2_fragmenter: TlsFragmenter::new(DEFAULT_PHASE2_MAX_FRAGMENT, 0)
                .expect("default phase2 fragment size is valid"),
        }
    }
}

impl FakeTlsBridge {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn mark_established(&mut self) {
        self.established = true;
    }
}

impl TlsBridge for FakeTlsBridge {
    fn established(&self) -> bool {
        self.established
    }
    fn cipher(&self) -> Option<String> {
        None
    }
    fn version(&self) -> Option<String> {
        None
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
        std::mem::take(&mut self.out_queue)
    }
    fn handshake(&mut self) -> Result<Vec<u8>, TlsBridgeError> {
        self.established = true;
        Ok(Vec::new())
    }
    fn read_app(&mut self) -> Result<Option<Vec<u8>>, TlsBridgeError> {
        Ok(None)
    }
    fn write_app(&mut self, data: &[u8]) -> Result<Vec<u8>, TlsBridgeError> {
        // Echo: the "cipher" is the identity function, so phase-2 plaintext loops back.
        Ok(data.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmenter_round_trip_single_frame() {
        let frag = TlsFragmenter::new(DEFAULT_MAX_FRAGMENT, 0).unwrap();
        let payload = b"hello tls";
        let frames = frag.fragment(payload).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0][0], 0); // version 0, no flags
        assert_eq!(&frames[0][1..], payload);
        assert!(frag.complete());
    }

    #[test]
    fn fragmenter_splits_long_payload() {
        let frag = TlsFragmenter::new(10, 0).unwrap();
        let payload = (0..40u8).collect::<Vec<_>>();
        let frames = frag.fragment(&payload).unwrap();
        assert!(frames.len() > 1);
        // First frame carries LENGTH_INCLUDED + total length.
        assert!(frames[0][0] & EAP_TLS_FLAGS_LENGTH_INCLUDED != 0);
        let declared =
            u32::from_be_bytes([frames[0][1], frames[0][2], frames[0][3], frames[0][4]]) as usize;
        assert_eq!(declared, payload.len());
        // Last frame clears MORE_FRAGMENTS.
        assert!(frames.last().unwrap()[0] & EAP_TLS_FLAGS_MORE_FRAGMENTS == 0);
        // fragment() is outbound-only: nothing is pending on this fragmenter until an
        // inbound fragment is received.
        assert!(frag.complete());
        let mut rx = TlsFragmenter::new(10, 0).unwrap();
        assert!(rx.receive(&frames[0]).unwrap().is_none());
        assert!(!rx.complete());
    }

    #[test]
    fn fragmenter_reassemble() {
        let mut frag = TlsFragmenter::new(DEFAULT_MAX_FRAGMENT, 0).unwrap();
        let payload = b"reassemble me";
        let frames = frag.fragment(payload).unwrap();
        // Feed all but the last: None.
        for f in &frames[..frames.len() - 1] {
            assert!(frag.receive(f).unwrap().is_none());
        }
        let out = frag.receive(frames.last().unwrap()).unwrap().unwrap();
        assert_eq!(out, payload);
        assert!(frag.complete());
    }

    #[test]
    fn fragmenter_rejects_bad_version() {
        assert!(TlsFragmenter::new(100, 2).is_err());
        assert!(TlsFragmenter::new(5, 0).is_err()); // below MIN_FRAGMENT
    }

    #[test]
    fn fake_bridge_handshake_marks_established_and_echoes_app_data() {
        let mut b = FakeTlsBridge::new();
        assert!(!b.established());
        b.handshake().unwrap();
        assert!(b.established());
        // The fake "cipher" is the identity function: phase-2 plaintext loops back verbatim.
        assert_eq!(b.write_app(b"x").unwrap(), b"x");
        // read_app never yields peer data: there is no peer crypto behind the fake.
        assert!(b.read_app().unwrap().is_none());
    }

    #[test]
    fn fake_bridge_exposes_both_fragmenters() {
        let b = FakeTlsBridge::new();
        assert_eq!(b.fragmenter().max_fragment(), DEFAULT_MAX_FRAGMENT);
        assert_eq!(b.phase2_fragmenter().max_fragment(), DEFAULT_PHASE2_MAX_FRAGMENT);
    }
}
