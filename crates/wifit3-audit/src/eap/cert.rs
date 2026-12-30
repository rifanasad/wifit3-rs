//! X.509/DER provisioning primitives for the rogue EAP server certificate
//! (port of `eap/cert.py`, EAPHammer-PARITY 3.2 item 4).
//!
//! What this module is: the byte-faithful DER writer/reader layer (`cert.py`'s `_tlv` family
//! and cache-validator reader), the certificate-name validators (`_validated_common_name`,
//! `_requested_sans`) and the SSID-derived identity pair the campaign provisions with
//! (`cert_names_for` in `campaign.py`). All pure, all tested.
//!
//! What this module is NOT yet — the typed gap: `cert.generate` / `cert.load_or_create`
//! (RSA keygen, PKCS#1 v1.5 SHA-256 signing, X.509 v3 assembly, PEM caching). Three
//! workspace constraints block the port, in order of hardness:
//!
//! 1. No TLS stack exists here (see [`crate::eap::tls_bridge`]): even a perfectly provisioned
//!    certificate has no consumer until a real [`crate::eap::tls_bridge::TlsBridge`] exists.
//! 2. No new crates: RSA needs arbitrary-precision arithmetic; the workspace dependency set
//!    has no bigint crate, and `wifit3-crypto`'s modular exponentiation is specialised to the
//!    fixed DH group prime, not general RSA moduli.
//! 3. CI gate: spawning the `openssl` CLI or dynamically loading libcrypto at runtime is
//!    rejected, which is how the baseline avoids `cryptography`/`pyOpenSSL` — the same wall
//!    applies here.
//!
//! So [`load_or_create`] is a typed seam: it validates the requested identity exactly like
//! the baseline, then fails closed with [`CertError::NoTlsStack`]. A future phase with a TLS
//! stack and a bigint decision (hand-rolled limbs or an approved crate) replaces the error
//! with the real provisioning; every caller already has the typed failure path.
//!
//! Why SAN is mandatory (baseline note kept): eaphammer's cert wizard emits CN-only
//! certificates, which modern supplicants reject; [`requested_sans`] always yields at least
//! `[common_name]`.

use std::path::PathBuf;

/// Re-exported so certificate callers reach the bundle type from one module.
pub use crate::eap::tls_bridge::CertBundle;

/// Longest common name the baseline accepts (the CA name appends " CA").
pub const MAX_COMMON_NAME_LEN: usize = 61;
/// Longest SAN entry the baseline accepts.
pub const MAX_NAME_LEN: usize = 253;
/// Fallback certificate identity when the SSID cannot be one (campaign.py `_DEFAULT_CN`).
pub const DEFAULT_CERT_IDENTITY: &str = "wifit3-eap";

// --- DER writer (cert.py `_length`..`_context_primitive`) -------------------------------------

/// DER length octets: short form below 128, otherwise `0x80|n` followed by n big-endian
/// bytes. Definite lengths only, which is all X.509 needs.
pub fn der_length(size: usize) -> Vec<u8> {
    if size < 0x80 {
        return vec![size as u8];
    }
    let mut encoded = Vec::new();
    let mut value = size;
    while value > 0 {
        encoded.insert(0, (value & 0xFF) as u8);
        value >>= 8;
    }
    let mut out = vec![0x80 | encoded.len() as u8];
    out.extend_from_slice(&encoded);
    out
}

/// One DER element: tag, definite length, value.
pub fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_length(value.len()));
    out.extend_from_slice(value);
    out
}

/// DER SEQUENCE (0x30).
pub fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let joined: Vec<u8> = parts.concat();
    der_tlv(0x30, &joined)
}

/// DER SET (0x31).
pub fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let joined: Vec<u8> = parts.concat();
    der_tlv(0x31, &joined)
}

/// Non-negative INTEGER from big-endian magnitude bytes: minimal two's complement,
/// `0x00`-prefixed when the MSB is set, all-zero bytes collapse to `0x00`. The caller owns
/// the big-integer arithmetic (the RSA gap); this is the byte-level encoding only.
pub fn der_int_bytes(raw: &[u8]) -> Vec<u8> {
    if raw.is_empty() {
        return der_tlv(0x02, &[0x00]);
    }
    let mut trimmed = raw;
    while trimmed.len() > 1 && trimmed[0] == 0 && trimmed[1] < 0x80 {
        trimmed = &trimmed[1..];
    }
    let mut value = trimmed.to_vec();
    if value[0] & 0x80 != 0 {
        value.insert(0, 0x00);
    }
    der_tlv(0x02, &value)
}

/// Non-negative INTEGER from a `u64`.
pub fn der_int_u64(value: u64) -> Vec<u8> {
    if value == 0 {
        return der_tlv(0x02, &[0x00]);
    }
    let mut raw = Vec::new();
    let mut rest = value;
    while rest > 0 {
        raw.insert(0, (rest & 0xFF) as u8);
        rest >>= 8;
    }
    der_int_bytes(&raw)
}

/// DER BOOLEAN.
pub fn der_bool(value: bool) -> Vec<u8> {
    der_tlv(0x01, &[if value { 0xFF } else { 0x00 }])
}

/// DER NULL.
pub fn der_null() -> Vec<u8> {
    b"\x05\x00".to_vec()
}

/// DER BIT STRING; `unused` is the trailing-bits count (0..=7).
pub fn der_bit_string(data: &[u8], unused: u8) -> Result<Vec<u8>, String> {
    if unused > 7 {
        return Err("BIT STRING unused-bits count out of range".to_string());
    }
    let mut value = vec![unused];
    value.extend_from_slice(data);
    Ok(der_tlv(0x03, &value))
}

/// DER OCTET STRING.
pub fn der_octet_string(data: &[u8]) -> Vec<u8> {
    der_tlv(0x04, data)
}

/// DER UTF8String.
pub fn der_utf8(value: &str) -> Vec<u8> {
    der_tlv(0x0C, value.as_bytes())
}

/// DER IA5String; rejects anything outside ASCII like the baseline's `.encode("ascii")`.
pub fn der_ia5(value: &str) -> Result<Vec<u8>, String> {
    if !value.is_ascii() {
        return Err(format!("IA5String must be ASCII: {value:?}"));
    }
    Ok(der_tlv(0x16, value.as_bytes()))
}

/// DER OBJECT IDENTIFIER from a dotted string; first arc 0..=2, second arc <= 39, later
/// arcs base-127 varbase.
pub fn der_oid(dotted: &str) -> Result<Vec<u8>, String> {
    let arcs: Vec<u64> = dotted
        .split('.')
        .map(|part| part.parse::<u64>().map_err(|_| format!("invalid OID {dotted:?}")))
        .collect::<Result<_, _>>()?;
    if arcs.len() < 2 || arcs[0] > 2 || arcs[1] > 39 {
        return Err(format!("invalid OID {dotted:?}"));
    }
    let mut body = vec![(40 * arcs[0] + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut chunk = vec![(arc & 0x7F) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            chunk.insert(0, (0x80 | (rest & 0x7F)) as u8);
            rest >>= 7;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(der_tlv(0x06, &body))
}

/// Context-specific constructed `[number]` (version, extensions).
pub fn der_explicit(number: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | number, inner)
}

/// Context-specific primitive `[number]` (GeneralName dNSName 0x82, iPAddress 0x87).
pub fn der_context_primitive(number: u8, content: &[u8]) -> Vec<u8> {
    der_tlv(0x80 | number, content)
}

// --- DER reader (only what the cache validator needs) ------------------------------------------

/// Decode one DER element at `pos`; fails on truncation or indefinite length.
pub fn der_read_tlv(buf: &[u8], pos: usize) -> Result<(u8, &[u8], usize), String> {
    if pos + 2 > buf.len() {
        return Err("truncated DER element".to_string());
    }
    let tag = buf[pos];
    let mut length = buf[pos + 1] as usize;
    let mut cursor = pos + 2;
    if length & 0x80 != 0 {
        let count = length & 0x7F;
        if count == 0 || cursor + count > buf.len() {
            return Err("unsupported DER length".to_string());
        }
        length = 0;
        for &byte in &buf[cursor..cursor + count] {
            length = (length << 8) | byte as usize;
        }
        cursor += count;
    }
    if cursor + length > buf.len() {
        return Err("truncated DER value".to_string());
    }
    Ok((tag, &buf[cursor..cursor + length], cursor + length))
}

/// All top-level TLV fields of `buf`, in order.
pub fn der_tlv_fields(buf: &[u8]) -> Result<Vec<(u8, &[u8])>, String> {
    let mut fields = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let (tag, value, next) = der_read_tlv(buf, pos)?;
        fields.push((tag, value));
        pos = next;
    }
    Ok(fields)
}

// --- certificate-name validation (cert.py + campaign.py) ----------------------------------------

/// Trim and validate a common name: 1..=61 printable ASCII characters (the CA name appends
/// " CA", so 61 keeps "… CA" inside the 253-byte RDN limit).
pub fn validated_common_name(common_name: &str) -> Result<String, String> {
    let name = common_name.trim();
    if name.is_empty() || name.len() > MAX_COMMON_NAME_LEN {
        return Err(format!(
            "common_name must be 1..{MAX_COMMON_NAME_LEN} characters (the CA name appends ' CA')"
        ));
    }
    if !name.chars().all(|c| (0x20..=0x7E).contains(&(c as u32))) {
        return Err("common_name must be printable ASCII".to_string());
    }
    Ok(name.to_string())
}

/// Validated SAN list a certificate for `common_name` must carry: the requested entries, or
/// `[common_name]` when none are given (SAN is mandatory — see module docs). Each entry is
/// 1..=253 printable ASCII characters *without* spaces (0x21..=0x7E).
pub fn requested_sans(common_name: &str, sans: &[String]) -> Result<Vec<String>, String> {
    // The baseline only falls back to `[common_name]` for an *empty list*; a list carrying
    // empty entries reaches the validator and fails there.
    let values: Vec<String> = sans.iter().map(|entry| entry.trim().to_string()).collect();
    let values = if values.is_empty() { vec![common_name.to_string()] } else { values };
    for value in &values {
        if value.is_empty() || value.len() > MAX_NAME_LEN {
            return Err(format!("invalid subjectAltName {value:?}"));
        }
        if !value.chars().all(|c| (0x21..=0x7E).contains(&(c as u32))) {
            return Err(format!("subjectAltName {value:?} must be printable ASCII"));
        }
    }
    Ok(values)
}

/// The (common_name, sans) pair the server certificate is provisioned with, derived from the
/// SSID (campaign.py `cert_names_for`): a CN is 1..=61 printable ASCII characters and a SAN
/// additionally forbids the space (0x20). Anything else falls back to the fixed default
/// identity, so a weird SSID never breaks campaign start.
pub fn cert_names_for(ssid: Option<&str>) -> (String, Vec<String>) {
    let name = ssid.unwrap_or("").trim();
    let printable_ascii = !name.is_empty()
        && name.len() <= MAX_COMMON_NAME_LEN
        && name.is_ascii()
        && name.bytes().all(|b| (0x21..=0x7E).contains(&b));
    if printable_ascii {
        (name.to_string(), vec![name.to_string()])
    } else {
        (DEFAULT_CERT_IDENTITY.to_string(), Vec::new())
    }
}

/// The per-user cache directory a provisioned bundle lands in (`~/wifit3/eap-certs`);
/// `load_or_create` owns the files inside.
pub fn default_cert_dir() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_else(|| ".".into()))
    });
    home.join("wifit3").join("eap-certs")
}

// --- provisioning seam (the typed gap) -----------------------------------------------------------

/// Certificate provisioning failure. [`CertError::NoTlsStack`] is the current, permanent
/// state of this workspace; see the module docs for the three blocking constraints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertError {
    /// RSA keygen / X.509 assembly / PEM caching: needs a bigint stack and a TLS consumer
    /// the workspace does not have (and may never add: the CI gate rejects the openssl CLI
    /// and dynamic loading, and no TLS crate is approved).
    NoTlsStack(&'static str),
    /// The requested identity failed the baseline's validators.
    InvalidName(String),
}

impl std::fmt::Display for CertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoTlsStack(reason) => write!(f, "certificate provisioning unavailable: {reason}"),
            Self::InvalidName(reason) => write!(f, "invalid certificate identity: {reason}"),
        }
    }
}

impl std::error::Error for CertError {}

/// Load a cached bundle or provision a new one (the baseline's `cert.load_or_create`).
///
/// The identity is validated exactly like the baseline — an invalid CN or SAN fails with
/// [`CertError::InvalidName`] before anything else — and then the provisioning itself fails
/// closed with [`CertError::NoTlsStack`]: there is no RSA/X.509 implementation here and no
/// TLS stack that could consume the result.
pub fn load_or_create(
    _cert_dir: &std::path::Path,
    common_name: &str,
    sans: &[String],
) -> Result<CertBundle, CertError> {
    validated_common_name(common_name).map_err(CertError::InvalidName)?;
    requested_sans(common_name, sans).map_err(CertError::InvalidName)?;
    Err(CertError::NoTlsStack(
        "RSA keygen + X.509 assembly need a bigint stack this workspace does not have, and \
         no TLS stack exists to consume a certificate (see eap::cert module docs)",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_length_short_and_long_form() {
        assert_eq!(der_length(0), vec![0x00]);
        assert_eq!(der_length(0x7F), vec![0x7F]);
        assert_eq!(der_length(0x80), vec![0x81, 0x80]);
        assert_eq!(der_length(255), vec![0x81, 0xFF]);
        assert_eq!(der_length(256), vec![0x82, 0x01, 0x00]);
        assert_eq!(der_length(0xFFFF), vec![0x82, 0xFF, 0xFF]);
    }

    #[test]
    fn der_tlv_round_trips_through_the_reader() {
        let element = der_tlv(0x04, b"payload");
        assert_eq!(element, b"\x04\x07payload");
        let (tag, value, next) = der_read_tlv(&element, 0).unwrap();
        assert_eq!((tag, value, next), (0x04, &b"payload"[..], 9));
        let int_elem = der_int_u64(5);
        let utf8_elem = der_utf8("x");
        let sequence = der_seq(&[&int_elem, &utf8_elem]);
        // The sequence is one top-level element; its content carries the two fields.
        let (_, content, _) = der_read_tlv(&sequence, 0).unwrap();
        let fields = der_tlv_fields(content).unwrap();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].0, 0x02);
        assert_eq!(fields[1].0, 0x0C);
    }

    #[test]
    fn der_int_encodings_are_minimal_twos_complement() {
        // Zero: a single 0x00 content octet.
        assert_eq!(der_int_u64(0), b"\x02\x01\x00");
        // 0x7F fits without a prefix; 0x80 needs the 0x00 guard octet.
        assert_eq!(der_int_u64(0x7F), b"\x02\x01\x7f");
        assert_eq!(der_int_u64(0x80), b"\x02\x02\x00\x80");
        assert_eq!(der_int_u64(65537), b"\x02\x03\x01\x00\x01");
        // Big-endian magnitude bytes with leading zeros trim to the minimal form.
        assert_eq!(der_int_bytes(&[0x00, 0x00, 0x01]), b"\x02\x01\x01");
        assert_eq!(der_int_bytes(&[0x00, 0x7F]), b"\x02\x01\x7f");
        assert_eq!(der_int_bytes(&[0x00, 0x80]), b"\x02\x02\x00\x80");
        assert_eq!(der_int_bytes(&[]), b"\x02\x01\x00");
    }

    #[test]
    fn der_oid_encodings_match_the_baseline() {
        // 2.5.4.3 (commonName): 55 04 03.
        assert_eq!(der_oid("2.5.4.3").unwrap(), b"\x06\x03\x55\x04\x03");
        // 1.2.840.113549.1.1.11 (sha256WithRSAEncryption).
        assert_eq!(
            der_oid("1.2.840.113549.1.1.11").unwrap(),
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"
        );
        // 2.5.29.17 (subjectAltName): 55 1d 11.
        assert_eq!(der_oid("2.5.29.17").unwrap(), b"\x06\x03\x55\x1d\x11");
        assert!(der_oid("1").is_err());
        assert!(der_oid("2.40.1").is_err());
        assert!(der_oid("x.y").is_err());
    }

    #[test]
    fn der_string_and_extension_primitives() {
        assert_eq!(der_bool(true), b"\x01\x01\xff");
        assert_eq!(der_bool(false), b"\x01\x01\x00");
        assert_eq!(der_null(), b"\x05\x00");
        assert_eq!(der_bit_string(b"\xAA", 0).unwrap(), b"\x03\x02\x00\xAA");
        assert!(der_bit_string(b"\xAA", 8).is_err());
        assert_eq!(der_octet_string(b"x"), b"\x04\x01x");
        assert_eq!(der_utf8("ab"), b"\x0c\x02ab");
        assert!(der_ia5("café").is_err());
        assert_eq!(der_ia5("ab").unwrap(), b"\x16\x02ab");
        assert_eq!(der_explicit(0, b"\x05\x00"), b"\xa0\x02\x05\x00");
        assert_eq!(der_context_primitive(2, b"host"), b"\x82\x04host");
        assert_eq!(
            der_context_primitive(7, &[0x7F, 0x00, 0x00, 0x01]),
            b"\x87\x04\x7f\x00\x00\x01"
        );
    }

    #[test]
    fn der_reader_rejects_truncation_and_indefinite_length() {
        assert!(der_read_tlv(&[0x04, 0x05, 0x01], 0).is_err());
        assert!(der_read_tlv(&[0x04], 0).is_err());
        assert!(der_read_tlv(&[0x30, 0x80], 0).is_err()); // indefinite length
        assert!(der_tlv_fields(&[0x04, 0x05, 0x01]).is_err());
    }

    #[test]
    fn common_name_validation_matches_the_baseline() {
        assert_eq!(validated_common_name("  wifit3-eap  ").unwrap(), "wifit3-eap");
        assert!(validated_common_name("").is_err());
        assert!(validated_common_name("   ").is_err());
        assert!(validated_common_name(&"x".repeat(62)).is_err());
        assert_eq!(validated_common_name(&"x".repeat(61)).unwrap().len(), 61);
        assert!(validated_common_name("héllo").is_err());
    }

    #[test]
    fn requested_sans_default_to_the_common_name() {
        assert_eq!(requested_sans("wifit3-eap", &[]).unwrap(), vec!["wifit3-eap"]);
        assert_eq!(
            requested_sans("wifit3-eap", &["a".into(), "b".into()]).unwrap(),
            vec!["a", "b"]
        );
        // A space is not printable-SAN-ASCII (0x21..=0x7E excludes 0x20).
        assert!(requested_sans("x", &["has space".into()]).is_err());
        assert!(requested_sans("x", &["x".repeat(254)]).is_err());
        // An empty entry inside a non-empty list fails validation (no silent fallback).
        assert!(requested_sans("x", &[String::new()]).is_err());
    }

    #[test]
    fn cert_names_for_falls_back_on_a_weird_ssid() {
        assert_eq!(
            cert_names_for(Some("Corp-WiFi")),
            ("Corp-WiFi".to_string(), vec!["Corp-WiFi".to_string()])
        );
        // A space is legal in an SSID but forbidden in a SAN: fall back.
        assert_eq!(
            cert_names_for(Some("My WiFi")),
            (DEFAULT_CERT_IDENTITY.to_string(), Vec::new())
        );
        assert_eq!(cert_names_for(None), (DEFAULT_CERT_IDENTITY.to_string(), Vec::new()));
        assert_eq!(cert_names_for(Some("")), (DEFAULT_CERT_IDENTITY.to_string(), Vec::new()));
        assert_eq!(
            cert_names_for(Some(&"x".repeat(62))),
            (DEFAULT_CERT_IDENTITY.to_string(), Vec::new())
        );
    }

    #[test]
    fn default_cert_dir_is_under_the_home_directory() {
        let dir = default_cert_dir();
        assert!(dir.ends_with(std::path::Path::new("wifit3/eap-certs")));
    }

    #[test]
    fn load_or_create_validates_then_fails_closed_on_the_tls_gap() {
        let dir = std::env::temp_dir();
        // Invalid identity fails first, exactly like the baseline's validators.
        let err = load_or_create(&dir, "", &[]).unwrap_err();
        assert!(matches!(err, CertError::InvalidName(_)));
        // A valid identity reaches the typed gap.
        let err = load_or_create(&dir, "wifit3-eap", &[]).unwrap_err();
        assert!(matches!(err, CertError::NoTlsStack(_)));
        assert!(err.to_string().contains("RSA keygen"));
    }
}
