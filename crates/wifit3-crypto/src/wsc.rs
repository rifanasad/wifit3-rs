//! WSC (Wi-Fi Simple Config) key derivation, split-PIN hashes and PIN checksum.
//!
//! Mirrors `wifit3.dot11.wsc.crypto`: the AES-CBC, HMAC-SHA256 and DH primitives
//! live in the sibling modules, and this layer wires them into the hostapd-style
//! WPS registration derivations.

use std::fmt;

use crate::hash::{hmac_sha256, sha256};

pub const NONCE_LEN: usize = 16;
pub const SECRET_NONCE_LEN: usize = 16;
pub const PSK_LEN: usize = 16;
pub const HASH_LEN: usize = 32;
pub const AUTHKEY_LEN: usize = 32;
pub const KEYWRAPKEY_LEN: usize = 16;
pub const EMSK_LEN: usize = 32;
pub const AUTHENTICATOR_LEN: usize = 8;
pub const KWA_LEN: usize = 8;

const KDF_LABEL: &[u8] = b"Wi-Fi Easy and Secure Key Derivation";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WscPinError {
    NonAscii,
}

impl fmt::Display for WscPinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonAscii => f.write_str("WPS PIN must contain ASCII bytes only"),
        }
    }
}

impl std::error::Error for WscPinError {}

/// hostapd `wps_kdf` with the fixed WSC label and an empty prefix.
pub fn wps_kdf(key: &[u8], out_len: usize) -> Vec<u8> {
    let key_bits = u32::try_from(out_len.saturating_mul(8))
        .unwrap_or(u32::MAX)
        .to_be_bytes();
    let mut out = Vec::with_capacity(out_len);
    let mut counter = 1u32;
    while out.len() < out_len {
        let block = hmac_sha256(key, &[&counter.to_be_bytes(), KDF_LABEL, &key_bits[..]]);
        out.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.truncate(out_len);
    out
}

/// Derive `(authkey, keywrapkey, emsk)` from the DH shared secret and nonces.
pub fn derive_keys(
    dh_shared: &[u8],
    nonce_e: &[u8],
    enrollee_mac: &[u8],
    nonce_r: &[u8],
) -> ([u8; AUTHKEY_LEN], [u8; KEYWRAPKEY_LEN], [u8; EMSK_LEN]) {
    let dhkey = sha256(&[dh_shared]);
    let kdk = hmac_sha256(&dhkey, &[nonce_e, enrollee_mac, nonce_r]);
    let keys = wps_kdf(&kdk, AUTHKEY_LEN + KEYWRAPKEY_LEN + EMSK_LEN);
    let mut authkey = [0u8; AUTHKEY_LEN];
    authkey.copy_from_slice(&keys[..AUTHKEY_LEN]);
    let mut keywrapkey = [0u8; KEYWRAPKEY_LEN];
    keywrapkey.copy_from_slice(&keys[AUTHKEY_LEN..AUTHKEY_LEN + KEYWRAPKEY_LEN]);
    let mut emsk = [0u8; EMSK_LEN];
    emsk.copy_from_slice(&keys[AUTHKEY_LEN + KEYWRAPKEY_LEN..]);
    (authkey, keywrapkey, emsk)
}

/// PSK1/PSK2 derived from the device password split into two ASCII halves.
pub fn derive_psk(
    authkey: &[u8],
    pin: &str,
) -> Result<([u8; PSK_LEN], [u8; PSK_LEN]), WscPinError> {
    if !pin.is_ascii() {
        return Err(WscPinError::NonAscii);
    }
    let bytes = pin.as_bytes();
    let half = bytes.len().div_ceil(2);
    let first = hmac_sha256(authkey, &[&bytes[..half]]);
    let second = hmac_sha256(authkey, &[&bytes[half..]]);
    let mut psk1 = [0u8; PSK_LEN];
    let mut psk2 = [0u8; PSK_LEN];
    psk1.copy_from_slice(&first[..PSK_LEN]);
    psk2.copy_from_slice(&second[..PSK_LEN]);
    Ok((psk1, psk2))
}

/// E-Hash/R-Hash = HMAC-SHA256(AuthKey, secret_nonce || psk || pke || pkr).
pub fn e_or_r_hash(
    authkey: &[u8],
    secret_nonce: &[u8],
    psk: &[u8],
    pke: &[u8],
    pkr: &[u8],
) -> [u8; HASH_LEN] {
    hmac_sha256(authkey, &[secret_nonce, psk, pke, pkr])
}

/// PixieWPS verify primitive: does this PIN half reproduce the expected hash?
pub fn check_pin_half(
    authkey: &[u8],
    secret_nonce: &[u8],
    expected_hash: &[u8],
    pin_half_ascii: &[u8],
    pke: &[u8],
    pkr: &[u8],
) -> bool {
    let digest = hmac_sha256(authkey, &[pin_half_ascii]);
    let psk = &digest[..PSK_LEN];
    let computed = hmac_sha256(authkey, &[secret_nonce, psk, pke, pkr]);
    computed.as_slice() == expected_hash
}

/// Authenticator = first 8 bytes of HMAC(AuthKey, previous || current*).
pub fn authenticator(
    authkey: &[u8],
    last_msg: &[u8],
    current_msg: &[u8],
) -> [u8; AUTHENTICATOR_LEN] {
    let digest = hmac_sha256(authkey, &[last_msg, current_msg]);
    let mut out = [0u8; AUTHENTICATOR_LEN];
    out.copy_from_slice(&digest[..AUTHENTICATOR_LEN]);
    out
}

/// Key Wrap Authenticator = first 8 bytes of HMAC(AuthKey, plaintext).
pub fn key_wrap_authenticator(authkey: &[u8], plaintext: &[u8]) -> [u8; KWA_LEN] {
    let digest = hmac_sha256(authkey, &[plaintext]);
    let mut out = [0u8; KWA_LEN];
    out.copy_from_slice(&digest[..KWA_LEN]);
    out
}

/// The 8th digit of a WPS PIN computed from the first seven.
pub fn pin_checksum(pin_7digit: u32) -> u8 {
    let mut accum = 0u32;
    let mut value = pin_7digit;
    while value != 0 {
        accum += 3 * (value % 10);
        value /= 10;
        accum += value % 10;
        value /= 10;
    }
    ((10 - accum % 10) % 10) as u8
}

/// True iff an 8-digit PIN's last digit is a correct checksum.
pub fn pin_is_valid(pin: &str) -> bool {
    let bytes = pin.as_bytes();
    if bytes.len() != 8 || !bytes.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let mut first_seven = 0u32;
    for &byte in &bytes[..7] {
        first_seven = first_seven * 10 + u32::from(byte - b'0');
    }
    pin_checksum(first_seven) == bytes[7] - b'0'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn kdf_and_key_derivation_match_oracle() {
        let key = [0x01u8; 32];
        let out = wps_kdf(&key, 80);
        assert_eq!(
            hex(&out),
            "623590396c7b9080414e364b9959ccd0d6ea39350ce1437e870f17526dccbddb\
             0aec4919c320b65f666dfb01421ec0203912979460be9f95b6ec4adaafd663b3\
             54982c8c56eb0af03f253d04be6f6515"
        );
        let shared: Vec<u8> = (0u8..192).collect();
        let nonce_e = [0xaau8; 16];
        let nonce_r = [0xbbu8; 16];
        let mac = [0x02, 0x01, 0x02, 0x03, 0x04, 0x05];
        let (authkey, keywrapkey, emsk) = derive_keys(&shared, &nonce_e, &mac, &nonce_r);
        assert_eq!(
            hex(&authkey),
            "1273742a7f0c05babbd26630f08e58a0bc400fb95bff4b3d1db0e74b99c2c760"
        );
        assert_eq!(hex(&keywrapkey), "1f9b9cb4cd6946811dd8683ee34759c1");
        assert_eq!(hex(&emsk), "459119eb3e98d02797f29796a116b5e725381918b8f0005ab90978b7fe0676ee");
    }

    #[test]
    fn split_pin_hashes_and_authenticators_match_oracle() {
        let authkey = [
            0x12, 0x73, 0x74, 0x2a, 0x7f, 0x0c, 0x05, 0xba, 0xbb, 0xd2, 0x66, 0x30, 0xf0, 0x8e,
            0x58, 0xa0, 0xbc, 0x40, 0x0f, 0xb9, 0x5b, 0xff, 0x4b, 0x3d, 0x1d, 0xb0, 0xe7, 0x4b,
            0x99, 0xc2, 0xc7, 0x60,
        ];
        let (psk1, psk2) = derive_psk(&authkey, "12345670").expect("ascii pin");
        assert_eq!(hex(&psk1), "f70d9d1665c420644b0e442fd519b0f9");
        assert_eq!(hex(&psk2), "956bdc03240c790f94567159aad17934");
        assert_eq!(derive_psk(&authkey, "1234\u{0660}"), Err(WscPinError::NonAscii));
        let pke = [0x11u8; 192];
        let pkr = [0x22u8; 192];
        let s1 = [0x33u8; 16];
        let digest = e_or_r_hash(&authkey, &s1, &psk1, &pke, &pkr);
        assert_eq!(
            hex(&digest),
            "82976a2eec53b423fce14c2d3efc5b8ea86990e190ad9166bab127af73028203"
        );
        assert!(check_pin_half(&authkey, &s1, &digest, b"1234", &pke, &pkr));
        assert!(!check_pin_half(&authkey, &s1, &digest, b"9999", &pke, &pkr));
        assert_eq!(hex(&authenticator(&authkey, b"last", b"current")), "1030f5926f025fec");
        assert_eq!(hex(&key_wrap_authenticator(&authkey, b"plaintext")), "1c5d50d06d5cb0c0");
    }

    #[test]
    fn pin_checksum_matches_baseline() {
        assert_eq!(pin_checksum(0), 0);
        assert_eq!(pin_checksum(1_234_567), 0);
        assert_eq!(pin_checksum(9_999_999), 5);
        assert!(pin_is_valid("12345670"));
        assert!(pin_is_valid("00000000"));
        assert!(!pin_is_valid("12345671"));
        assert!(!pin_is_valid("1234567"));
        assert!(!pin_is_valid("1234567a"));
    }
}
