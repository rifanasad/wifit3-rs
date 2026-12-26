//! WPA/WPA2-PSK 4-way handshake key derivation and EAPOL-M2 frame building (`dot11.wpa`).

use wifit3_crypto::dh::os_random;
use wifit3_crypto::{aes_cmac, hmac_md5, hmac_sha1, hmac_sha256, pbkdf2_hmac_sha1, sha256};

use crate::eapol::{
    data_header, eapol_key, set_mic, KeyDescriptorVersion, HMAC_MD5_RC4, HMAC_SHA1_AES,
    LLC_SNAP_EAPOL, NONCE_LEN,
};
use crate::error::{ProtocolError, Result};

const M2_KEY_INFO: u16 = 0x0108;
pub const KCK_LEN: usize = 16;
const PTK_SHA256_BITS: usize = 384;
const FT_R0_KEY_DATA_BITS: usize = 384;
const FT_PMK_R1_BITS: usize = 256;

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_strict(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn decode_hex_loose(input: &str) -> Option<Vec<u8>> {
    let mut digits = Vec::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        digits.push(byte);
    }
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// The passphrase's bytes: `$HEX[...]` decoded, else UTF-8.
pub fn psk_bytes(psk: &str) -> Vec<u8> {
    if let Some(inner) = psk.strip_prefix("$HEX[").and_then(|rest| rest.strip_suffix(']')) {
        if let Some(decoded) = decode_hex_loose(inner) {
            return decoded;
        }
    }
    psk.as_bytes().to_vec()
}

/// 8..63 bytes, as `derive_pmk` encodes the passphrase.
pub fn is_valid_psk(psk: &str) -> bool {
    let length = psk_bytes(psk).len();
    (8..=63).contains(&length)
}

/// 802.11i PSK to PMK: 64 hex digits are the PMK itself, else PBKDF2-HMAC-SHA1.
pub fn derive_pmk(psk: &str, ssid: &[u8]) -> Vec<u8> {
    if psk.len() == 64 {
        if let Some(pmk) = decode_hex_strict(psk) {
            return pmk;
        }
    }
    pbkdf2_hmac_sha1(&psk_bytes(psk), ssid, 4096, 32)
}

/// 802.11i PRF-n (HMAC-SHA1), truncated to `nbytes`.
pub fn prf(key: &[u8], label: &[u8], data: &[u8], nbytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter: u16 = 0;
    while out.len() < nbytes {
        let index = [counter as u8];
        let block = hmac_sha1(key, &[label, &[0], data, &index]);
        out.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.truncate(nbytes);
    out
}

/// First `nbytes` of the PTK; MAC and nonce pairs enter sorted.
pub fn derive_ptk(
    pmk: &[u8],
    ap_mac: &[u8],
    sta_mac: &[u8],
    anonce: &[u8],
    snonce: &[u8],
    nbytes: usize,
) -> Vec<u8> {
    let mut mac_block = Vec::with_capacity(ap_mac.len() + sta_mac.len());
    if ap_mac <= sta_mac {
        mac_block.extend_from_slice(ap_mac);
        mac_block.extend_from_slice(sta_mac);
    } else {
        mac_block.extend_from_slice(sta_mac);
        mac_block.extend_from_slice(ap_mac);
    }
    let mut nonce_block = Vec::with_capacity(anonce.len() + snonce.len());
    if anonce <= snonce {
        nonce_block.extend_from_slice(anonce);
        nonce_block.extend_from_slice(snonce);
    } else {
        nonce_block.extend_from_slice(snonce);
        nonce_block.extend_from_slice(anonce);
    }
    mac_block.extend_from_slice(&nonce_block);
    prf(pmk, b"Pairwise key expansion", &mac_block, nbytes)
}

/// First `nbytes` of the 384-bit KDF-SHA256 PTK (AKM 6, PSK-SHA256); pairs enter sorted.
pub fn derive_ptk_sha256(
    pmk: &[u8],
    ap_mac: &[u8],
    sta_mac: &[u8],
    anonce: &[u8],
    snonce: &[u8],
    nbytes: usize,
) -> Vec<u8> {
    let mut context = Vec::new();
    if ap_mac <= sta_mac {
        context.extend_from_slice(ap_mac);
        context.extend_from_slice(sta_mac);
    } else {
        context.extend_from_slice(sta_mac);
        context.extend_from_slice(ap_mac);
    }
    if anonce <= snonce {
        context.extend_from_slice(anonce);
        context.extend_from_slice(snonce);
    } else {
        context.extend_from_slice(snonce);
        context.extend_from_slice(anonce);
    }
    let mut ptk = kdf_sha256(pmk, b"Pairwise key expansion", &context, PTK_SHA256_BITS);
    ptk.truncate(nbytes);
    ptk
}

/// 802.11 KDF-Hash-Length over HMAC-SHA256 (12.7.1.7.2), whole bytes only.
pub fn kdf_sha256(key: &[u8], label: &[u8], context: &[u8], length_bits: usize) -> Vec<u8> {
    let length = (length_bits as u16).to_le_bytes();
    let mut out = Vec::new();
    let mut counter: u16 = 1;
    while out.len() * 8 < length_bits {
        let index = counter.to_le_bytes();
        let block = hmac_sha256(key, &[&index, label, context, &length]);
        out.extend_from_slice(&block);
        counter = counter.wrapping_add(1);
    }
    out.truncate(length_bits / 8);
    out
}

/// FT-PSK (AKM 4) `(PMK-R0, PMKR0Name)` from the PMK (XXKey).
pub fn derive_ft_pmk_r0(
    pmk: &[u8],
    ssid: &[u8],
    mdid: &[u8],
    r0khid: &[u8],
    sta_mac: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut context = Vec::new();
    context.push(ssid.len() as u8);
    context.extend_from_slice(ssid);
    context.extend_from_slice(mdid);
    context.push(r0khid.len() as u8);
    context.extend_from_slice(r0khid);
    context.extend_from_slice(sta_mac);
    let r0_key_data = kdf_sha256(pmk, b"FT-R0", &context, FT_R0_KEY_DATA_BITS);
    let pmk_r0_name = sha256(&[b"FT-R0N", &r0_key_data[32..48]]);
    (r0_key_data[..32].to_vec(), pmk_r0_name[..16].to_vec())
}

pub fn derive_ft_pmk_r1(pmk_r0: &[u8], r1khid: &[u8], sta_mac: &[u8]) -> Vec<u8> {
    let mut context = r1khid.to_vec();
    context.extend_from_slice(sta_mac);
    kdf_sha256(pmk_r0, b"FT-R1", &context, FT_PMK_R1_BITS)
}

/// PMKR1Name, the PMKID an FT-PSK association carries.
pub fn ft_pmk_r1_name(pmk_r0_name: &[u8], r1khid: &[u8], sta_mac: &[u8]) -> Vec<u8> {
    let digest = sha256(&[b"FT-R1N", pmk_r0_name, r1khid, sta_mac]);
    digest[..16].to_vec()
}

/// First `nbytes` of the FT PTK; nonces and MACs enter in fixed order.
pub fn derive_ft_ptk(
    pmk_r1: &[u8],
    snonce: &[u8],
    anonce: &[u8],
    ap_mac: &[u8],
    sta_mac: &[u8],
    nbytes: usize,
) -> Vec<u8> {
    let mut context = Vec::new();
    context.extend_from_slice(snonce);
    context.extend_from_slice(anonce);
    context.extend_from_slice(ap_mac);
    context.extend_from_slice(sta_mac);
    let mut ptk = kdf_sha256(pmk_r1, b"FT-PTK", &context, PTK_SHA256_BITS);
    ptk.truncate(nbytes);
    ptk
}

/// Key descriptor version 2 MIC: HMAC-SHA1-128 over the MIC-zeroed EAPOL payload.
pub fn eapol_mic(kck: &[u8], eapol_payload_mic_zeroed: &[u8]) -> Vec<u8> {
    hmac_sha1(kck, &[eapol_payload_mic_zeroed])[..16].to_vec()
}

/// Key descriptor version 1 MIC: HMAC-MD5 over the MIC-zeroed EAPOL payload.
pub fn eapol_mic_hmac_md5(kck: &[u8], eapol_payload_mic_zeroed: &[u8]) -> Vec<u8> {
    hmac_md5(kck, &[eapol_payload_mic_zeroed]).to_vec()
}

/// Key descriptor version 3 MIC: AES-128-CMAC over the MIC-zeroed EAPOL payload.
pub fn eapol_mic_aes_cmac(kck: &[u8], eapol_payload_mic_zeroed: &[u8]) -> Result<Vec<u8>> {
    Ok(aes_cmac(kck, eapol_payload_mic_zeroed)?.to_vec())
}

/// Construct a full 802.11 Data frame carrying EAPOL-Key Message 2 with MIC.
pub fn build_eapol_m2(
    bssid: &[u8],
    sta_mac: &[u8],
    snonce: &[u8],
    kck: &[u8],
    key_descriptor_version: KeyDescriptorVersion,
    replay: u64,
    rsn_ie: &[u8],
) -> Result<Vec<u8>> {
    let key_info = M2_KEY_INFO | u16::from(key_descriptor_version.as_u8());
    let raw_payload = eapol_key(key_info, 0, replay, snonce, rsn_ie, &[0u8; 16])?;
    let mic = match key_descriptor_version {
        HMAC_MD5_RC4 => eapol_mic_hmac_md5(kck, &raw_payload),
        HMAC_SHA1_AES => eapol_mic(kck, &raw_payload),
        other => {
            return Err(ProtocolError::UnsupportedKeyDescriptorVersion(other.as_u8()));
        }
    };
    let mut out = data_header(true, bssid, sta_mac);
    out.extend_from_slice(&LLC_SNAP_EAPOL);
    out.extend_from_slice(&set_mic(&raw_payload, &mic)?);
    Ok(out)
}

/// Generate a random 32-byte SNonce.
pub fn random_nonce() -> Result<Vec<u8>> {
    os_random(NONCE_LEN).map_err(|_| ProtocolError::RandomUnavailable)
}
