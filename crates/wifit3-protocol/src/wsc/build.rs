//! Registrar and enrollee WSC message builders plus credential extraction.

use wifit3_crypto::dh::os_random;
use wifit3_crypto::{aes128_cbc_decrypt, aes128_cbc_encrypt, authenticator, e_or_r_hash};
use wifit3_crypto::{key_wrap_authenticator, pkcs5_pad, pkcs5_unpad};

use crate::error::{ProtocolError, Result};
use crate::wsc::attrs::*;
use crate::wsc::tlv::{parse_tlvs, tlv, tlv_u8, tlv_u16};

pub fn rf_band_for_channel(channel: i32) -> u8 {
    if channel > 14 { RF_BAND_5GHZ } else { RF_BAND_24GHZ }
}

pub fn wfa_version2_ext(wsc_2_0: bool) -> Vec<u8> {
    if !wsc_2_0 {
        return Vec::new();
    }
    let mut value = WFA_VENDOR_ID.to_vec();
    value.extend_from_slice(&[WFA_SUBELEM_VERSION2, 1, WSC_VERSION2]);
    tlv(ATTR_VENDOR_EXTENSION, &value)
}

fn version_and_type(msg_type: u8) -> Vec<u8> {
    let mut out = tlv_u8(ATTR_VERSION, WPS_VERSION);
    out.extend_from_slice(&tlv_u8(ATTR_MSG_TYPE, msg_type));
    out
}

fn device_attrs() -> Vec<u8> {
    let mut out = tlv(ATTR_MANUFACTURER, MANUFACTURER);
    out.extend_from_slice(&tlv(ATTR_MODEL_NAME, MODEL_NAME));
    out.extend_from_slice(&tlv(ATTR_MODEL_NUMBER, MODEL_NUMBER));
    out.extend_from_slice(&tlv(ATTR_SERIAL_NUMBER, SERIAL_NUMBER));
    out.extend_from_slice(&tlv(ATTR_PRIMARY_DEV_TYPE, &PRIMARY_DEV_TYPE));
    out.extend_from_slice(&tlv(ATTR_DEV_NAME, DEVICE_NAME));
    out
}

fn encr_settings(authkey: &[u8], keywrapkey: &[u8], inner: &[u8]) -> Result<Vec<u8>> {
    let kwa = key_wrap_authenticator(authkey, inner);
    let mut payload = inner.to_vec();
    payload.extend_from_slice(&tlv(ATTR_KEY_WRAP_AUTH, &kwa));
    let plain = pkcs5_pad(&payload, 16);
    let iv = os_random(16).map_err(|_| ProtocolError::RandomUnavailable)?;
    let ciphertext = aes128_cbc_encrypt(keywrapkey, &iv, &plain)?;
    let mut out = iv;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn build_m2(
    nonce_e: &[u8],
    nonce_r: &[u8],
    uuid_r: &[u8],
    pkr: &[u8],
    authkey: &[u8],
    m1_attrs: &[u8],
    rf_bands: u8,
    wsc_2_0: bool,
    dev_pw_id: u16,
) -> Vec<u8> {
    let mut body = version_and_type(WPS_M2);
    body.extend_from_slice(&tlv(ATTR_ENROLLEE_NONCE, nonce_e));
    body.extend_from_slice(&tlv(ATTR_REGISTRAR_NONCE, nonce_r));
    body.extend_from_slice(&tlv(ATTR_UUID_R, uuid_r));
    body.extend_from_slice(&tlv(ATTR_PUBLIC_KEY, pkr));
    body.extend_from_slice(&tlv_u16(ATTR_AUTH_TYPE_FLAGS, AUTH_TYPE_FLAGS));
    body.extend_from_slice(&tlv_u16(ATTR_ENCR_TYPE_FLAGS, ENCR_TYPE_FLAGS));
    body.extend_from_slice(&tlv_u8(ATTR_CONN_TYPE_FLAGS, CONN_TYPE_ESS));
    body.extend_from_slice(&tlv_u16(ATTR_CONFIG_METHODS, CONFIG_METHODS));
    body.extend_from_slice(&device_attrs());
    body.extend_from_slice(&tlv_u8(ATTR_RF_BANDS, rf_bands));
    body.extend_from_slice(&tlv_u16(ATTR_ASSOC_STATE, 0));
    body.extend_from_slice(&tlv_u16(ATTR_CONFIG_ERROR, 0));
    body.extend_from_slice(&tlv_u16(ATTR_DEV_PASSWORD_ID, dev_pw_id));
    body.extend_from_slice(&tlv(ATTR_OS_VERSION, &OS_VERSION.to_be_bytes()));
    body.extend_from_slice(&wfa_version2_ext(wsc_2_0));
    let auth = authenticator(authkey, m1_attrs, &body);
    body.extend_from_slice(&tlv(ATTR_AUTHENTICATOR, &auth));
    body
}

#[allow(clippy::too_many_arguments)]
pub fn build_m4(
    nonce_e: &[u8],
    r_s1: &[u8],
    r_s2: &[u8],
    psk1: &[u8],
    psk2: &[u8],
    pke: &[u8],
    pkr: &[u8],
    authkey: &[u8],
    keywrapkey: &[u8],
    m3_attrs: &[u8],
    wsc_2_0: bool,
) -> Result<Vec<u8>> {
    let r_hash1 = e_or_r_hash(authkey, r_s1, psk1, pke, pkr);
    let r_hash2 = e_or_r_hash(authkey, r_s2, psk2, pke, pkr);
    let mut body = version_and_type(WPS_M4);
    body.extend_from_slice(&tlv(ATTR_ENROLLEE_NONCE, nonce_e));
    body.extend_from_slice(&tlv(ATTR_R_HASH1, &r_hash1));
    body.extend_from_slice(&tlv(ATTR_R_HASH2, &r_hash2));
    let inner = tlv(ATTR_R_SNONCE1, r_s1);
    body.extend_from_slice(&tlv(ATTR_ENCR_SETTINGS, &encr_settings(authkey, keywrapkey, &inner)?));
    body.extend_from_slice(&wfa_version2_ext(wsc_2_0));
    let auth = authenticator(authkey, m3_attrs, &body);
    body.extend_from_slice(&tlv(ATTR_AUTHENTICATOR, &auth));
    Ok(body)
}

pub fn build_m6(
    nonce_e: &[u8],
    r_s2: &[u8],
    authkey: &[u8],
    keywrapkey: &[u8],
    m5_attrs: &[u8],
    wsc_2_0: bool,
) -> Result<Vec<u8>> {
    let mut body = version_and_type(WPS_M6);
    body.extend_from_slice(&tlv(ATTR_ENROLLEE_NONCE, nonce_e));
    let inner = tlv(ATTR_R_SNONCE2, r_s2);
    body.extend_from_slice(&tlv(ATTR_ENCR_SETTINGS, &encr_settings(authkey, keywrapkey, &inner)?));
    body.extend_from_slice(&wfa_version2_ext(wsc_2_0));
    let auth = authenticator(authkey, m5_attrs, &body);
    body.extend_from_slice(&tlv(ATTR_AUTHENTICATOR, &auth));
    Ok(body)
}

pub fn build_wsc_nack(nonce_e: &[u8], nonce_r: &[u8], config_error: u16) -> Vec<u8> {
    let mut body = version_and_type(WPS_WSC_NACK);
    body.extend_from_slice(&tlv(ATTR_ENROLLEE_NONCE, nonce_e));
    body.extend_from_slice(&tlv(ATTR_REGISTRAR_NONCE, nonce_r));
    body.extend_from_slice(&tlv_u16(ATTR_CONFIG_ERROR, config_error));
    body
}

#[allow(clippy::too_many_arguments)]
pub fn build_m1(
    uuid_e: &[u8],
    mac_e: &[u8],
    nonce_e: &[u8],
    pke: &[u8],
    rf_bands: u8,
    wsc_2_0: bool,
    dev_pw_id: u16,
) -> Vec<u8> {
    let mut body = version_and_type(WPS_M1);
    body.extend_from_slice(&tlv(ATTR_UUID_E, uuid_e));
    body.extend_from_slice(&tlv(ATTR_MAC_ADDR, mac_e));
    body.extend_from_slice(&tlv(ATTR_ENROLLEE_NONCE, nonce_e));
    body.extend_from_slice(&tlv(ATTR_PUBLIC_KEY, pke));
    body.extend_from_slice(&tlv_u16(ATTR_AUTH_TYPE_FLAGS, AUTH_TYPE_FLAGS));
    body.extend_from_slice(&tlv_u16(ATTR_ENCR_TYPE_FLAGS, ENCR_TYPE_FLAGS));
    body.extend_from_slice(&tlv_u8(ATTR_CONN_TYPE_FLAGS, CONN_TYPE_ESS));
    body.extend_from_slice(&tlv_u16(ATTR_CONFIG_METHODS, CONFIG_METHODS));
    body.extend_from_slice(&tlv_u8(ATTR_WPS_STATE, 1));
    body.extend_from_slice(&device_attrs());
    body.extend_from_slice(&tlv_u8(ATTR_RF_BANDS, rf_bands));
    body.extend_from_slice(&tlv_u16(ATTR_ASSOC_STATE, 0));
    body.extend_from_slice(&tlv_u16(ATTR_DEV_PASSWORD_ID, dev_pw_id));
    body.extend_from_slice(&tlv_u16(ATTR_CONFIG_ERROR, 0));
    body.extend_from_slice(&tlv(ATTR_OS_VERSION, &OS_VERSION.to_be_bytes()));
    body.extend_from_slice(&wfa_version2_ext(wsc_2_0));
    body
}

#[allow(clippy::too_many_arguments)]
pub fn build_m3_enrollee(
    nonce_r: &[u8],
    e_s1: &[u8],
    e_s2: &[u8],
    psk1: &[u8],
    psk2: &[u8],
    pke: &[u8],
    pkr: &[u8],
    authkey: &[u8],
    m2_attrs: &[u8],
) -> Vec<u8> {
    let mut body = version_and_type(WPS_M3);
    body.extend_from_slice(&tlv(ATTR_REGISTRAR_NONCE, nonce_r));
    body.extend_from_slice(&tlv(ATTR_E_HASH1, &e_or_r_hash(authkey, e_s1, psk1, pke, pkr)));
    body.extend_from_slice(&tlv(ATTR_E_HASH2, &e_or_r_hash(authkey, e_s2, psk2, pke, pkr)));
    let auth = authenticator(authkey, m2_attrs, &body);
    body.extend_from_slice(&tlv(ATTR_AUTHENTICATOR, &auth));
    body
}

pub fn build_m5_enrollee(
    nonce_r: &[u8],
    e_s1: &[u8],
    authkey: &[u8],
    keywrapkey: &[u8],
    m4_attrs: &[u8],
) -> Result<Vec<u8>> {
    let mut body = version_and_type(WPS_M5);
    body.extend_from_slice(&tlv(ATTR_REGISTRAR_NONCE, nonce_r));
    let inner = tlv(ATTR_E_SNONCE1, e_s1);
    body.extend_from_slice(&tlv(ATTR_ENCR_SETTINGS, &encr_settings(authkey, keywrapkey, &inner)?));
    let auth = authenticator(authkey, m4_attrs, &body);
    body.extend_from_slice(&tlv(ATTR_AUTHENTICATOR, &auth));
    Ok(body)
}

pub fn build_m7_enrollee(
    nonce_r: &[u8],
    e_s2: &[u8],
    authkey: &[u8],
    keywrapkey: &[u8],
    m6_attrs: &[u8],
) -> Result<Vec<u8>> {
    let mut body = version_and_type(WPS_M7);
    body.extend_from_slice(&tlv(ATTR_REGISTRAR_NONCE, nonce_r));
    let inner = tlv(ATTR_E_SNONCE2, e_s2);
    body.extend_from_slice(&tlv(ATTR_ENCR_SETTINGS, &encr_settings(authkey, keywrapkey, &inner)?));
    let auth = authenticator(authkey, m6_attrs, &body);
    body.extend_from_slice(&tlv(ATTR_AUTHENTICATOR, &auth));
    Ok(body)
}

pub fn build_wsc_done(nonce_e: &[u8], nonce_r: &[u8]) -> Vec<u8> {
    let mut body = version_and_type(WPS_WSC_DONE);
    body.extend_from_slice(&tlv(ATTR_ENROLLEE_NONCE, nonce_e));
    body.extend_from_slice(&tlv(ATTR_REGISTRAR_NONCE, nonce_r));
    body
}

fn decrypt_settings(encr_settings_value: &[u8], keywrapkey: &[u8]) -> Option<Vec<u8>> {
    if encr_settings_value.len() < 32 || encr_settings_value.len() % 16 != 0 {
        return None;
    }
    let iv = &encr_settings_value[..16];
    let ciphertext = &encr_settings_value[16..];
    let plain = aes128_cbc_decrypt(keywrapkey, iv, ciphertext).ok()?;
    Some(pkcs5_unpad(&plain))
}

/// Decrypt M8's Encrypted Settings into the AP's `{ssid, network_key}` credential.
pub fn extract_m8_credentials(
    encr_settings_value: &[u8],
    keywrapkey: &[u8],
) -> Option<std::collections::BTreeMap<String, Vec<u8>>> {
    let plain = decrypt_settings(encr_settings_value, keywrapkey)?;
    let mut outer = parse_tlvs(&plain);
    let cred = outer.remove(&ATTR_CRED)?;
    let inner = parse_tlvs(&cred);
    let mut out = std::collections::BTreeMap::new();
    if let Some(ssid) = inner.get(&ATTR_SSID) {
        out.insert("ssid".to_string(), ssid.clone());
    }
    if let Some(key) = inner.get(&ATTR_NETWORK_KEY) {
        out.insert("network_key".to_string(), key.clone());
    }
    Some(out)
}
