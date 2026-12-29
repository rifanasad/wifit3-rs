mod common;

use common::to_hex;
use wifit3_crypto::{
    AUTHENTICATOR_LEN, KWA_LEN, aes128_cbc_decrypt, aes128_cbc_encrypt, authenticator, e_or_r_hash,
    key_wrap_authenticator, pkcs5_pad, pkcs5_unpad,
};
use wifit3_protocol::eapol::LLC_SNAP_EAPOL;
use wifit3_protocol::mac::mac_header;
use wifit3_protocol::wsc::*;
use wifit3_types::models::identity::{ApIdentity, IdSource};

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

fn m1_wsc_attrs(include_public_key: bool) -> Vec<u8> {
    let mut attrs = tlv_u8(ATTR_VERSION, 0x10);
    attrs.extend_from_slice(&tlv_u8(ATTR_MSG_TYPE, WPS_M1));
    attrs.extend_from_slice(&tlv(ATTR_ENROLLEE_NONCE, &[0xee; 16]));
    if include_public_key {
        attrs.extend_from_slice(&tlv(ATTR_PUBLIC_KEY, &[0xff; 192]));
    }
    attrs
}

/// Frame a WSC message as the AP (enrollee=authenticator) would: EAP-Request,
/// FromDS data frame (`test_wps_messages.py::_enrollee_request_frame`).
fn enrollee_request_frame(opcode: u8, wsc_attrs: &[u8], eap_id: u8, flags: u8) -> Vec<u8> {
    let length_field = if flags & WSC_FLAG_LENGTH_FIELD != 0 {
        let total = u16::try_from(wsc_attrs.len()).expect("wsc attrs fit u16");
        total.to_be_bytes().to_vec()
    } else {
        Vec::new()
    };
    let mut expanded = vec![EAP_TYPE_EXPANDED];
    expanded.extend_from_slice(&WFA_VENDOR_ID);
    expanded.extend_from_slice(&WFA_VENDOR_TYPE_SIMPLECONFIG);
    expanded.extend_from_slice(&[opcode, flags]);
    expanded.extend_from_slice(&length_field);
    expanded.extend_from_slice(wsc_attrs);

    let eap_len = u16::try_from(4 + expanded.len()).expect("eap body fits u16");
    let mut eap = vec![EAP_REQUEST, eap_id];
    eap.extend_from_slice(&eap_len.to_be_bytes());
    eap.extend_from_slice(&expanded);

    let dot1x_len = u16::try_from(eap.len()).expect("eap fits u16");
    let mut payload = vec![DOT1X_VERSION, DOT1X_TYPE_EAP_PACKET];
    payload.extend_from_slice(&dot1x_len.to_be_bytes());
    payload.extend_from_slice(&eap);

    let bssid = [0x34u8; 6];
    let sta = [0x02u8; 6];
    let mut frame = mac_header([0x08, 0x02], &sta, &bssid, &bssid, [0, 0]);
    frame.extend_from_slice(&LLC_SNAP_EAPOL);
    frame.extend_from_slice(&payload);
    frame
}

fn sample_m2(rf_bands: u8, wsc_2_0: bool) -> Vec<u8> {
    build_m2(
        &[b'A'; 16],
        &[b'B'; 16],
        &[b'C'; 16],
        &[b'D'; 192],
        &[b'E'; 32],
        &tlv_u8(ATTR_MSG_TYPE, WPS_M1),
        rf_bands,
        wsc_2_0,
        DEV_PW_DEFAULT,
    )
}

#[test]
fn tlv_roundtrip() {
    let mut blob = tlv(ATTR_SSID, b"hello");
    blob.extend_from_slice(&tlv_u16(ATTR_CONFIG_ERROR, 0));
    blob.extend_from_slice(&tlv_u8(ATTR_VERSION, 0x10));
    let attrs = parse_tlvs(&blob);
    assert_eq!(attrs[&ATTR_SSID].as_slice(), &b"hello"[..]);
    assert_eq!(attrs[&ATTR_CONFIG_ERROR].as_slice(), &[0x00, 0x00][..]);
    assert_eq!(attrs[&ATTR_VERSION].as_slice(), &[0x10][..]);
}

#[test]
fn build_m2_structure() {
    let nonce_e = [0xaau8; 16];
    let nonce_r = [0xbbu8; 16];
    let uuid_r = [0xccu8; 16];
    let pkr = [0xddu8; 192];
    let authkey = [0x01u8; 32];
    let mut m1_attrs = tlv_u8(ATTR_VERSION, 0x10);
    m1_attrs.extend_from_slice(&tlv_u8(ATTR_MSG_TYPE, WPS_M1));

    let m2 = build_m2(
        &nonce_e,
        &nonce_r,
        &uuid_r,
        &pkr,
        &authkey,
        &m1_attrs,
        RF_BAND_24GHZ,
        false,
        DEV_PW_DEFAULT,
    );
    let attrs = parse_tlvs(&m2);
    assert_eq!(attrs[&ATTR_MSG_TYPE].as_slice(), &[WPS_M2][..]);
    assert_eq!(attrs[&ATTR_ENROLLEE_NONCE].as_slice(), &nonce_e[..]);
    assert_eq!(attrs[&ATTR_REGISTRAR_NONCE].as_slice(), &nonce_r[..]);
    assert_eq!(attrs[&ATTR_PUBLIC_KEY].as_slice(), &pkr[..]);
    assert_eq!(attrs[&ATTR_AUTHENTICATOR].len(), AUTHENTICATOR_LEN);
    let body = &m2[..m2.len() - (4 + AUTHENTICATOR_LEN)];
    assert_eq!(
        attrs[&ATTR_AUTHENTICATOR].as_slice(),
        &authenticator(&authkey, &m1_attrs, body)[..]
    );
}

#[test]
fn build_m4_encrypted_settings_roundtrip() {
    let authkey = [0x02u8; 32];
    let keywrapkey = [0x03u8; 16];
    let pke = [0x04u8; 192];
    let pkr = [0x05u8; 192];
    let nonce_e = [0x06u8; 16];
    let r_s1 = [0x07u8; 16];
    let r_s2 = [0x08u8; 16];
    let psk1 = [0x09u8; 16];
    let psk2 = [0x0au8; 16];
    let m3 = tlv_u8(ATTR_MSG_TYPE, WPS_M3);

    let m4 = build_m4(
        &nonce_e,
        &r_s1,
        &r_s2,
        &psk1,
        &psk2,
        &pke,
        &pkr,
        &authkey,
        &keywrapkey,
        &m3,
        false,
    )
    .expect("m4");
    let attrs = parse_tlvs(&m4);
    assert_eq!(
        attrs[&ATTR_R_HASH1].as_slice(),
        &e_or_r_hash(&authkey, &r_s1, &psk1, &pke, &pkr)[..]
    );
    assert_eq!(
        attrs[&ATTR_R_HASH2].as_slice(),
        &e_or_r_hash(&authkey, &r_s2, &psk2, &pke, &pkr)[..]
    );

    let enc = attrs[&ATTR_ENCR_SETTINGS].as_slice();
    let (iv, ct) = enc.split_at(16);
    let plain = pkcs5_unpad(&aes128_cbc_decrypt(&keywrapkey, iv, ct).expect("decrypt"));
    let inner = parse_tlvs(&plain);
    assert_eq!(inner[&ATTR_R_SNONCE1].as_slice(), &r_s1[..]);

    let mut kwa_header = Vec::with_capacity(4);
    kwa_header.extend_from_slice(&ATTR_KEY_WRAP_AUTH.to_be_bytes());
    kwa_header.extend_from_slice(&u16::try_from(KWA_LEN).expect("kwa fits").to_be_bytes());
    let kwa_off = find_subslice(&plain, &kwa_header).expect("kwa tlv");
    assert_eq!(
        inner[&ATTR_KEY_WRAP_AUTH].as_slice(),
        &key_wrap_authenticator(&authkey, &plain[..kwa_off])[..]
    );
}

#[test]
fn eapol_framing_lengths() {
    assert_eq!(eapol_start().as_slice(), &[DOT1X_VERSION, DOT1X_TYPE_EAPOL_START, 0, 0][..]);

    let ident = eap_identity_response(0x42, REGISTRAR_IDENTITY);
    assert_eq!(ident[..2], [DOT1X_VERSION, DOT1X_TYPE_EAP_PACKET]);
    assert_eq!(ident[4], EAP_RESPONSE);
    assert_eq!(ident[5], 0x42);
    assert_eq!(ident[8], EAP_TYPE_IDENTITY);
    assert!(ident.ends_with(REGISTRAR_IDENTITY));
    // The 802.1X Packet Body Length spans the whole EAP packet, so it equals the
    // EAP Length field (baseline `_eapol_eap` writes `len(eap)`). A mismatch here
    // makes `WlanFrameParser` run past the frame end and misclassify it as data.
    assert_eq!(ident[2..4], ident[6..8]);
}

#[test]
fn wsc_response_with_flags_frames_a_zero_length_first_fragment() {
    let body = eap_wsc_response_with_flags(
        7,
        WSC_MSG,
        WSC_FLAG_LENGTH_FIELD | WSC_FLAG_MORE_FRAGMENTS,
        &[0, 0],
    );
    // 802.1X header (4) + EAP header (4) + expanded type (1) + WFA vendor/type
    // (7) + opcode/flags (2) + declared total length (2).
    assert_eq!(body.len(), 20);
    assert_eq!(body[..2], [DOT1X_VERSION, DOT1X_TYPE_EAP_PACKET]);
    assert_eq!(body[2..4], body[6..8]);
    assert_eq!(body[4], EAP_RESPONSE);
    assert_eq!(body[5], 7);
    assert_eq!(body[8], EAP_TYPE_EXPANDED);
    assert_eq!(&body[9..12], &WFA_VENDOR_ID);
    assert_eq!(&body[12..16], &WFA_VENDOR_TYPE_SIMPLECONFIG);
    assert_eq!(body[16], WSC_MSG);
    assert_eq!(body[17], WSC_FLAG_LENGTH_FIELD | WSC_FLAG_MORE_FRAGMENTS);
    assert_eq!(&body[18..], &[0, 0]);
    // The default helper writes flags 0x00 and no length prefix.
    let plain = eap_wsc_response(7, WSC_MSG, &[1, 2]);
    assert_eq!(plain.len(), 20);
    assert_eq!(plain[16], WSC_MSG);
    assert_eq!(plain[17], 0x00);
    assert_eq!(&plain[18..], &[1, 2]);
}

#[test]
fn identity_response_frame_parses_as_eap() {
    let ident = eap_identity_response(0x42, REGISTRAR_IDENTITY);
    let bssid = [0x34u8; 6];
    let sta = [0x02u8; 6];
    let mut frame = mac_header([0x08, 0x01], &bssid, &sta, &bssid, [0, 0]);
    frame.extend_from_slice(&LLC_SNAP_EAPOL);
    frame.extend_from_slice(&ident);
    let parsed =
        wifit3_protocol::parser::WlanFrameParser::parse_80211_frame(&frame, -40).expect("parses");
    assert_eq!(parsed.label(), "eap");
    assert!(matches!(parsed.body, wifit3_protocol::packet::PacketBody::Eap { eap_type: Some(1) }));
}

#[test]
fn parse_rx_m1_request() {
    let m1_attrs = m1_wsc_attrs(true);
    let frame = enrollee_request_frame(WSC_MSG, &m1_attrs, 0x55, 0);
    let parsed = parse_rx_frame(&frame).expect("parsed");
    assert_eq!(parsed.eap_code, EAP_REQUEST);
    assert_eq!(parsed.eap_id, 0x55);
    assert_eq!(parsed.wsc_opcode, WSC_MSG);
    assert_eq!(parsed.wsc_msg_type, WPS_M1);
    assert_eq!(parsed.attrs[&ATTR_ENROLLEE_NONCE].as_slice(), &[0xee; 16][..]);
    assert_eq!(parsed.raw_wsc_attrs, m1_attrs);
}

#[test]
fn parse_rx_strips_trailing_fcs() {
    let m1_attrs = m1_wsc_attrs(true);
    let mut frame = enrollee_request_frame(WSC_MSG, &m1_attrs, 0x10, 0);
    frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let parsed = parse_rx_frame(&frame).expect("parsed");
    assert_eq!(parsed.wsc_msg_type, WPS_M1);
    assert_eq!(parsed.raw_wsc_attrs, m1_attrs);
    assert!(
        !parsed
            .raw_wsc_attrs
            .windows(4)
            .any(|window| window == [0xde, 0xad, 0xbe, 0xef].as_slice())
    );
}

#[test]
fn parse_rx_honors_length_field_flag() {
    let m1_attrs = m1_wsc_attrs(false);
    let frame = enrollee_request_frame(WSC_MSG, &m1_attrs, 0x10, WSC_FLAG_LENGTH_FIELD);
    let parsed = parse_rx_frame(&frame).expect("parsed");
    assert_eq!(parsed.wsc_msg_type, WPS_M1);
    assert_eq!(parsed.attrs[&ATTR_ENROLLEE_NONCE].as_slice(), &[0xee; 16][..]);
    assert_eq!(parsed.raw_wsc_attrs, m1_attrs);
}

#[test]
fn parse_rx_length_field_with_trailing_fcs() {
    let m1_attrs = m1_wsc_attrs(false);
    let mut frame = enrollee_request_frame(WSC_MSG, &m1_attrs, 0x10, WSC_FLAG_LENGTH_FIELD);
    frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let parsed = parse_rx_frame(&frame).expect("parsed");
    assert_eq!(parsed.wsc_msg_type, WPS_M1);
    assert_eq!(parsed.raw_wsc_attrs, m1_attrs);
}

#[test]
fn parse_rx_identity_request() {
    let eap = [EAP_REQUEST, 1, 0, 5, EAP_TYPE_IDENTITY];
    let mut x = vec![DOT1X_VERSION, DOT1X_TYPE_EAP_PACKET];
    x.extend_from_slice(&u16::try_from(eap.len()).expect("fits").to_be_bytes());
    x.extend_from_slice(&eap);
    let bssid = [0x34u8; 6];
    let sta = [0x02u8; 6];
    let mut frame = mac_header([0x08, 0x02], &sta, &bssid, &bssid, [0, 0]);
    frame.extend_from_slice(&LLC_SNAP_EAPOL);
    frame.extend_from_slice(&x);
    let parsed = parse_rx_frame(&frame).expect("parsed");
    assert!(parsed.is_identity_request);
    assert_eq!(parsed.eap_id, 1);
}

#[test]
fn m7_encrypted_settings_decode_ssid_and_network_key() {
    let keywrapkey = [0x0bu8; 16];
    let authkey = [0x0cu8; 32];
    let mut inner = tlv(ATTR_SSID, b"TestNet");
    inner.extend_from_slice(&tlv(ATTR_NETWORK_KEY, b"s3cr3tpassword"));
    let kwa = key_wrap_authenticator(&authkey, &inner);
    let mut plain = inner;
    plain.extend_from_slice(&tlv(ATTR_KEY_WRAP_AUTH, &kwa));
    let plain = pkcs5_pad(&plain, 16);
    let iv = [0x0du8; 16];
    let mut enc = iv.to_vec();
    enc.extend_from_slice(&aes128_cbc_encrypt(&keywrapkey, &iv, &plain).expect("encrypt"));

    let creds = extract_m7_credentials(&enc, &keywrapkey).expect("creds");
    assert_eq!(creds["ssid"].as_slice(), &b"TestNet"[..]);
    assert_eq!(creds["network_key"].as_slice(), &b"s3cr3tpassword"[..]);
}

#[test]
fn rf_bands_follows_the_operating_channel() {
    assert_eq!(rf_band_for_channel(1), RF_BAND_24GHZ);
    assert_eq!(rf_band_for_channel(14), RF_BAND_24GHZ);
    assert_eq!(rf_band_for_channel(36), RF_BAND_5GHZ);
    assert_eq!(rf_band_for_channel(165), RF_BAND_5GHZ);

    let m2 = sample_m2(rf_band_for_channel(44), false);
    assert_eq!(parse_tlvs(&m2)[&ATTR_RF_BANDS].as_slice(), &[RF_BAND_5GHZ][..]);
    let m1 = build_m1(
        &[b'U'; 16],
        &[b'M'; 6],
        &[b'N'; 16],
        &[b'P'; 192],
        rf_band_for_channel(6),
        false,
        DEV_PW_PUSHBUTTON,
    );
    assert_eq!(parse_tlvs(&m1)[&ATTR_RF_BANDS].as_slice(), &[RF_BAND_24GHZ][..]);
}

#[test]
fn wfa_version2_ext_bytes() {
    assert_eq!(
        wfa_version2_ext(true).as_slice(),
        &[0x10, 0x49, 0x00, 0x06, 0x00, 0x37, 0x2a, 0x00, 0x01, 0x20][..]
    );
    assert!(wfa_version2_ext(false).is_empty());
}

#[test]
fn wsc_2_0_rides_in_every_registrar_message() {
    let ext = wfa_version2_ext(true);
    let m2 = sample_m2(RF_BAND_24GHZ, true);
    let m4 = build_m4(
        &[b'A'; 16],
        &[b'1'; 16],
        &[b'2'; 16],
        &[b'p'; 16],
        &[b'q'; 16],
        &[b'k'; 192],
        &[b'r'; 192],
        &[b'E'; 32],
        &[b'W'; 16],
        &[],
        true,
    )
    .expect("m4");
    let m6 = build_m6(&[b'A'; 16], &[b'2'; 16], &[b'E'; 32], &[b'W'; 16], &[], true).expect("m6");
    let tail = 4 + AUTHENTICATOR_LEN;
    for msg in [m2.as_slice(), m4.as_slice(), m6.as_slice()] {
        let pos = find_subslice(msg, &ext).expect("ext present");
        assert!(pos <= msg.len() - tail - ext.len());
    }
    assert!(find_subslice(&sample_m2(RF_BAND_24GHZ, false), &ext).is_none());
}

#[test]
fn assoc_ie_advertises_wsc_2_0_only_when_asked() {
    let v1 = wps_assoc_ie(WPS_REQ_REGISTRAR, false);
    let v2 = wps_assoc_ie(WPS_REQ_REGISTRAR, true);
    assert_eq!(to_hex(&v1), "dd0e0050f204104a000110103a000102");
    assert_eq!(usize::from(v2[1]), v2.len() - 2);
    assert_eq!(to_hex(&v2[2..]), "0050f204104a000110103a0001021049000600372a000120");
}

#[test]
fn m1_advertises_display_so_hostapd_sends_the_passphrase_not_the_hex_psk() {
    let m1 = build_m1(
        &[b'U'; 16],
        &[b'M'; 6],
        &[b'N'; 16],
        &[b'P'; 192],
        RF_BAND_24GHZ,
        true,
        DEV_PW_PUSHBUTTON,
    );
    let attrs = parse_tlvs(&m1);
    let raw = attrs[&ATTR_CONFIG_METHODS].as_slice();
    let config_methods = u16::from_be_bytes([raw[0], raw[1]]);
    assert!(config_methods & 0x0008 != 0);
}

#[test]
fn identity_from_built_m1_surfaces_the_device_tlvs() {
    let m1 = build_m1(
        &[0x11; 16],
        &[0x22; 6],
        &[0x33; 16],
        &[0x44; 192],
        RF_BAND_24GHZ,
        false,
        DEV_PW_PUSHBUTTON,
    );
    let mut identity = ApIdentity::new();
    assert!(apply_wsc_identity(&mut identity, IdSource::WscM1, &parse_tlvs(&m1)));
    assert_eq!(identity.manufacturer(), Some("Microsoft"));
    assert_eq!(identity.model_name(), Some("Windows"));
    assert_eq!(identity.model_number(), Some("10.0"));
    assert_eq!(identity.device_name(), Some("DESKTOP-7H2K9P3"));
}

#[test]
fn extract_m8_credentials_unwraps_nested_cred_attribute() {
    let keywrapkey = [0x21u8; 16];
    let mut cred = tlv(ATTR_SSID, b"CredNet");
    cred.extend_from_slice(&tlv(ATTR_NETWORK_KEY, b"credpassword"));
    let mut inner = tlv(ATTR_CRED, &cred);
    inner.extend_from_slice(&tlv(ATTR_MAC_ADDR, &[0x02, 0, 0, 0, 0, 1]));
    let plain = pkcs5_pad(&inner, 16);
    let iv = [0x22u8; 16];
    let mut enc = iv.to_vec();
    enc.extend_from_slice(&aes128_cbc_encrypt(&keywrapkey, &iv, &plain).expect("encrypt"));

    let creds = extract_m8_credentials(&enc, &keywrapkey).expect("m8 creds");
    assert_eq!(creds["ssid"].as_slice(), &b"CredNet"[..]);
    assert_eq!(creds["network_key"].as_slice(), &b"credpassword"[..]);
    assert_eq!(creds.len(), 2);
    assert!(extract_m8_credentials(&enc[..16], &keywrapkey).is_none());
}
