mod common;

use common::*;
use wifit3_crypto::{hmac_md5, hmac_sha1};
use wifit3_protocol::eapol::{AES_128_CMAC, HMAC_MD5_RC4, HMAC_SHA1_AES, MIC_OFFSET};
use wifit3_protocol::error::ProtocolError;
use wifit3_protocol::packet::PacketBody;
use wifit3_protocol::wpa::{
    build_eapol_m2, derive_pmk, derive_ptk, derive_ptk_sha256, is_valid_psk,
};

const PMK_HEX: &str = "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e";
const PTK_HEX: &str = concat!(
    "d100b07e2d8800dcaa32583ac486c268",
    "63422767630e4d4e665466ecc9555a37",
    "192f98850fec30817364ef9ccc8303db",
    "bcfc9c1c9517f72f7413937d56db1113"
);
const PTK_SHA256_HEX: &str = concat!(
    "8e4e8f037020730420941d034244bca6",
    "cdf799c79a6051636acd23dde3ff7096",
    "112d8bc528621d18573279e6970034e2"
);

#[test]
fn derive_ptk_length() {
    let pmk = derive_pmk("password", b"IEEE");
    assert_eq!(to_hex(&pmk), PMK_HEX);
    let ap_mac = unhex("000b86289b00");
    let sta_mac = unhex("001302d1e550");
    let anonce: Vec<u8> = (0u8..32).collect();
    let snonce: Vec<u8> = (32u8..64).collect();
    let ptk = derive_ptk(&pmk, &ap_mac, &sta_mac, &anonce, &snonce, 64);
    assert_eq!(ptk.len(), 64);
    assert_eq!(to_hex(&ptk), PTK_HEX);
    let (kck, kek, tk) = (&ptk[..16], &ptk[16..32], &ptk[32..48]);
    assert_eq!((kck.len(), kek.len(), tk.len()), (16, 16, 16));
}

#[test]
fn derive_ptk_sha256_matches_baseline() {
    let pmk = derive_pmk("password", b"IEEE");
    let ap_mac = unhex("000b86289b00");
    let sta_mac = unhex("001302d1e550");
    let anonce: Vec<u8> = (0u8..32).collect();
    let snonce: Vec<u8> = (32u8..64).collect();
    let ptk = derive_ptk_sha256(&pmk, &ap_mac, &sta_mac, &anonce, &snonce, 48);
    assert_eq!(ptk.len(), 48);
    assert_eq!(to_hex(&ptk), PTK_SHA256_HEX);
    let reversed = derive_ptk_sha256(&pmk, &sta_mac, &ap_mac, &snonce, &anonce, 48);
    assert_eq!(reversed, ptk);
}

#[test]
fn build_eapol_m2_parsed_correctly() {
    let bssid = unhex("000b86289b00");
    let sta_mac = unhex("001302d1e550");
    let snonce: Vec<u8> = (32u8..64).collect();
    let kck = [0xaa; 16];
    let frame = build_eapol_m2(&bssid, &sta_mac, &snonce, &kck, HMAC_SHA1_AES, 1, &[]).expect("m2");
    assert!(frame.len() > 100);
    let parsed = parse(&frame);
    assert!(matches!(&parsed.body, PacketBody::Eapol(_)));
    assert_eq!(parsed.label(), "eapol");
    assert!(parsed.base.to_ds);
    assert_eq!(parsed.base.bssid, "00:0b:86:28:9b:00");
    assert_eq!(parsed.base.source, "00:13:02:d1:e5:50");
    assert_eq!(parsed.base.dest, "00:0b:86:28:9b:00");
    let data = parsed.eapol().expect("eapol");
    assert_eq!(data.nonce.as_deref(), Some(snonce.as_slice()));
    let mic = data.mic.as_deref().expect("mic");
    assert_eq!(mic.len(), 16);
}

#[test]
fn build_eapol_m2_mic_follows_the_key_descriptor_version() {
    let bssid = unhex("000b86289b00");
    let sta_mac = unhex("001302d1e550");
    let kck = [0xaa; 16];
    let cases = [
        (HMAC_MD5_RC4, 0x0109u16, "ee54cc2852c920a205a0cc2c1a696fb3"),
        (HMAC_SHA1_AES, 0x010Au16, "535fac7bc3876d97208d449eb3fe8f35"),
    ];
    for (version, key_info, expected_mic) in cases {
        let frame =
            build_eapol_m2(&bssid, &sta_mac, &[0u8; 32], &kck, version, 1, &[]).expect("m2");
        let parsed = parse(&frame);
        let data = parsed.eapol().expect("eapol");
        assert_eq!(data.key_info, Some(key_info));
        let expected = unhex(expected_mic);
        assert_eq!(data.mic.as_deref(), Some(expected.as_slice()));

        let payload = &frame[24 + 8..];
        let mut zeroed = payload.to_vec();
        zeroed[MIC_OFFSET..MIC_OFFSET + 16].fill(0);
        let computed = if version == HMAC_MD5_RC4 {
            hmac_md5(&kck, &[zeroed.as_slice()]).to_vec()
        } else {
            hmac_sha1(&kck, &[zeroed.as_slice()])[..16].to_vec()
        };
        assert_eq!(computed, expected);
    }
}

#[test]
fn build_eapol_m2_rejects_an_unsupported_key_descriptor_version() {
    let result =
        build_eapol_m2(&[0u8; 6], &[0u8; 6], &[0u8; 32], &[0xaa; 16], AES_128_CMAC, 1, &[]);
    assert_eq!(result, Err(ProtocolError::UnsupportedKeyDescriptorVersion(3)));
}

#[test]
fn is_valid_psk_length_bounds() {
    assert!(!is_valid_psk(&"a".repeat(7)));
    assert!(is_valid_psk(&"a".repeat(8)));
    assert!(is_valid_psk(&"a".repeat(63)));
    assert!(!is_valid_psk(&"a".repeat(64)));
}

#[test]
fn is_valid_psk_counts_utf8_bytes() {
    assert!(!is_valid_psk(&"é".repeat(32)));
    assert!(is_valid_psk(&"é".repeat(31)));
}
