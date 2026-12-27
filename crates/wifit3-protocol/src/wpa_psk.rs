//! WPA/WPA2-PSK checks for key versions 1–3, PMKIDs and FT-PSK
//! (baseline `crack/wpa_psk.py`).
//!
//! Lives in `wifit3-protocol` beside the WPA KDFs it calls: the baseline's
//! crack layer sits on `dot11/wpa.py` + `dot11/eapol.py`, and `wifit3-crypto`
//! cannot depend on `wifit3-protocol` (that edge runs the other way).

use wifit3_crypto::hc22000_format::{Hc22000Line, PMKID_SHA256_MESSAGE_PAIR_BIT, hex_to_bytes};
use wifit3_crypto::{hmac_sha1, hmac_sha256};
use wifit3_types::models::handshake_crack::{NONCE_CORRECTION_BIT, NONCE_ERROR_CORRECTIONS};

use crate::eapol::{KEY_DESCRIPTOR_VERSION_MASK, KeyDescriptorVersion};
use crate::wpa::{
    KCK_LEN, derive_ft_pmk_r0, derive_ft_pmk_r1, derive_ft_ptk, derive_pmk, derive_ptk,
    derive_ptk_sha256, eapol_mic, eapol_mic_aes_cmac, eapol_mic_hmac_md5, ft_pmk_r1_name,
};

const KEY_INFO_OFFSET: usize = 5;
const SNONCE_OFFSET: usize = 17;
const NONCE_LEN: usize = 32;
/// hcxpcapngtool's FT message pairs 3 and 4 hold the SNonce in the ANONCE
/// field (module_22000.c).
const FT_MESSAGE_PAIRS_WITH_SNONCE_FIELD: [u32; 2] = [3, 4];
const MESSAGE_PAIR_AP_LESS: u32 = 0x10;
const MESSAGE_PAIR_LE_ROUTER: u32 = 0x20;
const MESSAGE_PAIR_BE_ROUTER: u32 = 0x40;

/// The M2 MIC a client with this PSK would produce over these EAPOL bytes.
#[allow(clippy::too_many_arguments)]
pub fn mic_for(
    psk: &str,
    ssid: &[u8],
    aa: &[u8],
    spa: &[u8],
    anonce: &[u8],
    snonce: &[u8],
    eapol_payload_mic_zeroed: &[u8],
) -> Vec<u8> {
    let kck = derive_ptk(&derive_pmk(psk, ssid), aa, spa, anonce, snonce, KCK_LEN);
    eapol_mic(&kck, eapol_payload_mic_zeroed)
}

/// AKM 2 PMKID: HMAC-SHA1-128(PMK, ``PMK Name`` || AP MAC || STA MAC).
pub fn pmkid(pmk: &[u8], aa: &[u8], spa: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(8 + aa.len() + spa.len());
    input.extend_from_slice(b"PMK Name");
    input.extend_from_slice(aa);
    input.extend_from_slice(spa);
    hmac_sha1(pmk, &[&input])[..16].to_vec()
}

/// AKM 6 PMKID: HMAC-SHA256-128 of the same input. Hashcat 8 reads it from
/// message pair ``03``.
pub fn sha256_pmkid(pmk: &[u8], aa: &[u8], spa: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(8 + aa.len() + spa.len());
    input.extend_from_slice(b"PMK Name");
    input.extend_from_slice(aa);
    input.extend_from_slice(spa);
    hmac_sha256(pmk, &[&input])[..16].to_vec()
}

/// True when `psk` is a 64-hex-digit raw PMK given in place of a passphrase
/// (the baseline's `RAW_PMK_RE.fullmatch`).
pub fn is_raw_pmk(psk: &str) -> bool {
    psk.len() == 64 && psk.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Key descriptor version of an EAPOL payload: `eapol[5:7]` big-endian masked
/// to 3 bits. Python tolerates short slices by zero-padding; parsed lines
/// always carry the full EAPOL, and the padding keeps the tolerance.
fn key_descriptor(eapol: &[u8]) -> Option<KeyDescriptorVersion> {
    let start = KEY_INFO_OFFSET.min(eapol.len());
    let end = (KEY_INFO_OFFSET + 2).min(eapol.len());
    let mut value = 0u16;
    for byte in &eapol[start..end] {
        value = (value << 8) | u16::from(*byte);
    }
    KeyDescriptorVersion::from_u8((value & KEY_DESCRIPTOR_VERSION_MASK) as u8)
}

/// The ANonce candidates hashcat 8 tries: the stored value, plus counter
/// drift of ±`NONCE_ERROR_CORRECTIONS / 2` when message-pair bit 7 is set and
/// the AP-less bit is not, in the router's byte order(s).
fn anonce_candidates(anonce: &[u8], message_pair: u32) -> Vec<Vec<u8>> {
    if message_pair & u32::from(NONCE_CORRECTION_BIT) == 0
        || message_pair & MESSAGE_PAIR_AP_LESS != 0
        || anonce.len() < 4
    {
        return vec![anonce.to_vec()];
    }
    let prefix = &anonce[..anonce.len() - 4];
    let counter = &anonce[anonce.len() - 4..];
    let mut orders: Vec<bool> = Vec::with_capacity(2);
    if message_pair & MESSAGE_PAIR_LE_ROUTER != 0 {
        orders.push(true);
    } else if message_pair & MESSAGE_PAIR_BE_ROUTER != 0 {
        orders.push(false);
    } else {
        orders.push(true);
        orders.push(false);
    }
    let half = (NONCE_ERROR_CORRECTIONS / 2) as i64;
    let mut candidates = vec![anonce.to_vec()];
    for big in orders {
        let origin = if big {
            u32::from_be_bytes([counter[0], counter[1], counter[2], counter[3]])
        } else {
            u32::from_le_bytes([counter[0], counter[1], counter[2], counter[3]])
        };
        for delta in (-half..=half).filter(|delta| *delta != 0) {
            let corrected = origin.wrapping_add(delta as u32);
            let bytes = if big { corrected.to_be_bytes() } else { corrected.to_le_bytes() };
            let mut candidate = prefix.to_vec();
            candidate.extend_from_slice(&bytes);
            candidates.push(candidate);
        }
    }
    candidates
}

/// FT-PSK (``WPA*03`` PMKR1Name / ``WPA*04`` MIC) check, as module_22000.c
/// derives it. The baseline's `bytes.fromhex` would raise on invalid hex, but
/// the parser validates every FT field, so the None branches are unreachable
/// and count as a mismatch.
fn ft_pmk_matches(pmk: &[u8], line: &Hc22000Line) -> bool {
    let (Some(mac_ap), Some(mac_sta), Some(expected), Some(r1khid)) = (
        hex_to_bytes(&line.mac_ap),
        hex_to_bytes(&line.mac_sta),
        hex_to_bytes(&line.pmkid_or_mic),
        hex_to_bytes(&line.r1khid),
    ) else {
        return false;
    };
    let (pmk_r0, pmk_r0_name) = derive_ft_pmk_r0(
        pmk,
        &hex_to_bytes(&line.essid).unwrap_or_default(),
        &hex_to_bytes(&line.mdid).unwrap_or_default(),
        &hex_to_bytes(&line.r0khid).unwrap_or_default(),
        &mac_sta,
    );
    if line.kind == 3 {
        return ft_pmk_r1_name(&pmk_r0_name, &r1khid, &mac_sta) == expected;
    }
    let Some(eapol) = hex_to_bytes(&line.eapol) else { return false };
    if key_descriptor(&eapol) != Some(KeyDescriptorVersion::Aes128Cmac) {
        return false;
    }
    if eapol.len() < SNONCE_OFFSET + NONCE_LEN {
        return false;
    }
    let frame_nonce = &eapol[SNONCE_OFFSET..SNONCE_OFFSET + NONCE_LEN];
    let Some(field_nonce) = hex_to_bytes(&line.anonce) else { return false };
    let pair = line.eapol_message_pair().unwrap_or(0);
    let (snonce, anonce): (&[u8], &[u8]) = if FT_MESSAGE_PAIRS_WITH_SNONCE_FIELD.contains(&pair) {
        (field_nonce.as_slice(), frame_nonce)
    } else {
        (frame_nonce, field_nonce.as_slice())
    };
    let pmk_r1 = derive_ft_pmk_r1(&pmk_r0, &r1khid, &mac_sta);
    for corrected_anonce in anonce_candidates(anonce, line.message_pair_bits()) {
        let kck = derive_ft_ptk(&pmk_r1, snonce, &corrected_anonce, &mac_ap, &mac_sta, KCK_LEN);
        // The baseline lets a CMAC failure propagate; the KCK is always 16
        // bytes, so it cannot fail here and a mismatch is the honest verdict.
        if eapol_mic_aes_cmac(&kck, &eapol).is_ok_and(|mic| mic == expected) {
            return true;
        }
    }
    false
}

/// True if this PMK cracks the hashline (key version 1, 2 or 3, or FT-PSK).
/// EAPOL lines with message-pair bit 7 correct the ANonce the way hashcat 8
/// does.
pub fn pmk_matches(pmk: &[u8], line: &Hc22000Line) -> bool {
    if matches!(line.kind, 3 | 4) {
        return ft_pmk_matches(pmk, line);
    }
    let (Some(mac_ap), Some(mac_sta), Some(expected)) =
        (hex_to_bytes(&line.mac_ap), hex_to_bytes(&line.mac_sta), hex_to_bytes(&line.pmkid_or_mic))
    else {
        return false;
    };
    if line.kind == 1 {
        if line.message_pair_bits() & PMKID_SHA256_MESSAGE_PAIR_BIT != 0 {
            return sha256_pmkid(pmk, &mac_ap, &mac_sta) == expected;
        }
        return pmkid(pmk, &mac_ap, &mac_sta) == expected;
    }
    if line.kind != 2 {
        return false;
    }
    let Some(eapol) = hex_to_bytes(&line.eapol) else { return false };
    let Some(version) = key_descriptor(&eapol) else { return false };
    if eapol.len() < SNONCE_OFFSET + NONCE_LEN {
        return false;
    }
    let snonce = &eapol[SNONCE_OFFSET..SNONCE_OFFSET + NONCE_LEN];
    let Some(anonce) = hex_to_bytes(&line.anonce) else { return false };
    for corrected_anonce in anonce_candidates(&anonce, line.message_pair_bits()) {
        let kck = match version {
            KeyDescriptorVersion::HmacMd5Rc4 | KeyDescriptorVersion::HmacSha1Aes => {
                derive_ptk(pmk, &mac_ap, &mac_sta, &corrected_anonce, snonce, KCK_LEN)
            }
            KeyDescriptorVersion::Aes128Cmac => {
                derive_ptk_sha256(pmk, &mac_ap, &mac_sta, &corrected_anonce, snonce, KCK_LEN)
            }
        };
        let mic = match version {
            KeyDescriptorVersion::HmacMd5Rc4 => eapol_mic_hmac_md5(&kck, &eapol),
            KeyDescriptorVersion::HmacSha1Aes => eapol_mic(&kck, &eapol),
            KeyDescriptorVersion::Aes128Cmac => match eapol_mic_aes_cmac(&kck, &eapol) {
                Ok(mic) => mic,
                Err(_) => continue,
            },
        };
        if mic == expected {
            return true;
        }
    }
    false
}

/// A password as hashcat printed it, with ``$HEX[...]`` decoded (hashcat
/// hex-encodes a ':', control characters and non-UTF-8 bytes); anything that
/// does not decode stays as hashcat wrote it.
pub fn hashcat_plain(plain: &str) -> String {
    if !plain.starts_with("$HEX[") || !plain.ends_with(']') {
        return plain.to_string();
    }
    let hex = &plain[5..plain.len() - 1];
    match hex_to_bytes(hex) {
        Some(bytes) => String::from_utf8(bytes).unwrap_or_else(|_| plain.to_string()),
        None => plain.to_string(),
    }
}

/// True if the passphrase (or 64-hex raw PMK) cracks the hashline.
pub fn psk_matches(psk: &str, line: &Hc22000Line) -> bool {
    if is_raw_pmk(psk) {
        return pmk_matches(&hex_to_bytes(psk).unwrap_or_default(), line);
    }
    let pmk = derive_pmk(psk, &hex_to_bytes(&line.essid).unwrap_or_default());
    pmk_matches(&pmk, line)
}

/// Whether any PSK cracks the lines, judged on the authorized lines when
/// there are any (an M1+M2 line may hold a client's wrong password); None
/// when that cannot be told.
pub fn psk_verdict(psks: &[String], lines: &[Hc22000Line]) -> Option<bool> {
    let authorized: Vec<&Hc22000Line> = lines.iter().filter(|line| line.authorized()).collect();
    let authorized_present = !authorized.is_empty();
    let pool: Vec<&Hc22000Line> =
        if authorized_present { authorized } else { lines.iter().collect() };
    if psks.iter().any(|psk| pool.iter().any(|line| psk_matches(psk, line))) {
        return Some(true);
    }
    if !psks.is_empty() && authorized_present {
        return Some(false);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eapol::{MIC_LEN, MIC_OFFSET, eapol_key, set_mic};
    use wifit3_crypto::hc22000_format::parse_hc22000;

    // hashcat wiki example_hashes, mode 22000 (password "hashcat!").
    const HASHCAT_PMKID_LINE: &str = concat!(
        "WPA*01*4d4fe7aac3a2cecab195321ceb99a7d0*fc690c158264*f4747f87f9f4*686173686361742d657373",
        "6964***",
    );
    const HASHCAT_EAPOL_LINE: &str = concat!(
        "WPA*02*024022795224bffca545276c3762686f*6466b38ec3fc*225edc49b7aa*54502d4c494e4b5f484153",
        "484341545f54455354*10e3be3b005a629e89de088d6a2fdc489db83ad4764f2d186b9cde15446e972e*0103",
        "007502010a0000000000000000000148ce2ccba9c1fda130ff2fbbfb4fd3b063d1a93920b0f7df54a5cbf787",
        "b161710000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000001630140100000fac040100000fac040100000fac028000*a2",
    );

    // FT-PSK known answers, generated outside wifit3 from hostapd's
    // sha256_prf_bits / wpa_derive_pmk_r0 / wpa_derive_pmk_r1 /
    // wpa_pmk_r1_to_ptk (stdlib hashlib + hmac) with the MIC from
    // `openssl mac CMAC`.
    const FT_PMKID_LINE: &str = concat!(
        "WPA*03*a296df8e01721dbac1685bc39d5b78ad*020000000001*020000000002*66742d70736b2d74657374",
        "****a1b2*72306b682e6578616d706c652e74657374*020000000001",
    );
    const FT_ANONCE: &str = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
    const FT_LE_ROUTER_DRIFT: &str =
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e30";
    const FT_BE_ROUTER_DRIFT: &str =
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2d2d2e2f";
    const FT_SNONCE: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
    const FT_EAPOL_LINE: &str = concat!(
        "WPA*04*9762f3d5bd2953bc2c670a4646b532e7*020000000001*020000000002*66742d70736b2d74657374",
        "*101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f*020300fb02010b00100000",
        "000000000001404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f000000000000",
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000009c",
        "30260100000fac040100000fac040100000fac0400000100a296df8e01721dbac1685bc39d5b78ad3603a1b2",
        "01376d0000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000010602",
        "0000000001031172306b682e6578616d706c652e74657374*80*a1b2*72306b682e6578616d706c652e74657",
        "374*020000000001",
    );
    const FT_EAPOL_PAIR3_DRIFT_LINE: &str = concat!(
        "WPA*04*8d98ed12e5f7c4525f5628d4619618df*020000000001*020000000002*66742d70736b2d74657374",
        "*404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f*020300fb02010b00100000",
        "000000000001101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e30000000000000",
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000009c",
        "30260100000fac040100000fac040100000fac0400000100a296df8e01721dbac1685bc39d5b78ad3603a1b2",
        "01376d0000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000010602",
        "0000000001031172306b682e6578616d706c652e74657374*83*a1b2*72306b682e6578616d706c652e74657",
        "374*020000000001",
    );

    const AA: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    const SPA: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn matches(psk: &str, line: &str) -> bool {
        psk_matches(psk, &parse_hc22000(line).expect("valid hashline"))
    }

    fn pmk() -> Vec<u8> {
        derive_pmk("ThisIsAPassword", b"ThisIsASSID")
    }

    fn wrong_pmk() -> Vec<u8> {
        derive_pmk("ThisIsAPassword!", b"ThisIsASSID")
    }

    fn snonce() -> Vec<u8> {
        vec![0x5b; 32]
    }

    fn rsn_ie() -> Vec<u8> {
        hex_to_bytes("30140100000fac040100000fac040100000fac060000").expect("hex")
    }

    fn eapol_line(mic: &[u8], eapol: &[u8], anonce: &[u8], message_pair: &str) -> Hc22000Line {
        Hc22000Line {
            kind: 2,
            pmkid_or_mic: hex(mic),
            mac_ap: hex(&AA),
            mac_sta: hex(&SPA),
            essid: hex(b"ThisIsASSID"),
            anonce: hex(anonce),
            eapol: hex(eapol),
            message_pair: message_pair.to_string(),
            mdid: String::new(),
            r0khid: String::new(),
            r1khid: String::new(),
        }
    }

    #[test]
    fn psk_matches_hashcat_pmkid_example() {
        assert!(matches("hashcat!", HASHCAT_PMKID_LINE));
        assert!(!matches("hashcat?", HASHCAT_PMKID_LINE));
    }

    #[test]
    fn psk_matches_hashcat_eapol_example() {
        assert!(matches("hashcat!", HASHCAT_EAPOL_LINE));
        assert!(!matches("hashcat?", HASHCAT_EAPOL_LINE));
    }

    #[test]
    fn psk_matches_a_64_hex_raw_pmk() {
        let parsed = parse_hc22000(HASHCAT_EAPOL_LINE).expect("valid hashline");
        let essid = hex_to_bytes(&parsed.essid).expect("essid hex");
        let raw_pmk = hex(&derive_pmk("hashcat!", &essid));
        assert!(psk_matches(&raw_pmk, &parsed));
        assert!(!psk_matches(&"0".repeat(64), &parsed));
    }

    #[test]
    fn raw_pmk_detection_matches_the_baseline_regex() {
        assert!(is_raw_pmk(&"a1".repeat(32)));
        assert!(is_raw_pmk(&"A1".repeat(32)));
        assert!(!is_raw_pmk(&"z1".repeat(32)));
        assert!(!is_raw_pmk(&("A1".repeat(31) + "A")));
        assert!(!is_raw_pmk(""));
    }

    #[test]
    fn m2_mic_round_trips() {
        let ssid = b"ThisIsASSID";
        let psk = "ThisIsAPassword";
        let anonce: Vec<u8> = (0..32u8).collect();
        let snonce: Vec<u8> = (64..96u8).collect();
        let key_data = hex_to_bytes("30140100000fac040100000fac040100000fac020000").expect("hex");
        let m2_zeroed =
            eapol_key(0x010A, 0, 1, &snonce, &key_data, &[0u8; MIC_LEN]).expect("eapol");
        let mic = mic_for(psk, ssid, &AA, &SPA, &anonce, &snonce, &m2_zeroed);
        let signed = set_mic(&m2_zeroed, &mic).expect("set_mic");
        // Zero the MIC field again: the payload a holder of this PSK signs.
        let mut recovered = signed[..MIC_OFFSET].to_vec();
        recovered.extend_from_slice(&[0u8; MIC_LEN]);
        recovered.extend_from_slice(&signed[MIC_OFFSET + MIC_LEN..]);
        assert_eq!(mic_for(psk, ssid, &AA, &SPA, &anonce, &snonce, &recovered), mic);
        assert_ne!(mic_for("wrongpass", ssid, &AA, &SPA, &anonce, &snonce, &recovered), mic);
    }

    #[test]
    fn pmk_matches_key_descriptor_version_1() {
        let eapol = eapol_key(0x0109, 0, 1, &snonce(), &rsn_ie(), &[0u8; MIC_LEN]).expect("eapol");
        let anonce = vec![0xa0; 32];
        let kck = derive_ptk(&pmk(), &AA, &SPA, &anonce, &snonce(), KCK_LEN);
        let line = eapol_line(&eapol_mic_hmac_md5(&kck, &eapol), &eapol, &anonce, "00");
        assert!(pmk_matches(&pmk(), &line));
        assert!(!pmk_matches(&wrong_pmk(), &line));
    }

    #[test]
    fn pmk_matches_key_descriptor_version_2() {
        let eapol = eapol_key(0x010A, 0, 1, &snonce(), &rsn_ie(), &[0u8; MIC_LEN]).expect("eapol");
        let anonce = vec![0xa0; 32];
        let kck = derive_ptk(&pmk(), &AA, &SPA, &anonce, &snonce(), KCK_LEN);
        let line = eapol_line(&eapol_mic(&kck, &eapol), &eapol, &anonce, "00");
        assert!(pmk_matches(&pmk(), &line));
        assert!(!pmk_matches(&wrong_pmk(), &line));
    }

    #[test]
    fn pmk_matches_key_descriptor_version_3() {
        let eapol = eapol_key(0x010B, 0, 1, &snonce(), &rsn_ie(), &[0u8; MIC_LEN]).expect("eapol");
        let anonce = vec![0xa0; 32];
        let kck = derive_ptk_sha256(&pmk(), &AA, &SPA, &anonce, &snonce(), KCK_LEN);
        let mic = eapol_mic_aes_cmac(&kck, &eapol).expect("cmac");
        let line = eapol_line(&mic, &eapol, &anonce, "00");
        assert!(pmk_matches(&pmk(), &line));
        assert!(!pmk_matches(&wrong_pmk(), &line));
    }

    fn stored_anonce(last: [u8; 4]) -> Vec<u8> {
        let mut value = vec![0xa0u8; 28];
        value.extend_from_slice(&last);
        value
    }

    fn be_router_of(true_anonce: &[u8]) -> Vec<u8> {
        let mut last = [0u8; 4];
        last.copy_from_slice(&true_anonce[28..32]);
        stored_anonce((u32::from_le_bytes(last) + 1).to_le_bytes())
    }

    fn eapol_line_with_anonce(
        true_anonce: &[u8],
        stored: &[u8],
        message_pair: &str,
        kdv: u16,
    ) -> Hc22000Line {
        let eapol =
            eapol_key(0x0108 | kdv, 0, 1, &snonce(), &rsn_ie(), &[0u8; MIC_LEN]).expect("eapol");
        let mic = match kdv {
            1 => eapol_mic_hmac_md5(
                &derive_ptk(&pmk(), &AA, &SPA, true_anonce, &snonce(), KCK_LEN),
                &eapol,
            ),
            2 => eapol_mic(&derive_ptk(&pmk(), &AA, &SPA, true_anonce, &snonce(), KCK_LEN), &eapol),
            _ => eapol_mic_aes_cmac(
                &derive_ptk_sha256(&pmk(), &AA, &SPA, true_anonce, &snonce(), KCK_LEN),
                &eapol,
            )
            .expect("cmac"),
        };
        eapol_line(&mic, &eapol, stored, message_pair)
    }

    #[test]
    fn nonce_correction_accepts_both_router_byte_orders_for_all_key_versions() {
        let true_anonce = stored_anonce(1000u32.to_be_bytes());
        let le_router = stored_anonce(1001u32.to_be_bytes());
        let be_router = be_router_of(&true_anonce);
        let far = stored_anonce(1005u32.to_be_bytes());
        for kdv in [1u16, 2, 3] {
            let line =
                |stored: &[u8], pair: &str| eapol_line_with_anonce(&true_anonce, stored, pair, kdv);
            assert!(pmk_matches(&pmk(), &line(&le_router, "80")), "kdv {kdv} le router");
            assert!(pmk_matches(&pmk(), &line(&be_router, "80")), "kdv {kdv} be router");
            assert!(pmk_matches(&pmk(), &line(&true_anonce, "80")), "kdv {kdv} exact");
            assert!(!pmk_matches(&pmk(), &line(&far, "80")), "kdv {kdv} beyond drift");
            assert!(!pmk_matches(&pmk(), &line(&le_router, "00")), "kdv {kdv} correction bit off");
            assert!(!pmk_matches(&pmk(), &line(&le_router, "90")), "kdv {kdv} AP-less");
        }
    }

    #[test]
    fn nonce_correction_bit_selects_one_router_byte_order() {
        let true_anonce = stored_anonce(1000u32.to_be_bytes());
        let le_router = stored_anonce(1001u32.to_be_bytes());
        let be_router = be_router_of(&true_anonce);
        assert!(pmk_matches(&pmk(), &eapol_line_with_anonce(&true_anonce, &le_router, "a0", 3)));
        assert!(!pmk_matches(&pmk(), &eapol_line_with_anonce(&true_anonce, &be_router, "a0", 3)));
        assert!(pmk_matches(&pmk(), &eapol_line_with_anonce(&true_anonce, &be_router, "c0", 3)));
        assert!(!pmk_matches(&pmk(), &eapol_line_with_anonce(&true_anonce, &le_router, "c0", 3)));
    }

    #[test]
    fn nonce_correction_wraps_the_counter() {
        let zero = stored_anonce(0u32.to_be_bytes());
        let maximum = stored_anonce(u32::MAX.to_be_bytes());
        assert!(pmk_matches(&pmk(), &eapol_line_with_anonce(&zero, &maximum, "a0", 3)));
        assert!(pmk_matches(&pmk(), &eapol_line_with_anonce(&maximum, &zero, "a0", 3)));
    }

    #[test]
    fn pmk_matches_sha256_pmkid_when_message_pair_bit_set() {
        let pmk = pmk();
        let mut input = b"PMK Name".to_vec();
        input.extend_from_slice(&AA);
        input.extend_from_slice(&SPA);
        let digest = hmac_sha256(&pmk, &[&input])[..16].to_vec();
        assert_eq!(sha256_pmkid(&pmk, &AA, &SPA), digest);
        for message_pair in ["03", "02"] {
            let line = Hc22000Line {
                kind: 1,
                pmkid_or_mic: hex(&digest),
                mac_ap: hex(&AA),
                mac_sta: hex(&SPA),
                essid: hex(b"ThisIsASSID"),
                anonce: String::new(),
                eapol: String::new(),
                message_pair: message_pair.to_string(),
                mdid: String::new(),
                r0khid: String::new(),
                r1khid: String::new(),
            };
            assert!(pmk_matches(&pmk, &line));
            assert!(!pmk_matches(&wrong_pmk(), &line));
        }
        let unflagged = Hc22000Line {
            kind: 1,
            pmkid_or_mic: hex(&digest),
            mac_ap: hex(&AA),
            mac_sta: hex(&SPA),
            essid: hex(b"ThisIsASSID"),
            anonce: String::new(),
            eapol: String::new(),
            message_pair: String::new(),
            mdid: String::new(),
            r0khid: String::new(),
            r1khid: String::new(),
        };
        assert!(!pmk_matches(&pmk, &unflagged));
        assert_ne!(pmkid(&pmk, &AA, &SPA), digest);
    }

    #[test]
    fn psk_matches_ft_pmkid_known_answer() {
        assert!(matches("correct horse battery", FT_PMKID_LINE));
        assert!(!matches("correct horse battery!", FT_PMKID_LINE));
    }

    #[test]
    fn psk_matches_ft_eapol_known_answer() {
        assert!(matches("correct horse battery", FT_EAPOL_LINE));
        assert!(!matches("correct horse battery!", FT_EAPOL_LINE));
    }

    fn ft_line_with_field_anonce(anonce: &str, message_pair: &str) -> String {
        let mut fields: Vec<String> = FT_EAPOL_LINE.split('*').map(str::to_string).collect();
        fields[6] = anonce.to_string();
        fields[8] = message_pair.to_string();
        fields.join("*")
    }

    fn ft_line_with_message_pair(line: &str, message_pair: &str) -> String {
        let mut fields: Vec<String> = line.split('*').map(str::to_string).collect();
        fields[8] = message_pair.to_string();
        fields.join("*")
    }

    #[test]
    fn psk_matches_ft_eapol_corrects_known_answer_anonce_drift() {
        let le_router = ft_line_with_field_anonce(FT_LE_ROUTER_DRIFT, "80");
        let be_router = ft_line_with_field_anonce(FT_BE_ROUTER_DRIFT, "80");
        assert!(matches("correct horse battery", &le_router));
        assert!(matches("correct horse battery", &be_router));
        assert!(!matches("correct horse battery!", &le_router));
        let no_bit = ft_line_with_field_anonce(FT_LE_ROUTER_DRIFT, "00");
        assert!(!matches("correct horse battery", &no_bit));
        let ap_less = ft_line_with_field_anonce(FT_LE_ROUTER_DRIFT, "90");
        assert!(!matches("correct horse battery", &ap_less));
    }

    #[test]
    fn psk_matches_ft_eapol_honors_nonce_counter_byte_order_flags() {
        let le = ft_line_with_field_anonce(FT_LE_ROUTER_DRIFT, "a0");
        assert!(matches("correct horse battery", &le));
        let be_a0 = ft_line_with_field_anonce(FT_BE_ROUTER_DRIFT, "a0");
        assert!(!matches("correct horse battery", &be_a0));
        let be_c0 = ft_line_with_field_anonce(FT_BE_ROUTER_DRIFT, "c0");
        assert!(matches("correct horse battery", &be_c0));
        let le_c0 = ft_line_with_field_anonce(FT_LE_ROUTER_DRIFT, "c0");
        assert!(!matches("correct horse battery", &le_c0));
    }

    #[test]
    fn psk_matches_ft_eapol_corrects_frame_anonce_for_message_pairs_three_and_four() {
        for message_pair in ["83", "84"] {
            let line = ft_line_with_message_pair(FT_EAPOL_PAIR3_DRIFT_LINE, message_pair);
            assert!(matches("correct horse battery", &line), "pair {message_pair}");
        }
        let line = ft_line_with_message_pair(FT_EAPOL_PAIR3_DRIFT_LINE, "93");
        assert!(!matches("correct horse battery", &line));
    }

    /// M1+M2 challenge: message pair 0x80 → pair bits & 7 == 0 → unauthorized.
    fn challenge_line() -> String {
        format!("{}80", &HASHCAT_EAPOL_LINE[..HASHCAT_EAPOL_LINE.len() - 2])
    }

    fn unmatched_authorized_line() -> String {
        HASHCAT_EAPOL_LINE.replace("024022795224bffca545276c3762686f", &"f".repeat(32))
    }

    fn verdict(psks: &[&str], lines: &[&str]) -> Option<bool> {
        let owned: Vec<String> = psks.iter().map(|psk| (*psk).to_string()).collect();
        let parsed: Vec<Hc22000Line> =
            lines.iter().map(|line| parse_hc22000(line).expect("valid hashline")).collect();
        psk_verdict(&owned, &parsed)
    }

    #[test]
    fn psk_verdict_judges_on_authorized_lines_when_there_are_any() {
        assert_eq!(verdict(&["hashcat!"], &[HASHCAT_EAPOL_LINE]), Some(true));
        assert_eq!(verdict(&["hashcat?"], &[HASHCAT_EAPOL_LINE]), Some(false));
        let challenge = challenge_line();
        let unmatched = unmatched_authorized_line();
        assert_eq!(verdict(&["hashcat!"], &[challenge.as_str(), unmatched.as_str()]), Some(false));
    }

    #[test]
    fn psk_verdict_on_only_m1m2_lines_matches_or_cannot_tell() {
        let challenge = challenge_line();
        assert_eq!(verdict(&["hashcat!"], &[challenge.as_str()]), Some(true));
        assert_eq!(verdict(&["hashcat?"], &[challenge.as_str()]), None);
    }

    #[test]
    fn psk_verdict_without_lines_or_psks_cannot_tell() {
        assert_eq!(verdict(&["hashcat!"], &[]), None);
        assert_eq!(verdict(&[], &[HASHCAT_EAPOL_LINE]), None);
    }

    #[test]
    fn hashcat_plain_decodes_hex_escaping() {
        assert_eq!(hashcat_plain("$HEX[6861736863617421]"), "hashcat!");
        assert_eq!(hashcat_plain("plain:pass"), "plain:pass");
        assert_eq!(hashcat_plain("$HEX[zz]"), "$HEX[zz]");
        assert_eq!(hashcat_plain("$HEX[ff]"), "$HEX[ff]");
        assert_eq!(hashcat_plain("$HEX[]"), "");
    }
}
