//! Hashcat ``-m 22000`` hashline format, mirrored from `wifit3.crack.hc22000_format`.
//!
//! The PMKID (``WPA*01`` / FT ``WPA*03``) line is built here; the EAPOL (``WPA*02`` /
//! FT ``WPA*04``) lines and the crackability decision both live in
//! [`wifit3_types::models::handshake_crack`], the single source of truth, so a
//! "captured" verdict and a writable hashline can never disagree.

use std::path::Path;

use wifit3_types::dot11::{AKM_FT_PSK, AKM_PSK_SHA256};
use wifit3_types::models::handshake::Handshake;
use wifit3_types::models::handshake_crack::{
    crackable_pairs, crackable_pmkid_akm, ft_identifiers_frame, hc22000_line,
};
use wifit3_types::text::ssid_text;

/// Hashcat reads a PMKID's HMAC algorithm from bit 0x02 of its MESSAGEPAIR field.
const PMKID_SHA256_MESSAGE_PAIR: &str = "03";

/// The MESSAGEPAIR bit that marks an HMAC-SHA256 PMKID (baseline
/// `PMKID_SHA256_MESSAGE_PAIR_BIT`).
pub const PMKID_SHA256_MESSAGE_PAIR_BIT: u32 = 0x02;

/// A parsed Hashcat mode 22000 record (PMKID or EAPOL handshake).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hc22000Line {
    /// 1 (WPA*01), 2 (WPA*02), 3 (FT WPA*03) or 4 (FT WPA*04).
    pub kind: u8,
    /// Field 2: PMKID hex (01/03) or MIC (02/04).
    pub pmkid_or_mic: String,
    /// Field 3.
    pub mac_ap: String,
    /// Field 4.
    pub mac_sta: String,
    /// Field 5.
    pub essid: String,
    /// Field 6 (EAPOL only).
    pub anonce: String,
    /// Field 7 (EAPOL only).
    pub eapol: String,
    /// Field 8 (EAPOL; on a PMKID, bit 0x02 marks HMAC-SHA256).
    pub message_pair: String,
    /// Field 9 (FT only).
    pub mdid: String,
    /// Field 10 (FT only).
    pub r0khid: String,
    /// Field 11 (FT only).
    pub r1khid: String,
}

impl Hc22000Line {
    /// True for a PMKID line (``01`` or FT ``03``).
    pub fn is_pmkid(&self) -> bool {
        matches!(self.kind, 1 | 3)
    }

    /// The ESSID field as text, the way the parser makes `ap.ssid`.
    pub fn ssid(&self) -> String {
        ssid_text(&hex_to_bytes(&self.essid).unwrap_or_default())
    }

    /// `mac_ap` in colon form, `aa:bb:cc:dd:ee:ff`.
    pub fn bssid(&self) -> String {
        let bytes = hex_to_bytes(&self.mac_ap).unwrap_or_default();
        bytes.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(":")
    }

    /// Bits of the message-pair field as an integer.
    pub fn message_pair_bits(&self) -> u32 {
        u32::from_str_radix(&self.message_pair, 16).unwrap_or(0)
    }

    /// Bits 0-2 of an EAPOL line's message-pair field (0 = M1+M2); None for a PMKID.
    pub fn eapol_message_pair(&self) -> Option<u32> {
        if self.is_pmkid() { None } else { Some(self.message_pair_bits() & 0x07) }
    }

    /// `PMKID`, or the EAPOL messages the line pairs, e.g. `M2+M3`.
    pub fn pair_label(&self) -> String {
        if self.is_pmkid() {
            return "PMKID".to_string();
        }
        match self.eapol_message_pair() {
            Some(0) => "M1+M2",
            Some(1) => "M1+M4",
            Some(2) | Some(3) => "M2+M3",
            Some(4) | Some(5) => "M3+M4",
            _ => "M??",
        }
        .to_string()
    }

    /// A PMKID, or an EAPOL pair the AP answered (M3/M4): either holds the AP's
    /// password. An M1+M2 pair may hold a client's wrong password.
    pub fn authorized(&self) -> bool {
        self.is_pmkid() || self.eapol_message_pair() != Some(0)
    }
}

fn is_hex(value: &str, exact: Option<usize>, maximum: Option<usize>) -> bool {
    if value.len() % 2 != 0 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    if let Some(exact) = exact {
        if value.len() != exact {
            return false;
        }
    }
    maximum.is_none_or(|max| value.len() <= max)
}

/// Decode an even-length lowercase/uppercase hex string; None on odd length or
/// a non-hex digit.
pub fn hex_to_bytes(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let high = (bytes[index] as char).to_digit(16)?;
        let low = (bytes[index + 1] as char).to_digit(16)?;
        out.push((high * 16 + low) as u8);
        index += 2;
    }
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn mac_compact(value: &str) -> String {
    value.replace([':', '-'], "").to_lowercase()
}

/// Parse and validate one `WPA*01`-`WPA*04` line into an [`Hc22000Line`], or None.
pub fn parse_hc22000(line: &str) -> Option<Hc22000Line> {
    let parts: Vec<&str> = line.trim().split('*').collect();
    if !matches!(parts.len(), 9 | 12) || parts[0] != "WPA" {
        return None;
    }
    let kind: u8 = match parts[1] {
        "01" => 1,
        "02" => 2,
        "03" => 3,
        "04" => 4,
        _ => return None,
    };
    if (kind == 1 || kind == 2) != (parts.len() == 9) {
        return None;
    }
    if !(is_hex(parts[2], Some(32), None)
        && is_hex(parts[3], Some(12), None)
        && is_hex(parts[4], Some(12), None)
        && is_hex(parts[5], None, Some(64)))
    {
        return None;
    }
    if kind == 1 || kind == 3 {
        if !parts[6].is_empty()
            || !parts[7].is_empty()
            || (!parts[8].is_empty() && !is_hex(parts[8], Some(2), None))
        {
            return None;
        }
    } else if !(is_hex(parts[6], Some(64), None)
        && is_hex(parts[7], None, None)
        && is_hex(parts[8], Some(2), None))
    {
        return None;
    }
    if (kind == 3 || kind == 4)
        && !(is_hex(parts[9], Some(4), None)
            && (!parts[10].is_empty() && parts[10].len() <= 96 && is_hex(parts[10], None, None))
            && (!parts[11].is_empty() && parts[11].len() <= 96 && is_hex(parts[11], None, None)))
    {
        return None;
    }
    let is_ft = parts.len() == 12;
    Some(Hc22000Line {
        kind,
        pmkid_or_mic: parts[2].to_lowercase(),
        mac_ap: parts[3].to_lowercase(),
        mac_sta: parts[4].to_lowercase(),
        essid: parts[5].to_lowercase(),
        anonce: parts[6].to_lowercase(),
        eapol: parts[7].to_lowercase(),
        message_pair: parts[8].to_lowercase(),
        mdid: if is_ft { parts[9].to_lowercase() } else { String::new() },
        r0khid: if is_ft { parts[10].to_lowercase() } else { String::new() },
        r1khid: if is_ft { parts[11].to_lowercase() } else { String::new() },
    })
}

/// `(raw line stripped, parsed)` for each valid line of a `.hc22000` file; empty
/// when unreadable.
pub fn read_hc22000(path: &Path) -> Vec<(String, Hc22000Line)> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    text.split('\n')
        .filter_map(|raw| {
            let raw = raw.strip_suffix('\r').unwrap_or(raw);
            let parsed = parse_hc22000(raw)?;
            Some((raw.trim().to_string(), parsed))
        })
        .collect()
}

/// 16 hex digits identifying a hashline, ignoring case and surrounding whitespace.
pub fn hashline_id(line: &str) -> String {
    let normalized: String = line.trim().chars().map(|c| c.to_ascii_lowercase()).collect();
    let digest = crate::hash::sha256(&[normalized.as_bytes()]);
    digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>()[..16].to_string()
}

/// A `WPA*01*…` (or FT-PSK `WPA*03*…`) line for the PMKID, or None if not
/// available or not crackable.
pub fn pmkid_hashline(ssid_bytes: &[u8], hs: &Handshake) -> Option<String> {
    let pmkid = hs.pmkid.as_ref()?;
    if ssid_bytes.is_empty() || pmkid.len() != 16 {
        return None;
    }
    let akm = crackable_pmkid_akm(hs)?;
    let mut line = format!(
        "*{}*{}*{}*{}",
        hex_encode(pmkid),
        mac_compact(&hs.bssid.to_string()),
        mac_compact(&hs.client_mac.to_string()),
        hex_encode(ssid_bytes),
    );
    if akm == AKM_FT_PSK {
        let ft_frame = ft_identifiers_frame(hs)?;
        // hashcat uses a PMKID's MESSAGEPAIR only on WPA*01, so it stays empty here.
        line.push_str("***");
        line.push_str(&format!(
            "*{}*{}*{}",
            hex_encode(&ft_frame.mdid),
            hex_encode(&ft_frame.r0khid),
            hex_encode(&ft_frame.r1khid),
        ));
        return Some(format!("WPA*03{line}"));
    }
    let message_pair = if akm == AKM_PSK_SHA256 { PMKID_SHA256_MESSAGE_PAIR } else { "" };
    Some(format!("WPA*01{line}***{message_pair}"))
}

/// One `WPA*02*…` / `WPA*04*…` line per distinct *crackable* handshake instance.
/// Empty when the SSID is hidden or no instance is serialisable.
pub fn eapol_hashlines(ssid_bytes: &[u8], hs: &Handshake) -> Vec<String> {
    if ssid_bytes.is_empty() {
        return Vec::new();
    }
    crackable_pairs(hs).iter().map(|pair| hc22000_line(ssid_bytes, hs, pair)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HANDSHAKE: &str = "WPA*02*01010101010101010101010101010101*aabbccddeeff*112233445566*5465737431*1111111111111111111111111111111111111111111111111111111111111111**02";
    const PMKID: &str =
        "WPA*01*33333333333333333333333333333333*aabbccddeeff*112233445566*5465737431***";

    #[test]
    fn parse_accepts_and_normalizes_valid_lines() {
        let hs = parse_hc22000(HANDSHAKE).expect("handshake");
        assert_eq!(hs.kind, 2);
        assert!(!hs.is_pmkid());
        assert_eq!(hs.ssid(), "Test1");
        assert_eq!(hs.bssid(), "aa:bb:cc:dd:ee:ff");
        assert_eq!(hs.eapol_message_pair(), Some(2));
        assert!(hs.authorized());
        assert_eq!(hs.pair_label(), "M2+M3");

        let pm = parse_hc22000(PMKID).expect("pmkid");
        assert!(pm.is_pmkid());
        assert_eq!(pm.pair_label(), "PMKID");
        assert!(pm.authorized());
        assert_eq!(pm.eapol_message_pair(), None);

        // Case-insensitive fields are lowercased; surrounding whitespace is ignored.
        let upper = parse_hc22000(&format!("  {HANDSHAKE}  ")).expect("upper");
        assert_eq!(upper.pmkid_or_mic, hs.pmkid_or_mic);
    }

    #[test]
    fn parse_rejects_malformed_lines() {
        assert!(parse_hc22000("").is_none());
        assert!(
            parse_hc22000(&format!(
                "WPA*05*{}*aabbccddeeff*112233445566*5465737431***",
                "00".repeat(16)
            ))
            .is_none()
        );
        // Wrong field count for the kind.
        assert!(parse_hc22000("WPA*01*aabb*11*22*33***").is_none());
        // PMKID with a non-empty ANonce field.
        assert!(
            parse_hc22000(&format!(
                "WPA*01*{}*aabbccddeeff*112233445566*5465737431*{}***",
                "00".repeat(16),
                "11"
            ))
            .is_none()
        );
        // Odd-length hex.
        assert!(parse_hc22000("WPA*01*0*aabbccddeeff*112233445566*5465737431***").is_none());
        // FT line missing an identifier.
        assert!(
            parse_hc22000(&format!(
                "WPA*03*{}*aabbccddeeff*112233445566*5465737431***0000**",
                "00".repeat(16)
            ))
            .is_none()
        );
    }

    #[test]
    fn hashline_id_matches_sha256_prefix() {
        let id = hashline_id(&format!("  {} \n", HANDSHAKE.to_uppercase()));
        assert_eq!(id, hashline_id(HANDSHAKE));
        assert_eq!(id.len(), 16);
        assert_ne!(id, hashline_id(PMKID));
    }

    #[test]
    fn read_hc22000_returns_valid_lines_only() {
        let dir = std::env::temp_dir().join(format!("wifit3-hc-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("a.hc22000");
        std::fs::write(&path, format!("{HANDSHAKE}\nnot a hashline\n{PMKID}\n")).expect("write");
        let lines = read_hc22000(&path);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].0, HANDSHAKE);
        assert_eq!(lines[1].1.kind, 1);
        assert!(read_hc22000(Path::new("/nonexistent/file.hc22000")).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The hashline-binding halves of `tests/crack/test_wpa_handshake.py`: a
/// withheld AKM (reserved, vendor, mixed Enterprise) must yield no hashline, so
/// a banner can never claim a capture `eapol_hashlines`/`pmkid_hashline` then
/// silently refuses. The pure crackability assertions live beside the rules in
/// `wifit3-types`' `handshake_crack` tests.
#[cfg(test)]
mod withholding_tests {
    use super::*;
    use wifit3_types::models::handshake::{EapolHandshake, HandshakeMessage};
    use wifit3_types::newtypes::{Bssid, MacAddress};

    const ANONCE: [u8; 32] = [0xaa; 32];
    const SNONCE: [u8; 32] = [0x02; 32];

    fn frame(msg: u8, replay: u64, nonce: &[u8], mic: bool, akm: Option<u8>) -> HandshakeMessage {
        let mut payload = vec![0u8; 120];
        payload[5] = 0;
        payload[6] = 0;
        HandshakeMessage {
            raw: Vec::new(),
            msg_num: msg,
            replay_hex: format!("{replay:016x}"),
            nonce: nonce.to_vec(),
            mic: if mic { vec![0x11; 16] } else { vec![0u8; 16] },
            eapol_payload: payload,
            timestamp: 0.0,
            akm,
            akm_selection_rejected: false,
            mdid: Vec::new(),
            r0khid: Vec::new(),
            r1khid: Vec::new(),
        }
    }

    fn m1m2(offered: &[u8], client: Option<u8>) -> EapolHandshake {
        let mut handshake = EapolHandshake::with_beacon(
            Bssid::parse("aa:bb:cc:dd:ee:ff").expect("bssid"),
            MacAddress::parse("11:22:33:44:55:66").expect("mac"),
            b"B".to_vec(),
        );
        handshake.messages =
            vec![frame(1, 5, &ANONCE, false, None), frame(2, 5, &SNONCE, true, client)];
        handshake.akm_offered = offered.to_vec();
        handshake
    }

    fn hs_pmkid(
        offered: &[u8],
        m1_key_descriptor_version: Option<u8>,
        vendor: bool,
    ) -> EapolHandshake {
        let mut handshake = EapolHandshake::with_beacon(
            Bssid::parse("aa:bb:cc:dd:ee:ff").expect("bssid"),
            MacAddress::parse("11:22:33:44:55:66").expect("mac"),
            b"B".to_vec(),
        );
        handshake.pmkid = Some(vec![0x01; 16]);
        handshake.akm_offered = offered.to_vec();
        handshake.pmkid_key_descriptor_version = m1_key_descriptor_version;
        handshake.vendor_akm_offered = vendor;
        handshake
    }

    #[test]
    fn reserved_akm_emits_no_eapol_hashlines() {
        // test_reserved_akm_is_not_crackable_and_never_misnamed_sae /
        // test_reserved_akm_unknown_selection_offer_is_withheld (hc halves).
        assert!(eapol_hashlines(b"Net", &m1m2(&[42], Some(42))).is_empty());
        assert!(eapol_hashlines(b"Net", &m1m2(&[2, 42], None)).is_empty());
    }

    #[test]
    fn vendor_akm_pmkid_hashline_is_withheld() {
        // test_vendor_akm_pmkid_fallback_is_withheld (hc half).
        let cases: [&[u8]; 2] = [&[], &[2]];
        for offered in cases {
            let handshake = hs_pmkid(offered, Some(2), true);
            assert!(pmkid_hashline(b"Net", &handshake).is_none());
        }
    }

    #[test]
    fn mixed_enterprise_pmkid_hashline_is_withheld() {
        // test_pmkid_mixed_enterprise_psk_offer_withheld_without_selection (hc half).
        let handshake = hs_pmkid(&[1, 2], Some(2), false);
        assert!(pmkid_hashline(b"Net", &handshake).is_none());
    }
}
