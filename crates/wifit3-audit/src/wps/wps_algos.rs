//! Prioritized WPS default-PIN engine (`campaigns/wps/wps_algos.py`).
//!
//! Ranks candidate PINs from six tiers: exact model, exact OUI, an OUI-specific
//! generator, SSID patterns, vendor-specific generators/fallbacks and the two
//! broad chipset generators (ComputePIN and Airocon) — deduplicated in tier
//! order. The baseline's regex rules are matched with hand-written boundary and
//! prefix/suffix helpers instead of a regex dependency.

use std::collections::HashSet;

use wifit3_crypto::{pin_checksum, wps_pindb};
use wifit3_fingerprint::lookup_oui;

type Generator = fn(&[u8; 6]) -> Vec<String>;

fn finalize(raw: u32) -> String {
    let seven = raw % 10_000_000;
    format!("{seven:07}{}", pin_checksum(seven))
}

fn nic(bssid: &[u8; 6]) -> u32 {
    u32::from_be_bytes([0, bssid[3], bssid[4], bssid[5]])
}

// --- ComputePIN (Broadcom / Atheros / Ralink reference firmwares) -------------
// Citation: Stefan Viehböck (2011), "Brute forcing Wi-Fi Protected Setup".
// Implementation: Zhao Chunsheng (ComputePIN).

pub fn pin24(bssid: &[u8; 6]) -> Vec<String> {
    vec![finalize(nic(bssid))]
}

pub fn pin_computepin_28(bssid: &[u8; 6]) -> Vec<String> {
    let raw = u32::from_be_bytes([bssid[2], bssid[3], bssid[4], bssid[5]]) & 0x0FFF_FFFF;
    vec![finalize(raw)]
}

pub fn pin_computepin_32(bssid: &[u8; 6]) -> Vec<String> {
    let raw = u32::from_be_bytes([bssid[2], bssid[3], bssid[4], bssid[5]]);
    vec![finalize(raw)]
}

// --- Airocon / Realtek (RTL8186 / RTL8196 family) ----------------------------
// Citation: 3WiFi (stascorp.com/wpspin).

pub fn pin_airocon(bssid: &[u8; 6]) -> Vec<String> {
    let digit = |x: u8, y: u8| (u32::from(x) + u32::from(y)) % 10;
    let raw = digit(bssid[0], bssid[1])
        + digit(bssid[5], bssid[0]) * 10
        + digit(bssid[4], bssid[5]) * 100
        + digit(bssid[3], bssid[4]) * 1_000
        + digit(bssid[2], bssid[3]) * 10_000
        + digit(bssid[1], bssid[2]) * 100_000
        + digit(bssid[0], bssid[1]) * 1_000_000;
    vec![finalize(raw)]
}

// --- D-Link (DIR-615, DIR-645, etc.) -----------------------------------------
// Citation: Craig Heffner / devttys0 (2014), "From China, with Love".

fn dlink_raw(nic: u32) -> u32 {
    let mut pin = nic ^ 0x55AA55;
    let low = pin & 0x0F;
    pin ^= (low << 4) + (low << 8) + (low << 12) + (low << 16) + (low << 20);
    pin %= 10_000_000;
    if pin < 1_000_000 {
        pin += (pin % 9) * 1_000_000 + 1_000_000;
    }
    pin
}

pub fn pin_dlink(bssid: &[u8; 6]) -> Vec<String> {
    vec![finalize(dlink_raw(nic(bssid)))]
}

pub fn pin_dlink1(bssid: &[u8; 6]) -> Vec<String> {
    let shifted = (nic(bssid) + 1) & 0x00FF_FFFF;
    vec![finalize(dlink_raw(shifted))]
}

// --- ASUS (RT series routers) ------------------------------------------------
// Citation: 3WiFi (stascorp.com/wpspin).

pub fn pin_asus(bssid: &[u8; 6]) -> Vec<String> {
    let total: u32 = bssid[1..].iter().map(|byte| u32::from(*byte)).sum();
    let mut digits = String::with_capacity(7);
    for index in 0..7u32 {
        let divisor = 10 - (index + total) % 7;
        let value = (u32::from(bssid[(index as usize) % 6]) + u32::from(bssid[5])) % divisor;
        let digit = u8::try_from(value).expect("digit below ten");
        digits.push(char::from(b'0' + digit));
    }
    let raw: u32 = digits.parse().expect("seven decimal digits");
    vec![finalize(raw)]
}

// --- Inverted NIC ------------------------------------------------------------
// Citation: 3WiFi (stascorp.com/wpspin).

pub fn pin_invnic(bssid: &[u8; 6]) -> Vec<String> {
    vec![finalize(nic(bssid) ^ 0x00FF_FFFF)]
}

// --- Trendnet (TEW series) ---------------------------------------------------
// Citation: 3WiFi (stascorp.com/wpspin).

pub fn pin_trendnet(bssid: &[u8; 6]) -> Vec<String> {
    let raw = u32::from(bssid[3]) * 10_000 + u32::from(bssid[4]) * 100 + u32::from(bssid[5]);
    vec![finalize(raw)]
}

fn dispatch(name: &str) -> Option<Generator> {
    match name {
        "zhao" => Some(pin24),
        "computepin_28" => Some(pin_computepin_28),
        "computepin_32" => Some(pin_computepin_32),
        "dlink" => Some(pin_dlink),
        "dlink1" => Some(pin_dlink1),
        "asus" => Some(pin_asus),
        "airocon" => Some(pin_airocon),
        "trendnet" => Some(pin_trendnet),
        "invnic" => Some(pin_invnic),
        _ => None,
    }
}

// --- SSID pattern rules (baseline `SSID_PATTERN_PINS`) -----------------------

fn all_hex(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn prefixed_hex(ssid_lower: &str, prefix: &str, min_suffix: usize, max_suffix: usize) -> bool {
    match ssid_lower.strip_prefix(prefix) {
        Some(suffix) => (min_suffix..=max_suffix).contains(&suffix.len()) && all_hex(suffix),
        None => false,
    }
}

fn append_ssid_pins(ssid: &str, out: &mut Vec<String>) {
    // Python's `$` also matches just before a single trailing newline.
    let ssid = ssid.strip_suffix('\n').unwrap_or(ssid);
    let lower = ssid.to_lowercase();
    if let Some(suffix) = ssid.strip_prefix("WLAN_") {
        if suffix.len() == 4 && all_hex(suffix) {
            out.extend(["12345670", "11866428", "18836486", "88478760"].map(str::to_string));
            return;
        }
    }
    if prefixed_hex(&lower, "jazztel_", 2, 4) {
        out.extend(["20329761", "12345670"].map(str::to_string));
    } else if prefixed_hex(&lower, "movistar_", 4, 4) {
        out.extend(["12345670", "71537573"].map(str::to_string));
    } else if prefixed_hex(&lower, "dlink_", 4, 4) {
        out.extend(["20172527", "21464065"].map(str::to_string));
    } else if prefixed_hex(&lower, "vodafone", 4, 4) {
        out.extend(["71537573", "12345670"].map(str::to_string));
    } else if prefixed_hex(&lower, "orange-", 4, 4) {
        out.extend(["12345670"].map(str::to_string));
    }
}

// --- Vendor fallback rules (baseline `VENDOR_FALLBACK_PINS`) -----------------

struct BoundaryPattern {
    text: &'static str,
    leading_boundary: bool,
    trailing_boundary: bool,
}

const fn word(text: &'static str) -> BoundaryPattern {
    BoundaryPattern { text, leading_boundary: true, trailing_boundary: true }
}

struct VendorFallback {
    patterns: &'static [BoundaryPattern],
    pins: &'static [&'static str],
}

const VENDOR_FALLBACK_PINS: &[VendorFallback] = &[
    VendorFallback {
        patterns: &[word("comtrend")],
        pins: &["18811728", "20172527", "18836486", "49385052", "12715657"],
    },
    VendorFallback {
        patterns: &[word("adb")],
        pins: &["16538061", "88202907", "13409708", "47148826", "77828491"],
    },
    VendorFallback {
        patterns: &[word("netgear")],
        pins: &["12345670", "37380342", "42375852", "30022645", "49945386"],
    },
    VendorFallback {
        patterns: &[word("dlink"), word("d-link")],
        pins: &["46264848", "20172527", "21464065", "68175542", "76229909"],
    },
    VendorFallback {
        patterns: &[
            BoundaryPattern { text: "belkin", leading_boundary: true, trailing_boundary: false },
            BoundaryPattern { text: "arcadyan", leading_boundary: false, trailing_boundary: true },
        ],
        pins: &["12885381", "25751118", "14989346", "53704825", "40770765"],
    },
    VendorFallback {
        patterns: &[word("tp-link"), word("tplink")],
        pins: &["12345678", "61116597", "11997870", "41236079", "54080812"],
    },
    VendorFallback {
        patterns: &[word("huawei")],
        pins: &["12345670", "25905892", "12345678", "85275560", "24684323"],
    },
    VendorFallback {
        patterns: &[word("askey")],
        pins: &["12345670", "20859978", "51327330", "23659391"],
    },
    VendorFallback {
        patterns: &[word("zyxel")],
        pins: &["11866428", "38163289", "15843128", "66202240"],
    },
    VendorFallback {
        patterns: &[
            BoundaryPattern { text: "linksys", leading_boundary: true, trailing_boundary: false },
            BoundaryPattern { text: "cisco", leading_boundary: false, trailing_boundary: true },
        ],
        pins: &["70066647", "66026402", "04387411", "13317249"],
    },
    VendorFallback {
        patterns: &[
            BoundaryPattern { text: "thomson", leading_boundary: true, trailing_boundary: false },
            BoundaryPattern {
                text: "technicolor",
                leading_boundary: false,
                trailing_boundary: true,
            },
        ],
        pins: &["67958146", "59762454", "74673841", "83712630"],
    },
    VendorFallback { patterns: &[word("edimax")], pins: &["35611530", "58227046", "85521162"] },
    VendorFallback { patterns: &[word("upvel")], pins: &["20854836", "43977680", "05294176"] },
    VendorFallback { patterns: &[word("tenda")], pins: &["40881768", "28818885", "01756401"] },
];

fn is_word_char(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

fn matches_boundary_pattern(haystack_lower: &str, pattern: &BoundaryPattern) -> bool {
    for (index, _) in haystack_lower.match_indices(pattern.text) {
        let before_ok = !pattern.leading_boundary
            || match haystack_lower[..index].chars().next_back() {
                Some(character) => !is_word_char(character),
                None => true,
            };
        if !before_ok {
            continue;
        }
        let end = index + pattern.text.len();
        let after_ok = !pattern.trailing_boundary
            || match haystack_lower[end..].chars().next() {
                Some(character) => !is_word_char(character),
                None => true,
            };
        if after_ok {
            return true;
        }
    }
    false
}

fn dedup_preserve_order(candidates: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    candidates.into_iter().filter(|pin| seen.insert(pin.clone())).collect()
}

/// Ranked, deduplicated candidate WPS PINs for a target context.
pub fn pins_for(
    bssid: &[u8; 6],
    ssid: Option<&str>,
    vendor: Option<&str>,
    model: Option<&str>,
) -> Vec<String> {
    let db = wps_pindb();
    let oui = format!("{:02X}{:02X}{:02X}", bssid[0], bssid[1], bssid[2]);
    let mut out: Vec<String> = Vec::new();

    // Tier 1: Make / Model exact match
    if let Some(model) = model.filter(|value| !value.is_empty()) {
        if let Some(pins) = db.model_pins(model) {
            out.extend(pins.iter().cloned());
        }
    }

    // Tier 2: OUI exact match (airgeddon + Default-WPS-PINs)
    if let Some(pins) = db.oui_pins(&oui) {
        out.extend(pins.iter().cloned());
    }

    // Tier 3: OUI-specific algorithm
    if let Some(algos) = db.oui_algos(&oui) {
        for algorithm in algos {
            if let Some(generator) = dispatch(algorithm) {
                out.extend(generator(bssid));
            }
        }
    }

    // Tier 4: SSID pattern match
    if let Some(ssid) = ssid.filter(|value| !value.is_empty()) {
        append_ssid_pins(ssid, &mut out);
    }

    // Tier 5: Vendor-specific algorithm & fallbacks
    let resolved_vendor = vendor
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| lookup_oui(&oui).map(str::to_owned))
        .unwrap_or_default();
    let low_vendor = resolved_vendor.to_lowercase();
    if low_vendor.contains("dlink") || low_vendor.contains("d-link") {
        out.extend(pin_dlink(bssid));
        out.extend(pin_dlink1(bssid));
    } else if low_vendor.contains("asus") {
        out.extend(pin_asus(bssid));
    }
    for fallback in VENDOR_FALLBACK_PINS {
        if fallback.patterns.iter().any(|pattern| matches_boundary_pattern(&low_vendor, pattern)) {
            out.extend(fallback.pins.iter().map(|pin| (*pin).to_string()));
        }
    }

    // Tier 6: Broad chipset algorithms
    out.extend(pin24(bssid));
    out.extend(pin_airocon(bssid));

    dedup_preserve_order(out)
}

/// String-BSSID entry point: keeps the first 12 hex characters (case-insensitive)
/// and rejects anything shorter, mirroring `pins_for("aa:bb:..")`.
pub fn pins_for_str(
    bssid: &str,
    ssid: Option<&str>,
    vendor: Option<&str>,
    model: Option<&str>,
) -> Vec<String> {
    let hex: String =
        bssid.chars().filter(|character| character.is_ascii_hexdigit()).take(12).collect();
    if hex.len() < 12 {
        return Vec::new();
    }
    let mut bytes = [0u8; 6];
    for (index, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).expect("hex digits");
    }
    pins_for(&bytes, ssid, vendor, model)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifit3_crypto::pin_is_valid;

    const MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn hex_mac(text: &str) -> [u8; 6] {
        let mut bytes = [0u8; 6];
        let digits: Vec<u8> = text.bytes().collect();
        for (index, slot) in bytes.iter_mut().enumerate() {
            let pair = std::str::from_utf8(&digits[index * 2..index * 2 + 2]).expect("utf8");
            *slot = u8::from_str_radix(pair, 16).expect("hex");
        }
        bytes
    }

    #[test]
    fn generator_vectors() {
        assert_eq!(pin24(&MAC), ["33598291"]);
        assert_eq!(pin_airocon(&MAC), ["71593579"]);
        assert_eq!(pin_dlink(&MAC), ["67456000"]);
        assert_eq!(pin_dlink1(&MAC), ["56271874"]);
        assert_eq!(pin_asus(&MAC), ["10403853"]);
        assert_eq!(pin_computepin_28(&MAC), ["69142611"]);
        assert_eq!(pin_computepin_32(&MAC), ["37851736"]);
        assert_eq!(pin_invnic(&MAC), ["34173862"]);
        assert_eq!(pin_trendnet(&MAC), ["05168859"]);
    }

    #[test]
    fn every_generator_pin_is_checksum_valid() {
        let macs = [
            MAC,
            hex_mac("ffffff000000"),
            hex_mac("fedcba987654"),
            hex_mac("000000000000"),
            hex_mac("ffffffffffff"),
        ];
        let generators: [Generator; 9] = [
            pin24,
            pin_airocon,
            pin_dlink,
            pin_dlink1,
            pin_asus,
            pin_computepin_28,
            pin_computepin_32,
            pin_invnic,
            pin_trendnet,
        ];
        for bssid in &macs {
            for generator in generators {
                for pin in generator(bssid) {
                    assert_eq!(pin.len(), 8);
                    assert!(pin.bytes().all(|byte| byte.is_ascii_digit()));
                    assert!(pin_is_valid(&pin), "invalid checksum {pin}");
                }
            }
        }
    }

    #[test]
    fn pins_for_produces_valid_8digit_candidates() {
        let macs = [
            MAC,
            hex_mac("ffffff000000"),
            hex_mac("fedcba987654"),
            hex_mac("000000000000"),
            hex_mac("ffffffffffff"),
        ];
        for bssid in &macs {
            let candidates = pins_for(bssid, None, None, None);
            assert!(!candidates.is_empty(), "pins_for must always produce candidates");
            for pin in &candidates {
                assert_eq!(pin.len(), 8);
                assert!(pin.bytes().all(|byte| byte.is_ascii_digit()));
            }
            let unique: HashSet<&String> = candidates.iter().collect();
            assert_eq!(unique.len(), candidates.len(), "candidates must be deduplicated");
        }
    }

    #[test]
    fn gate_not_flood_unknown_oui() {
        let unknown = hex_mac("fedcba987654");
        let got = pins_for(&unknown, None, None, None);
        let mut broad = pin24(&unknown);
        broad.extend(pin_airocon(&unknown));
        let broad = dedup_preserve_order(broad);
        assert_eq!(got, broad);
    }

    #[test]
    fn model_pins_prioritized_first() {
        let got = pins_for(&MAC, None, None, Some("DIR-615"));
        assert_eq!(got[0], "12345670");
        assert_eq!(got[1], "68175542");
    }

    #[test]
    fn oui_exact_match_seeds_known_pins() {
        let bssid = hex_mac("000138010203");
        let got = pins_for(&bssid, None, None, None);
        assert!(got.iter().any(|pin| pin == "35606543"));
        let known = got.iter().position(|pin| pin == "35606543").expect("factory pin");
        let generated = got.iter().position(|pin| pin == &pin24(&bssid)[0]).expect("pin24");
        assert!(known < generated);
    }

    #[test]
    fn dlink_vendor_gates_dlink_generators() {
        let got = pins_for(&MAC, None, Some("D-Link"), None);
        let dlink = &pin_dlink(&MAC)[0];
        let dlink1 = &pin_dlink1(&MAC)[0];
        assert!(got.contains(dlink));
        assert!(got.contains(dlink1));
        let broad = &pin24(&MAC)[0];
        assert!(got.iter().position(|pin| pin == dlink) < got.iter().position(|pin| pin == broad));
    }

    #[test]
    fn asus_vendor_gates_asus_generator() {
        let got = pins_for(&MAC, None, Some("ASUSTek"), None);
        let asus = &pin_asus(&MAC)[0];
        let broad = &pin24(&MAC)[0];
        assert!(got.contains(asus));
        assert!(got.iter().position(|pin| pin == asus) < got.iter().position(|pin| pin == broad));
    }

    #[test]
    fn ssid_pattern_matches_wlan_prefix() {
        let got = pins_for(&MAC, Some("WLAN_1234"), None, None);
        assert!(got.iter().any(|pin| pin == "12345670"));
        assert!(got.iter().any(|pin| pin == "11866428"));
        // The WLAN_ pattern is case-sensitive: a lowercase prefix falls back to the broad set.
        let lower = pins_for(&MAC, Some("wlan_1234"), None, None);
        assert_eq!(lower, pins_for(&MAC, None, None, None));
        let jazz = pins_for(&MAC, Some("JAZZTEL_ab"), None, None);
        assert!(jazz.iter().any(|pin| pin == "20329761"));
        let dlink = pins_for(&MAC, Some("dlink_1234"), None, None);
        assert!(dlink.iter().any(|pin| pin == "21464065"));
        let orange = pins_for(&MAC, Some("Orange-ABCD"), None, None);
        assert!(orange.iter().any(|pin| pin == "12345670"));
    }

    #[test]
    fn string_bssid_normalized() {
        let expected = pins_for(&MAC, None, None, None);
        assert_eq!(pins_for_str("00:11:22:33:44:55", None, None, None), expected);
        assert_eq!(pins_for_str("001122334455", None, None, None), expected);
        assert!(pins_for_str("invalid", None, None, None).is_empty());
    }

    #[test]
    fn historical_vendor_statics_preserved() {
        let thomson = pins_for(&MAC, None, Some("Thomson Telecom"), None);
        assert!(thomson.iter().any(|pin| pin == "67958146"));

        let edimax = pins_for(&MAC, None, Some("Edimax Technology"), None);
        assert!(edimax.iter().any(|pin| pin == "35611530"));

        let upvel = pins_for(&MAC, None, Some("Upvel"), None);
        for pin in ["20854836", "43977680", "05294176"] {
            assert!(upvel.iter().any(|candidate| candidate == pin));
        }

        let dlink = pins_for(&MAC, None, Some("D-Link"), None);
        assert!(dlink.iter().any(|pin| pin == "68175542"));
    }

    #[test]
    fn raw_non_checksum_factory_pins_preserved() {
        let pins = pins_for(&MAC, None, None, None);
        assert!(pins.iter().any(|pin| pin == "12345678"));
        assert!(!pin_is_valid("12345678"));
    }

    #[test]
    fn vendor_boundaries_match_regex_semantics() {
        assert!(matches_boundary_pattern("d-link", &word("d-link")));
        assert!(!matches_boundary_pattern(
            "mybelkinrouter",
            &BoundaryPattern { text: "belkin", leading_boundary: true, trailing_boundary: false }
        ));
        assert!(matches_boundary_pattern(
            "belkin corp",
            &BoundaryPattern { text: "belkin", leading_boundary: true, trailing_boundary: false }
        ));
        assert!(!matches_boundary_pattern(
            "arcadyanx",
            &BoundaryPattern { text: "arcadyan", leading_boundary: false, trailing_boundary: true }
        ));
        assert!(matches_boundary_pattern(
            "xarcadyan",
            &BoundaryPattern { text: "arcadyan", leading_boundary: false, trailing_boundary: true }
        ));
        // Unknown/empty vendor falls back to the OUI-resolved vendor (Cimsys for 001122).
        let inferred = pins_for(&MAC, None, Some(""), None);
        let explicit = pins_for(&MAC, None, Some("Cimsys"), None);
        assert_eq!(inferred, explicit);
    }
}
