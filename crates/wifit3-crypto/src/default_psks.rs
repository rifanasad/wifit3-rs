//! Default WPA passphrases that routers derive from their SSID and/or BSSID
//! (baseline `crack/default_psks.py`).
//!
//! Each algorithm is `(ssid, bssid) -> Vec<String>`, with `bssid` lowercase and
//! colon-separated. Output that isn't a WPA passphrase (WEP keys, under 8 or
//! over 63 characters, raw 64-hex PMKs) is dropped by [`default_psks`].

/// The passphrase algorithms, in baseline `ALGORITHMS` order.
const ALGORITHMS: [fn(&str, &str) -> Vec<String>; 1] = [bssid_as_psk];

/// The BSSID without colons, then its last 10 and last 8 hex digits, each
/// upper and lower case.
pub fn bssid_as_psk(_ssid: &str, bssid: &str) -> Vec<String> {
    let digits: Vec<char> = bssid.chars().filter(|&character| character != ':').collect();
    let tail = |count: usize| -> String {
        let start = digits.len().saturating_sub(count);
        digits[start..].iter().collect()
    };
    let mut out = Vec::new();
    for candidate in [tail(usize::MAX), tail(10), tail(8)] {
        out.push(candidate.to_uppercase());
        out.push(candidate.to_lowercase());
    }
    out
}

/// Every algorithm's valid WPA passphrases for this AP, deduped.
pub fn default_psks(ssid: &str, bssid: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    for algorithm in ALGORITHMS {
        candidates.extend(algorithm(ssid, bssid));
    }
    let mut out = Vec::new();
    for psk in candidates {
        if is_valid_psk(&psk) && !out.contains(&psk) {
            out.push(psk);
        }
    }
    out
}

/// 8..63 bytes, as the passphrase reaches `derive_pmk`. The canonical
/// `wifit3_protocol::wpa::is_valid_psk` lives in a crate this crate cannot
/// depend on; generated candidates are plain hex text, so the local `$HEX[...]`
/// branch of that function is unreachable here and the length check is
/// equivalent.
fn is_valid_psk(psk: &str) -> bool {
    (8..=63).contains(&psk.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bssid_as_psk_is_the_bssid_then_its_last_10_and_8_hex_digits_in_both_cases() {
        assert_eq!(
            bssid_as_psk("HomeNet", "02:ab:cd:ef:00:01"),
            vec![
                "02ABCDEF0001",
                "02abcdef0001",
                "ABCDEF0001",
                "abcdef0001",
                "CDEF0001",
                "cdef0001"
            ]
        );
    }

    #[test]
    fn default_psks_dedupes_a_bssid_with_no_letters() {
        assert_eq!(
            default_psks("HomeNet", "02:00:00:00:00:01"),
            vec!["020000000001", "0000000001", "00000001"]
        );
    }

    #[test]
    fn default_psks_drops_what_is_not_a_wpa_passphrase() {
        // The baseline monkeypatches ALGORITHMS with ["short", "longenough"];
        // the generated algorithm only yields 8+ char hex, so the validity
        // filter is asserted directly here.
        assert!(!is_valid_psk("short"));
        assert!(is_valid_psk("longenough"));
        assert!(!is_valid_psk(&"a".repeat(64)));
        assert!(is_valid_psk(&"a".repeat(63)));
    }
}
