//! WPS PIN keyspace: the two-halves search with checksum
//! (`campaigns/wps/pins.py`).
//!
//! An 8-digit WPS PIN is P1 (first 4 digits) + P2 (last 4 = 3 free digits + a
//! checksum over the first 7). The AP judges each half separately, letting us
//! recover them independently: 10^4 first-half guesses, then 10^3 second-half
//! guesses (the 8th digit is derived), ~11,000 worst case instead of 10^8.

use wifit3_crypto::pin_checksum;

/// Tried before the brute sweep: the canonical/default PINs that hit a
/// surprising number of consumer routers (full 8-digit, checksum-valid unless
/// a vendor firmware accepts the literal anyway).
pub const COMMON_PINS: &[&str] = &[
    "12345670", // the WSC spec example / many demos
    "00000000", "12345678", // not checksum-valid but some firmwares accept it literally
    "11111111", "20172527", // D-Link family
    "28296607", // Belkin family
    "88888888", "10000005",
];

/// Assemble an 8-digit PIN from a 4-digit first half + 3 free digits,
/// appending the computed checksum as the 8th digit.
pub fn full_pin(first4: &str, middle3: &str) -> String {
    let seven = format!("{first4}{middle3}");
    let value: u32 = seven.parse().expect("full_pin halves must be digits");
    format!("{seven}{}", pin_checksum(value))
}

/// Assemble an 8-digit PIN from two 4-digit halves without forcing a checksum
/// on the 8th digit (offline sweeps of second halves whose checksum may be
/// wrong).
pub fn join_halves(first4: &str, second4: &str) -> String {
    format!("{first4}{second4}")
}

/// `"01030365"` -> `("0103", "0365")`.
pub fn split_pin(pin: &str) -> (String, String) {
    (pin.chars().take(4).collect(), pin.chars().skip(4).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifit3_crypto::pin_is_valid;

    #[test]
    fn full_pin_checksum_valid() {
        let pin = full_pin("0103", "036");
        assert_eq!(pin.len(), 8);
        assert!(pin.starts_with("0103036"));
        assert!(pin_is_valid(&pin));
    }

    #[test]
    fn split_pin_halves() {
        assert_eq!(split_pin("01030365"), ("0103".to_string(), "0365".to_string()));
    }

    #[test]
    fn common_pins_present() {
        assert!(COMMON_PINS.contains(&"12345670"));
        assert_eq!(COMMON_PINS.len(), 8);
        assert_eq!(join_halves("0103", "0365"), "01030365");
    }
}
