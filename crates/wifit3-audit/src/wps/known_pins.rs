//! Backwards-compatibility wrapper for `wps_algos::pins_for`
//! (`campaigns/wps/known_pins.py`).

use crate::wps::wps_algos;

/// Ranked candidate PINs for a BSSID.
pub fn known_pins_for(bssid: &str) -> Vec<String> {
    wps_algos::pins_for_str(bssid, None, None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_pins_for_generates_valid_candidates() {
        let a = known_pins_for("00:11:22:33:44:55");
        let b = known_pins_for("001122334455");
        assert!(!a.is_empty());
        assert_eq!(a, b);
        assert!(a.iter().all(|pin| pin.len() == 8 && pin.bytes().all(|b| b.is_ascii_digit())));
        let mut deduped = a.clone();
        deduped.sort();
        deduped.dedup();
        assert_eq!(deduped.len(), a.len(), "candidates must be deduplicated");
        assert!(known_pins_for("00:11:22").is_empty());
    }
}
