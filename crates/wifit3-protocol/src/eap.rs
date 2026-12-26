//! EAP codes, method names and passive lookup (`dot11.eap`, RFC 3748).

pub const EAP_REQUEST: u8 = 1;
pub const EAP_RESPONSE: u8 = 2;
pub const EAP_SUCCESS: u8 = 3;
pub const EAP_FAILURE: u8 = 4;

/// Expanded type: WSC rides it and stays on the EapolPacket path.
pub const EAP_TYPE_EXPANDED: u8 = 0xfe;

const METHOD_NAMES: &[(u8, &str)] = &[
    (1, "Identity"),
    (2, "Notification"),
    (3, "Nak"),
    (4, "MD5-Challenge"),
    (5, "OTP"),
    (6, "GTC"),
    (13, "EAP-TLS"),
    (17, "LEAP"),
    (18, "EAP-SIM"),
    (21, "EAP-TTLS"),
    (23, "EAP-AKA"),
    (25, "PEAP"),
    (26, "MSCHAPv2"),
    (43, "EAP-FAST"),
    (50, "EAP-AKA'"),
    (254, "Expanded"),
    (255, "Experimental"),
];

/// Human-readable EAP method for a Type byte, or `None` when absent or unassigned.
pub fn method_name(eap_type: Option<u8>) -> Option<&'static str> {
    let eap_type = eap_type?;
    METHOD_NAMES.iter().find(|(id, _)| *id == eap_type).map(|(_, name)| *name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_names_match_baseline_table() {
        assert_eq!(method_name(None), None);
        assert_eq!(method_name(Some(0)), None);
        assert_eq!(method_name(Some(1)), Some("Identity"));
        assert_eq!(method_name(Some(26)), Some("MSCHAPv2"));
        assert_eq!(method_name(Some(50)), Some("EAP-AKA'"));
        assert_eq!(method_name(Some(254)), Some("Expanded"));
    }
}
