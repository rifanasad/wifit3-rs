//! 802.11 protocol constants and frame-parser surface.
//!
//! Phase 1 freezes the constant tables that parsers and capture readers share.
//! Frame parsing and encoding are ported in the protocol phase; this crate has no
//! terminal, OS, USB or async-runtime dependency.

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

pub mod ap;
pub mod auth_assoc;
pub mod btm;
pub mod chan;
pub mod csa;
pub mod deauth;
pub mod eap;
pub mod eapol;
pub mod elements;
pub mod error;
pub mod ie;
pub mod mac;
pub mod packet;
pub mod parser;
pub mod probe;
pub mod rsn;
pub mod sae;
pub mod wep;
pub mod wpa;
pub mod wpa_psk;
pub mod wsc;

/// libpcap DLT/LINKTYPE values handled by the baseline capture reader.
pub const LINKTYPE_IEEE802_11: u32 = 105;
pub const LINKTYPE_PRISM_HEADER: u32 = 119;
pub const LINKTYPE_IEEE802_11_RADIOTAP: u32 = 127;

/// AVS capture-header cookies recognised by the baseline reader.
pub const AVS_COOKIE_HEADER_64: u32 = 0x8021_1001;
pub const AVS_COOKIE_HEADER_80: u32 = 0x8021_1002;
pub const PRISM_HEADER_LEN: usize = 144;
pub const AVS_HEADER_64_LEN: usize = 64;
pub const AVS_HEADER_80_LEN: usize = 80;

/// Radiotap "Flags" field bits used for FCS handling.
pub const RADIOTAP_FLAG_FCS_PRESENT: u8 = 0x10;
pub const RADIOTAP_FLAG_BAD_FCS: u8 = 0x40;

/// Prism msgcodes recognised as valid Prism headers.
pub const PRISM_MSGCODE_HOST_TIME: u32 = 0x41;
pub const PRISM_MSGCODE_MAC_TIME: u32 = 0x44;

/// True when `linktype` is one of the link types the capture reader understands.
pub const fn is_supported_linktype(linktype: u32) -> bool {
    matches!(linktype, LINKTYPE_IEEE802_11 | LINKTYPE_PRISM_HEADER | LINKTYPE_IEEE802_11_RADIOTAP)
}

pub fn self_check() -> Result<(), String> {
    if !is_supported_linktype(LINKTYPE_IEEE802_11)
        || !is_supported_linktype(LINKTYPE_PRISM_HEADER)
        || !is_supported_linktype(LINKTYPE_IEEE802_11_RADIOTAP)
        || is_supported_linktype(0)
    {
        return Err("802.11 linktype table failed its self-check".to_string());
    }
    if AVS_COOKIE_HEADER_64 == AVS_COOKIE_HEADER_80
        || RADIOTAP_FLAG_FCS_PRESENT & RADIOTAP_FLAG_BAD_FCS != 0
    {
        return Err("protocol constants failed their self-check".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linktype_constants_match_baseline() {
        assert_eq!(LINKTYPE_IEEE802_11, 105);
        assert_eq!(LINKTYPE_PRISM_HEADER, 119);
        assert_eq!(LINKTYPE_IEEE802_11_RADIOTAP, 127);
        assert!(is_supported_linktype(105));
        assert!(is_supported_linktype(119));
        assert!(is_supported_linktype(127));
        assert!(!is_supported_linktype(1));
    }

    #[test]
    fn radiotap_fcs_bits_match_baseline() {
        assert_eq!(RADIOTAP_FLAG_FCS_PRESENT, 0x10);
        assert_eq!(RADIOTAP_FLAG_BAD_FCS, 0x40);
        assert_eq!(PRISM_HEADER_LEN, 144);
        assert_eq!(AVS_COOKIE_HEADER_64, 0x80211001);
        assert_eq!(AVS_COOKIE_HEADER_80, 0x80211002);
    }
}
