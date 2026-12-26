//! Shared identifiers, typed errors and embedded-asset metadata for the wifit3 workspace.

pub mod dot11;
pub mod embedded;
pub mod error;
mod gbk_table;
pub mod ids;
pub mod models;
pub mod newtypes;
pub mod text;
mod unicode_table;

pub use dot11::*;
pub use embedded::EmbeddedAsset;
pub use error::{Result, Wifit3Error};
pub use ids::{MacAddr, Ssid, UsbId};
pub use models::*;
pub use newtypes::{
    Bssid, CaptureId, Channel, FrequencyMhz, MacAddress, SsidBytes, Timestamp, UsbPid, UsbVid,
};
pub use text::{
    bssid_to_colon, bssid_to_dashed, displayable_ssid, safe_ssid, ssid_text,
};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_ssid_matches_baseline_rules() {
        assert_eq!(safe_ssid(Some("My WiFi!")), "My_WiFi_");
        assert_eq!(safe_ssid(None), "hidden");
        assert_eq!(safe_ssid(Some("")), "hidden");
        assert_eq!(safe_ssid(Some("caf\u{e9} net")), "caf__net");
        let long = "a".repeat(80);
        assert_eq!(safe_ssid(Some(&long)), "a".repeat(32));
    }

    #[test]
    fn bssid_helpers_match_baseline_rules() {
        assert_eq!(bssid_to_dashed("AA:BB:CC:DD:EE:FF"), "aa-bb-cc-dd-ee-ff");
        assert_eq!(bssid_to_colon("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff");
    }

    #[test]
    fn mac_addr_parses_common_forms() {
        let a = MacAddr::parse("AA:BB:CC:DD:EE:FF").expect("colon form");
        let b = MacAddr::parse("aa-bb-cc-dd-ee-ff").expect("dash form");
        let c = MacAddr::parse("aabbccddeeff").expect("plain form");
        assert_eq!(a, b);
        assert_eq!(b, c);
        assert_eq!(a.to_string(), "aa:bb:cc:dd:ee:ff");
        assert!(!a.is_multicast());
        assert!(MacAddr::parse("01:00:5e:00:00:01").expect("multicast").is_multicast());
        assert!(!MacAddr::parse("02:00:00:00:00:01").expect("unicast").is_multicast());
        assert!(MacAddr::new([0xff; 6]).is_broadcast());
        assert!(MacAddr::parse("zz:bb:cc:dd:ee:ff").is_err());
        assert!(MacAddr::parse("aa:bb").is_err());
    }

    #[test]
    fn usb_id_hex_roundtrip() {
        let id = UsbId::new(0x0bda, 0x8812);
        assert_eq!(id.to_string(), "0bda:8812");
        assert_eq!("0BDA:8812".parse::<UsbId>().expect("parse"), id);
        assert_eq!("0x148f:0x760a".parse::<UsbId>().expect("parse"), UsbId::new(0x148f, 0x760a));
        assert!("nope".parse::<UsbId>().is_err());
    }

    #[test]
    fn ssid_preserves_arbitrary_bytes_up_to_32() {
        let hidden = Ssid::new(&[]).expect("empty SSID is valid");
        assert!(hidden.is_empty());
        assert_eq!(hidden.len(), 0);
        let raw = [0xff, 0x00, b'a'];
        let ssid = Ssid::new(&raw).expect("raw bytes");
        assert_eq!(ssid.as_bytes(), raw);
        let full = [b'x'; 32];
        assert_eq!(Ssid::new(&full).expect("32 bytes").len(), 32);
        assert!(Ssid::new(&[b'x'; 33]).is_err());
    }
}
