//! Directed 802.11 Probe Request builder (`dot11.probe`).

use crate::ie::{ext_rates_ie, rates_ie, ssid_ie};
use crate::mac::mac_header;

/// Directed Probe Request addressed to `bssid` from a forged station.
pub fn probe_req(bssid: &[u8], our_mac: &[u8], ssid: &str, channel: i32) -> Vec<u8> {
    let mut out = mac_header([0x40, 0x00], bssid, our_mac, bssid, [0, 0]);
    out.extend_from_slice(&ssid_ie(ssid.as_bytes()));
    out.extend_from_slice(&rates_ie(channel));
    out.extend_from_slice(&ext_rates_ie(channel));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_req_matches_baseline() {
        let bssid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let our_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let frame = probe_req(&bssid, &our_mac, "Net", 1);
        assert_eq!(&frame[..2], &[0x40, 0x00]);
        assert_eq!(&frame[4..10], &bssid);
        assert_eq!(&frame[10..16], &our_mac);
        assert_eq!(&frame[16..22], &bssid);
        let five = probe_req(&bssid, &our_mac, "Net", 36);
        assert_eq!(
            five[24..],
            [0x00, 3, b'N', b'e', b't', 1, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]
        );
    }
}
