//! MAC address conversion and 802.11 MAC header helpers (`dot11.mac`).

use wifit3_crypto::dh::os_random;

use crate::error::{ProtocolError, Result};

pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];

/// Parse a colon-separated MAC string into six octets.
pub fn str_to_mac(input: &str) -> Result<[u8; 6]> {
    let mut out = [0u8; 6];
    let parts: Vec<&str> = input.split(':').collect();
    if parts.len() != 6 {
        return Err(ProtocolError::InvalidMac(input.to_string()));
    }
    for (slot, part) in out.iter_mut().zip(parts.iter()) {
        *slot = u8::from_str_radix(part, 16)
            .map_err(|_| ProtocolError::InvalidMac(input.to_string()))?;
    }
    Ok(out)
}

/// Lowercase colon hex; non-six-byte inputs render as the all-zero address.
pub fn mac_to_str(mac: &[u8]) -> String {
    if mac.len() != 6 {
        return "00:00:00:00:00:00".to_string();
    }
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// Build a 24-byte 802.11 MAC header with a zero sequence-control field.
pub fn mac_header(
    fc: [u8; 2],
    addr1: &[u8],
    addr2: &[u8],
    addr3: &[u8],
    duration: [u8; 2],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&fc);
    out.extend_from_slice(&duration);
    out.extend_from_slice(addr1);
    out.extend_from_slice(addr2);
    out.extend_from_slice(addr3);
    out.extend_from_slice(&[0, 0]);
    out
}

/// Header length in bytes from the two frame-control octets.
pub fn header_len(fc0: u8, fc1: u8) -> usize {
    let mut length = 24usize;
    if (fc1 & 0x01) != 0 && (fc1 & 0x02) != 0 {
        length += 6;
    }
    if ((fc0 & 0xf0) >> 4) & 0x08 != 0 {
        length += 2;
    }
    if fc1 & 0x80 != 0 {
        length += 4;
    }
    length
}

/// Random locally-administered unicast MAC (`0x02` prefix plus five random bytes).
pub fn random_client_mac() -> Result<[u8; 6]> {
    let random = os_random(5).map_err(|_| ProtocolError::RandomUnavailable)?;
    let mut out = [0u8; 6];
    out[0] = 0x02;
    out[1..].copy_from_slice(&random);
    Ok(out)
}

/// Random lowercase-hex token (`os.urandom(n).hex()`): `2 * n` hex characters.
pub fn random_hex_token(bytes: usize) -> Result<String> {
    let random = os_random(bytes).map_err(|_| ProtocolError::RandomUnavailable)?;
    let mut out = String::with_capacity(bytes * 2);
    for byte in &random {
        out.push_str(&format!("{byte:02x}"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_helpers_match_baseline() {
        let mac = str_to_mac("AA:bb:01:02:03:04").expect("mac");
        assert_eq!(mac, [0xaa, 0xbb, 1, 2, 3, 4]);
        assert_eq!(mac_to_str(&mac), "aa:bb:01:02:03:04");
        assert_eq!(mac_to_str(&[1, 2]), "00:00:00:00:00:00");
        let header = mac_header([0x80, 0x00], &BROADCAST_MAC, &mac, &mac, [0, 0]);
        assert_eq!(header.len(), 24);
        assert_eq!(&header[4..10], &BROADCAST_MAC);
        assert_eq!(&header[22..24], &[0, 0]);
        assert_eq!(header_len(0x08, 0x03), 30);
        assert_eq!(header_len(0x88, 0x80), 30);
        let random = random_client_mac().expect("random mac");
        assert!(random[0] & 0x02 != 0 && random[0] & 0x01 == 0);
    }
}
