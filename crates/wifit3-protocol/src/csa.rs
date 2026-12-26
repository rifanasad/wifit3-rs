//! CSA/ECSA beacon rewrite (`dot11.csa`).

use crate::chan::{channel_operating_class, same_band};
use crate::error::{ProtocolError, Result};
use crate::ie::{csa_ie, ecsa_ie, iter_information_elements, secondary_channel_offset_ie};

const ELEMID_CSA: u8 = 0x25;
const ELEMID_ECSA: u8 = 0x3c;
const BEACON_BODY_LEN: usize = 36;

/// Splice channel-switch elements into a captured beacon, zeroing sequence control.
pub fn build_csa_beacon(
    beacon: &[u8],
    new_channel: i32,
    from_channel: i32,
    count: u8,
) -> Result<Vec<u8>> {
    if beacon.len() < BEACON_BODY_LEN {
        return Err(ProtocolError::BeaconTooShortToRewrite(beacon.len()));
    }
    let mut out = beacon[..BEACON_BODY_LEN].to_vec();
    out[22] = 0;
    out[23] = 0;
    for (tag_id, _body, raw) in iter_information_elements(&beacon[BEACON_BODY_LEN..], 0) {
        if tag_id != ELEMID_CSA && tag_id != ELEMID_ECSA {
            out.extend_from_slice(raw);
        }
    }
    if same_band(from_channel, new_channel) {
        out.extend_from_slice(&csa_ie(new_channel, count));
    }
    let operating_class = channel_operating_class(new_channel)?;
    out.extend_from_slice(&ecsa_ie(new_channel, operating_class, count));
    out.extend_from_slice(&secondary_channel_offset_ie(0));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ie::{ds_param_ie, rates_ie, ssid_ie};

    #[test]
    fn csa_beacon_rewrite_matches_baseline() {
        let body: Vec<u8> = (0..36u8).collect();
        let mut beacon = body.clone();
        beacon.extend_from_slice(&ssid_ie(b"Net"));
        beacon.extend_from_slice(&rates_ie(6));
        beacon.extend_from_slice(&ds_param_ie(6));
        let out = build_csa_beacon(&beacon, 11, 6, 0).expect("csa");
        assert_eq!(&out[..22], &body[..22]);
        assert_eq!(&out[22..24], &[0, 0]);
        assert_eq!(&out[24..36], &body[24..36]);
        assert!(
            out.ends_with(&[0x25, 0x03, 0x01, 11, 0, 0x3c, 0x04, 0x01, 81, 11, 0, 0x3e, 0x01, 0])
        );
        let band = build_csa_beacon(&beacon, 36, 6, 0).expect("ecsa");
        assert!(band.ends_with(&[0x3c, 0x04, 0x01, 115, 36, 0, 0x3e, 0x01, 0]));
        assert!(!band.windows(2).any(|w| w == [0x25, 0x03]));
        assert_eq!(
            build_csa_beacon(&[0u8; 20], 14, 6, 0),
            Err(ProtocolError::BeaconTooShortToRewrite(20))
        );
    }

    #[test]
    fn stale_switch_elements_are_replaced() {
        let mut beacon = vec![0u8; 36];
        beacon.extend_from_slice(&csa_ie(6, 0));
        beacon.extend_from_slice(&ecsa_ie(6, 81, 0));
        beacon.extend_from_slice(&ds_param_ie(6));
        let out = build_csa_beacon(&beacon, 11, 6, 3).expect("csa");
        assert_eq!(out.iter().filter(|b| **b == 0x25).count(), 1);
        assert_eq!(out.iter().filter(|b| **b == 0x3c).count(), 1);
        assert!(
            out.ends_with(&[0x25, 0x03, 0x01, 11, 3, 0x3c, 0x04, 0x01, 81, 11, 3, 0x3e, 0x01, 0])
        );
    }
}
