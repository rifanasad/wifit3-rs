//! The WPS Association vendor IE (`dot11.wsc.assoc_ie`).

use crate::wsc::build::wfa_version2_ext;

const WPS_IE_PREFIX: [u8; 13] =
    [0x00, 0x50, 0xf2, 0x04, 0x10, 0x4a, 0x00, 0x01, 0x10, 0x10, 0x3a, 0x00, 0x01];
pub const WPS_REQ_ENROLLEE: u8 = 0x01;
pub const WPS_REQ_REGISTRAR: u8 = 0x02;

/// The complete WPS vendor IE (tag 0xDD + len + body) for an Assoc Request.
pub fn wps_assoc_ie(request_type: u8, wsc_2_0: bool) -> Vec<u8> {
    let mut body = WPS_IE_PREFIX.to_vec();
    body.push(request_type);
    body.extend_from_slice(&wfa_version2_ext(wsc_2_0));
    let mut out = vec![0xdd, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assoc_ie_shapes_match_baseline() {
        let ie = wps_assoc_ie(WPS_REQ_ENROLLEE, false);
        assert_eq!(ie[0], 0xdd);
        assert_eq!(ie[1] as usize, ie.len() - 2);
        assert_eq!(ie[2..15], WPS_IE_PREFIX);
        assert_eq!(ie[15], 0x01);
        let with_v2 = wps_assoc_ie(WPS_REQ_REGISTRAR, true);
        assert_eq!(with_v2[15], 0x02);
        assert_eq!(with_v2.len(), ie.len() + 10);
    }
}
