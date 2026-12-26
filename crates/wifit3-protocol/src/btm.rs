//! 802.11v BSS Transition Management Request builder (`dot11.btm`).

use crate::chan::channel_operating_class;
use crate::error::{ProtocolError, Result};
use crate::mac::mac_header;

const SUBTYPE_ACTION: u8 = 0x0d;
const CAT_WNM: u8 = 0x0a;
const WNM_BTM_REQUEST: u8 = 0x07;
const ELEMID_NEIGHBOR_REPORT: u8 = 0x34;
const SUBELEM_CANDIDATE_PREFERENCE: u8 = 0x03;

pub const BTM_PREFERRED_CANDIDATE_LIST: u8 = 0x01;
pub const BTM_ABRIDGED: u8 = 0x02;
pub const BTM_DISASSOC_IMMINENT: u8 = 0x04;
pub const BTM_BSS_TERMINATION_INCLUDED: u8 = 0x08;
pub const BTM_ESS_DISASSOC_IMMINENT: u8 = 0x10;

const BSSID_INFO_REACHABLE: u32 = 0x0000_0003;
pub const PHY_TYPE_HT: u8 = 7;

/// Neighbor Report element (ID 52) plus optional Candidate Preference subelement.
pub fn neighbor_report_ie(
    bssid: &[u8],
    operating_class: i32,
    channel: i32,
    bssid_info: u32,
    phy_type: u8,
    preference: Option<u8>,
) -> Result<Vec<u8>> {
    if bssid.len() != 6 {
        return Err(ProtocolError::BssidLength(bssid.len()));
    }
    let mut body = bssid.to_vec();
    body.extend_from_slice(&bssid_info.to_le_bytes());
    body.push(operating_class as u8);
    body.push(channel as u8);
    body.push(phy_type);
    if let Some(preference) = preference {
        body.extend_from_slice(&[SUBELEM_CANDIDATE_PREFERENCE, 0x01, preference]);
    }
    let mut out = Vec::with_capacity(2 + body.len());
    out.push(ELEMID_NEIGHBOR_REPORT);
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn build_btm_request(
    a1: &[u8],
    a2: &[u8],
    a3: &[u8],
    candidate_bssid: &[u8],
    candidate_channel: i32,
    operating_class: Option<i32>,
    dialog_token: u8,
    disassoc_imminent: bool,
    abridged: bool,
    disassoc_timer: u16,
    validity_interval: u8,
    preference: u8,
    phy_type: u8,
    duration: [u8; 2],
) -> Result<Vec<u8>> {
    let oc = match operating_class {
        Some(value) => value,
        None => i32::from(channel_operating_class(candidate_channel)?),
    };
    let mut mode = BTM_PREFERRED_CANDIDATE_LIST;
    if abridged {
        mode |= BTM_ABRIDGED;
    }
    if disassoc_imminent {
        mode |= BTM_DISASSOC_IMMINENT;
    }
    let candidate = neighbor_report_ie(
        candidate_bssid,
        oc,
        candidate_channel,
        BSSID_INFO_REACHABLE,
        phy_type,
        Some(preference),
    )?;
    let mut out = mac_header([SUBTYPE_ACTION << 4, 0], a1, a2, a3, duration);
    out.extend_from_slice(&[CAT_WNM, WNM_BTM_REQUEST, dialog_token, mode]);
    out.extend_from_slice(&disassoc_timer.to_le_bytes());
    out.push(validity_interval);
    out.extend_from_slice(&candidate);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    const AP: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const TWIN: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x56];

    #[test]
    fn neighbor_report_matches_baseline() {
        let ie = neighbor_report_ie(&TWIN, 81, 6, BSSID_INFO_REACHABLE, 7, Some(255)).expect("ie");
        assert_eq!(
            ie,
            vec![
                0x34, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x56, 0x03, 0, 0, 0, 81, 6, 7, 3, 1, 255
            ]
        );
        let no_pref = neighbor_report_ie(&TWIN, 81, 6, BSSID_INFO_REACHABLE, 7, None).expect("ie");
        assert_eq!(no_pref[1], 13);
        assert_eq!(no_pref.len(), 15);
        assert_eq!(
            neighbor_report_ie(&[1, 2, 3], 81, 6, 3, 7, None),
            Err(ProtocolError::BssidLength(3))
        );
    }

    #[test]
    fn btm_request_matches_baseline() {
        let f = build_btm_request(
            &CLIENT,
            &AP,
            &AP,
            &TWIN,
            6,
            None,
            0x2a,
            true,
            true,
            5,
            255,
            255,
            7,
            [0, 0],
        )
        .expect("btm");
        assert_eq!(&f[..2], &[0xd0, 0x00]);
        assert_eq!(&f[4..10], &CLIENT);
        assert_eq!(&f[10..16], &AP);
        assert_eq!(&f[16..22], &AP);
        assert_eq!(&f[22..24], &[0, 0]);
        assert_eq!(&f[24..28], &[0x0a, 0x07, 0x2a, 0x07]);
        assert_eq!(&f[28..30], &[5, 0]);
        assert_eq!(f[30], 0xff);
        assert_eq!(
            &f[31..],
            neighbor_report_ie(&TWIN, 81, 6, 3, 7, Some(255)).expect("ie").as_slice()
        );
        let no_mode = build_btm_request(
            &CLIENT,
            &AP,
            &AP,
            &TWIN,
            6,
            None,
            1,
            false,
            false,
            0,
            255,
            255,
            7,
            [0, 0],
        )
        .expect("btm");
        assert_eq!(no_mode[27], BTM_PREFERRED_CANDIDATE_LIST);
        let five = build_btm_request(
            &CLIENT,
            &AP,
            &AP,
            &TWIN,
            157,
            None,
            1,
            true,
            true,
            0,
            255,
            255,
            7,
            [0, 0],
        )
        .expect("btm");
        assert_eq!(
            &five[31..],
            neighbor_report_ie(&TWIN, 125, 157, 3, 7, Some(255)).expect("ie").as_slice()
        );
        let overridden = build_btm_request(
            &CLIENT,
            &AP,
            &AP,
            &TWIN,
            6,
            Some(115),
            1,
            true,
            true,
            0,
            255,
            255,
            7,
            [0, 0],
        )
        .expect("btm");
        assert_eq!(
            &overridden[31..],
            neighbor_report_ie(&TWIN, 115, 6, 3, 7, Some(255)).expect("ie").as_slice()
        );
    }
}
