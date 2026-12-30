//! EAPOL Type-0 (EAP) carriage over 802.11 data frames: extract from RX, wrap for TX.
//!
//! Port of `eap/eapol0.py`. Frame layout:
//!
//! ```text
//! 802.11 data header | LLC/SNAP EAPOL signature (aaaa03000000888e) |
//! EAPOL header (version=2, type=0, Length big-endian) | EAP body
//! ```

use wifit3_protocol::eapol::{EAPOL_TYPE_EAP, EAPOL_VERSION, LLC_SNAP_EAPOL, data_header};

const EAPOL_HEADER_LEN: usize = 4;
const MIN_EAP_LEN: usize = 4;
const MAC_HEADER_LEN: usize = 24;
const PADDING_WINDOW: usize = 16;
const DATA_FRAME_TYPE: u8 = 2;
const WDS_DS_BITS: u8 = 0x03;

/// Return the EAP body of a raw 802.11 data frame carrying EAPOL-EAP, else `None`.
///
/// Fail-closed on anything that is not a well-formed EAPOL-EAP data frame: short
/// buffer, wrong frame type, WDS framing, missing LLC/SNAP signature, EAPOL
/// version/type mismatch, or a Length that runs past the frame.
pub fn extract_eap(frame: &[u8]) -> Option<Vec<u8>> {
    if frame.len() < MAC_HEADER_LEN {
        return None;
    }
    let (fc0, fc1) = (frame[0], frame[1]);
    if (fc0 & 0x03) != 0 {
        return None;
    }
    if (fc0 & 0x0C) >> 2 != DATA_FRAME_TYPE {
        return None;
    }
    if (fc1 & WDS_DS_BITS) == WDS_DS_BITS {
        return None;
    }
    let subtype = (fc0 & 0xF0) >> 4;
    let mut header_len = MAC_HEADER_LEN;
    if subtype & 0x08 != 0 {
        header_len += 2;
    }
    if fc1 & 0x80 != 0 {
        header_len += 4;
    }
    if frame.len() < header_len + LLC_SNAP_EAPOL.len() {
        return None;
    }
    // DMA pads the 802.11 header for 4-byte alignment: slide a window for the signature.
    let window_end = (header_len + PADDING_WINDOW).min(frame.len());
    let window = &frame[header_len..window_end];
    let sig_idx =
        window.windows(LLC_SNAP_EAPOL.len()).position(|candidate| candidate == LLC_SNAP_EAPOL)?;
    let eapol_start = header_len + sig_idx + LLC_SNAP_EAPOL.len();
    if frame.len() < eapol_start + EAPOL_HEADER_LEN {
        return None;
    }
    if frame[eapol_start] != EAPOL_VERSION {
        return None;
    }
    if frame[eapol_start + 1] != EAPOL_TYPE_EAP {
        return None;
    }
    let body_len = u16::from_be_bytes([frame[eapol_start + 2], frame[eapol_start + 3]]) as usize;
    let body_start = eapol_start + EAPOL_HEADER_LEN;
    if body_len < MIN_EAP_LEN || body_start + body_len > frame.len() {
        return None;
    }
    Some(frame[body_start..body_start + body_len].to_vec())
}

/// Wrap an EAP body into a full injectable 802.11 data frame (EAPOL Type-0).
///
/// `to_ds` picks the direction: `true` for client->AP, `false` for AP->client.
pub fn wrap_eap(eap: &[u8], to_ds: bool, bssid: &[u8], client: &[u8]) -> Vec<u8> {
    let mut out = data_header(to_ds, bssid, client);
    out.extend_from_slice(&LLC_SNAP_EAPOL);
    out.push(EAPOL_VERSION);
    out.push(EAPOL_TYPE_EAP);
    out.extend_from_slice(&(eap.len() as u16).to_be_bytes());
    out.extend_from_slice(eap);
    out
}
