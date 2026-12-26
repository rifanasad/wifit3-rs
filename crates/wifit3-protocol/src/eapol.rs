//! Data-frame header and EAPOL-Key payload assembly (`dot11.eapol`).

use crate::error::{ProtocolError, Result};
use crate::mac::mac_header;

pub const LLC_SNAP_EAPOL: [u8; 8] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e];

pub const MIC_LEN: usize = 16;
pub const NONCE_LEN: usize = 32;
pub const MIC_OFFSET: usize = 81;

pub const EAPOL_VERSION: u8 = 2;
pub const EAPOL_TYPE_EAP: u8 = 0;
pub const EAPOL_TYPE_KEY: u8 = 3;
pub const KEY_DESC_RSN: u8 = 2;
pub const KEY_DESCRIPTOR_VERSION_MASK: u16 = 0x0007;

/// Key Information bits 0-2: the MIC and key-wrap algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyDescriptorVersion {
    HmacMd5Rc4 = 1,
    HmacSha1Aes = 2,
    Aes128Cmac = 3,
}

impl KeyDescriptorVersion {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::HmacMd5Rc4),
            2 => Some(Self::HmacSha1Aes),
            3 => Some(Self::Aes128Cmac),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

pub const HMAC_MD5_RC4: KeyDescriptorVersion = KeyDescriptorVersion::HmacMd5Rc4;
pub const HMAC_SHA1_AES: KeyDescriptorVersion = KeyDescriptorVersion::HmacSha1Aes;
pub const AES_128_CMAC: KeyDescriptorVersion = KeyDescriptorVersion::Aes128Cmac;

/// 24-byte Data header; `to_ds` selects client->AP versus AP->client addressing.
pub fn data_header(to_ds: bool, bssid: &[u8], client: &[u8]) -> Vec<u8> {
    if to_ds {
        mac_header([0x08, 0x01], bssid, client, bssid, [0, 0])
    } else {
        mac_header([0x08, 0x02], client, bssid, bssid, [0, 0])
    }
}

/// The 802.1X EAPOL-Key payload (version byte through Key Data).
pub fn eapol_key(
    key_info: u16,
    key_len: u16,
    replay: u64,
    nonce: &[u8],
    key_data: &[u8],
    mic: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != NONCE_LEN {
        return Err(ProtocolError::NonceLength(nonce.len()));
    }
    if mic.len() != MIC_LEN {
        return Err(ProtocolError::MicLength(mic.len()));
    }
    let key_data_len = u16::try_from(key_data.len()).unwrap_or(u16::MAX);
    let body_len = 1 + 2 + 2 + 8 + NONCE_LEN + 16 + 8 + 8 + MIC_LEN + 2 + key_data.len();
    let body_len = u16::try_from(body_len).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(4 + body_len as usize);
    out.extend_from_slice(&[EAPOL_VERSION, EAPOL_TYPE_KEY]);
    out.extend_from_slice(&body_len.to_be_bytes());
    out.push(KEY_DESC_RSN);
    out.extend_from_slice(&key_info.to_be_bytes());
    out.extend_from_slice(&key_len.to_be_bytes());
    out.extend_from_slice(&replay.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(mic);
    out.extend_from_slice(&key_data_len.to_be_bytes());
    out.extend_from_slice(key_data);
    Ok(out)
}

/// Splice a 16-byte MIC into the payload at [`MIC_OFFSET`].
pub fn set_mic(payload: &[u8], mic: &[u8]) -> Result<Vec<u8>> {
    if mic.len() != MIC_LEN {
        return Err(ProtocolError::MicLength(mic.len()));
    }
    let split = MIC_OFFSET.min(payload.len());
    let tail_start = (MIC_OFFSET + MIC_LEN).min(payload.len());
    let mut out = Vec::with_capacity(split + MIC_LEN + payload.len() - tail_start);
    out.extend_from_slice(&payload[..split]);
    out.extend_from_slice(mic);
    out.extend_from_slice(&payload[tail_start..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eapol_key_layout_matches_baseline() {
        let nonce = [0xaa; 32];
        let payload = eapol_key(0x008a, 16, 1, &nonce, b"", &[0u8; 16]).expect("payload");
        assert_eq!(&payload[..4], &[0x02, 0x03, 0x00, 0x5f]);
        assert_eq!(payload[4], 2);
        assert_eq!(&payload[5..7], &[0x00, 0x8a]);
        assert_eq!(&payload[7..9], &[0x00, 0x10]);
        assert_eq!(&payload[9..17], &[0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(&payload[17..49], &nonce);
        assert_eq!(&payload[49..65], &[0u8; 16]);
        assert_eq!(&payload[97..99], &[0, 0]);
        assert_eq!(payload.len(), 99);
        assert_eq!(
            eapol_key(1, 1, 1, &[0; 31], b"", &[0; 16]),
            Err(ProtocolError::NonceLength(31))
        );
        assert_eq!(eapol_key(1, 1, 1, &nonce, b"", &[0; 15]), Err(ProtocolError::MicLength(15)));
    }

    #[test]
    fn set_mic_splices_at_offset_81() {
        let payload = vec![0x11u8; 99];
        let out = set_mic(&payload, &[0x22; 16]).expect("mic");
        assert_eq!(out.len(), 99);
        assert_eq!(&out[..81], &[0x11u8; 81]);
        assert_eq!(&out[81..97], &[0x22u8; 16]);
        assert_eq!(&out[97..], &[0x11u8; 2]);
        assert_eq!(set_mic(&payload, &[0u8; 15]), Err(ProtocolError::MicLength(15)));
    }

    #[test]
    fn data_header_directions_match_baseline() {
        let bssid = [1u8; 6];
        let client = [2u8; 6];
        let to_ap = data_header(true, &bssid, &client);
        assert_eq!(&to_ap[..2], &[0x08, 0x01]);
        assert_eq!(&to_ap[4..10], &bssid);
        assert_eq!(&to_ap[10..16], &client);
        let to_client = data_header(false, &bssid, &client);
        assert_eq!(&to_client[..2], &[0x08, 0x02]);
        assert_eq!(&to_client[4..10], &client);
    }
}
