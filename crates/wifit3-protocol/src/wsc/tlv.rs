//! WSC big-endian TLV encoding and decoding.

use std::collections::BTreeMap;

pub fn tlv(attr_id: u16, value: &[u8]) -> Vec<u8> {
    let length = u16::try_from(value.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(4 + value.len());
    out.extend_from_slice(&attr_id.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(value);
    out
}

pub fn tlv_u8(attr_id: u16, value: u8) -> Vec<u8> {
    tlv(attr_id, &[value])
}

pub fn tlv_u16(attr_id: u16, value: u16) -> Vec<u8> {
    tlv(attr_id, &value.to_be_bytes())
}

/// Walk WSC TLVs (2B attr, 2B len), stopping on a truncated length.
pub fn iter_wsc_tlvs(data: &[u8], start: usize) -> Vec<(u16, &[u8])> {
    let n = data.len();
    let mut out = Vec::new();
    let mut i = start;
    while i + 4 <= n {
        let attr = u16::from_be_bytes([data[i], data[i + 1]]);
        let length = usize::from(u16::from_be_bytes([data[i + 2], data[i + 3]]));
        i += 4;
        if i + length > n {
            break;
        }
        out.push((attr, &data[i..i + length]));
        i += length;
    }
    out
}

/// Walk WSC TLVs into a map; repeated attributes keep the last value.
pub fn parse_tlvs(data: &[u8]) -> BTreeMap<u16, Vec<u8>> {
    let mut out = BTreeMap::new();
    for (attr, value) in iter_wsc_tlvs(data, 0) {
        out.insert(attr, value.to_vec());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_round_trip_and_truncation() {
        let mut blob = tlv(0x1045, b"hello");
        blob.extend_from_slice(&tlv_u8(0x104a, 0x10));
        blob.extend_from_slice(&tlv_u16(0x1009, 0x0002));
        let attrs = parse_tlvs(&blob);
        assert_eq!(attrs.get(&0x1045).map(Vec::as_slice), Some(&b"hello"[..]));
        assert_eq!(attrs.get(&0x104a).map(Vec::as_slice), Some(&[0x10][..]));
        assert_eq!(attrs.get(&0x1009).map(Vec::as_slice), Some(&[0, 2][..]));
        let truncated = [0x10, 0x45, 0x00, 0x10, b'a'];
        assert!(parse_tlvs(&truncated).is_empty());
        assert!(iter_wsc_tlvs(&[0x10, 0x45, 0x00], 0).is_empty());
    }

    #[test]
    fn repeated_attrs_keep_last() {
        let mut blob = tlv_u16(0x1002, 1);
        blob.extend_from_slice(&tlv_u16(0x1002, 2));
        assert_eq!(parse_tlvs(&blob).get(&0x1002).map(Vec::as_slice), Some(&[0, 2][..]));
    }
}
