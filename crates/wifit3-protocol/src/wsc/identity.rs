//! WSC text decoding, primary-device-type labels and identity extraction.

use std::collections::BTreeMap;

use wifit3_types::models::identity::{ApIdentity, IdSource, IdentityAttrs};

use crate::wsc::attrs::{
    ATTR_DEV_NAME, ATTR_MANUFACTURER, ATTR_MODEL_NAME, ATTR_MODEL_NUMBER, ATTR_PRIMARY_DEV_TYPE,
};

fn device_category(category: u16) -> Option<&'static str> {
    match category {
        1 => Some("computer"),
        2 => Some("input_device"),
        3 => Some("printer"),
        4 => Some("camera"),
        5 => Some("storage"),
        6 => None,
        7 => Some("display"),
        8 => Some("multimedia"),
        9 => Some("gaming"),
        10 => Some("telephone"),
        11 => Some("audio"),
        _ => None,
    }
}

/// Strip trailing NULs, decode UTF-8 lossily and trim surrounding whitespace.
pub fn wps_text(value: &[u8]) -> String {
    let mut end = value.len();
    while end > 0 && value[end - 1] == 0 {
        end -= 1;
    }
    String::from_utf8_lossy(&value[..end]).trim().to_string()
}

/// Decode a WSC Primary Device Type (0x1054) to a category label, or `None`.
pub fn device_type_label(value: Option<&[u8]>) -> Option<&'static str> {
    let value = value?;
    if value.len() < 2 {
        return None;
    }
    let category = u16::from_be_bytes([value[0], value[1]]);
    device_category(category)
}

fn attr_text(attrs: &BTreeMap<u16, Vec<u8>>, attr: u16) -> Option<String> {
    let raw = attrs.get(&attr)?;
    if raw.is_empty() {
        return None;
    }
    let text = wps_text(raw);
    if text.is_empty() { None } else { Some(text) }
}

/// Extract WSC identity TLVs and apply them to `identity`.
pub fn apply_wsc_identity(
    identity: &mut ApIdentity,
    source: IdSource,
    attrs: &BTreeMap<u16, Vec<u8>>,
) -> bool {
    let manufacturer = attr_text(attrs, ATTR_MANUFACTURER);
    let model_name = attr_text(attrs, ATTR_MODEL_NAME);
    let model_number = attr_text(attrs, ATTR_MODEL_NUMBER);
    let device_name = attr_text(attrs, ATTR_DEV_NAME);
    if manufacturer.is_none()
        && model_name.is_none()
        && model_number.is_none()
        && device_name.is_none()
    {
        return false;
    }
    let device_type =
        device_type_label(attrs.get(&ATTR_PRIMARY_DEV_TYPE).map(Vec::as_slice)).map(str::to_string);
    identity.update(
        source,
        &IdentityAttrs {
            manufacturer,
            model_name,
            model_number,
            device_name,
            serial_number: None,
            device_type,
        },
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(pairs: &[(u16, &[u8])]) -> BTreeMap<u16, Vec<u8>> {
        pairs.iter().map(|(attr, value)| (*attr, (*value).to_vec())).collect()
    }

    #[test]
    fn wps_text_hygiene_matches_baseline() {
        assert_eq!(wps_text(b"Microsoft\x00\x00\x00"), "Microsoft");
        assert_eq!(wps_text(b"  Windows \t\n"), "Windows");
        assert_eq!(wps_text("R\u{e9}seau".as_bytes()), "R\u{e9}seau");
        let replacement = wps_text(b"AP\xff");
        assert!(replacement.starts_with("AP"));
        assert!(replacement.contains('\u{fffd}'));
        assert_eq!(wps_text(b"\x00\x00\x00\x00"), "");
        assert_eq!(wps_text(b""), "");
        assert_eq!(device_type_label(Some(&[0, 1, 0, 0x50])), Some("computer"));
        assert_eq!(device_type_label(Some(&[0, 6])), None);
        assert_eq!(device_type_label(Some(&[0])), None);
        assert_eq!(device_type_label(None), None);
    }

    #[test]
    fn apply_wsc_identity_maps_and_canonicalizes_fields() {
        let mut identity = ApIdentity::new();
        let full = attrs(&[
            (ATTR_MANUFACTURER, b"ASUSTeK Computer Inc."),
            (ATTR_MODEL_NAME, b"RT-AC68U"),
            (ATTR_MODEL_NUMBER, b"AC1900"),
            (ATTR_DEV_NAME, b"ASUS Router"),
            (ATTR_PRIMARY_DEV_TYPE, b"network_infrastructure"),
        ]);
        assert!(apply_wsc_identity(&mut identity, IdSource::WscM1, &full));
        assert_eq!(identity.manufacturer(), Some("ASUS"));
        assert_eq!(identity.model_name(), Some("RT-AC68U"));
        assert_eq!(identity.model_number(), Some("AC1900"));
        assert_eq!(identity.device_name(), Some("ASUS Router"));
        assert_eq!(identity.device_type(), None);
    }

    #[test]
    fn apply_wsc_identity_allows_partial_and_trimmed_values() {
        let mut netgear = ApIdentity::new();
        let single = attrs(&[(ATTR_MANUFACTURER, b"Netgear")]);
        assert!(apply_wsc_identity(&mut netgear, IdSource::WscM1, &single));
        assert_eq!(netgear.manufacturer(), Some("Netgear"));
        assert_eq!(netgear.model_name(), None);
        assert_eq!(netgear.model_number(), None);
        assert_eq!(netgear.device_name(), None);

        let mut device = ApIdentity::new();
        let trailing = attrs(&[(ATTR_DEV_NAME, b"DESKTOP-7H2K9P3\x00")]);
        assert!(apply_wsc_identity(&mut device, IdSource::WscM1, &trailing));
        assert_eq!(device.device_name(), Some("DESKTOP-7H2K9P3"));
    }

    #[test]
    fn apply_wsc_identity_rejects_absent_or_blank_fields() {
        let mut identity = ApIdentity::new();
        assert!(!apply_wsc_identity(&mut identity, IdSource::WscM1, &attrs(&[])));
        assert_eq!(identity.manufacturer(), None);

        let mut empty = ApIdentity::new();
        let blank = attrs(&[(ATTR_MANUFACTURER, b"")]);
        assert!(!apply_wsc_identity(&mut empty, IdSource::WscM1, &blank));
        assert_eq!(empty.manufacturer(), None);

        let mut spaces = ApIdentity::new();
        let whitespace = attrs(&[(ATTR_MODEL_NAME, b"   \x00")]);
        assert!(!apply_wsc_identity(&mut spaces, IdSource::WscM1, &whitespace));
        assert_eq!(spaces.model_name(), None);
    }

    #[test]
    fn apply_wsc_identity_present_for_any_single_field() {
        for attr in [ATTR_MANUFACTURER, ATTR_MODEL_NAME, ATTR_MODEL_NUMBER, ATTR_DEV_NAME] {
            let mut identity = ApIdentity::new();
            let single = attrs(&[(attr, b"x")]);
            assert!(apply_wsc_identity(&mut identity, IdSource::WscM1, &single));
        }
    }
}
