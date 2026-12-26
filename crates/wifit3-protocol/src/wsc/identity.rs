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

    #[test]
    fn wps_text_hygiene_matches_baseline() {
        assert_eq!(wps_text(b"Microsoft\x00\x00\x00"), "Microsoft");
        assert_eq!(wps_text(b"  Windows \t\n"), "Windows");
        assert_eq!(wps_text("R\u{e9}seau".as_bytes()), "R\u{e9}seau");
        let replacement = wps_text(b"AP\xff");
        assert!(replacement.starts_with("AP"));
        assert!(replacement.contains('\u{fffd}'));
        assert_eq!(device_type_label(Some(&[0, 1, 0, 0x50])), Some("computer"));
        assert_eq!(device_type_label(Some(&[0, 6])), None);
        assert_eq!(device_type_label(Some(&[0])), None);
        assert_eq!(device_type_label(None), None);
    }
}
