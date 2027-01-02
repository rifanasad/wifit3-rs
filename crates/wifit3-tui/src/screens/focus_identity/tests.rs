//! Identity-row tests: baseline order, the device==model suppression, the
//! silicon-ODM chipset row and the OUI-vendor row (focus_model.py:222-257).

use super::*;
use wifit3_types::Bssid;

fn ap() -> AccessPoint {
    AccessPoint::new(Bssid::parse("00:11:22:33:44:55").expect("bssid"))
}

fn rows_for(point: &AccessPoint) -> Vec<String> {
    router_identity_details(point).expect("identity rows").split('\n').map(str::to_string).collect()
}

#[test]
fn empty_identity_returns_none() {
    // AccessPoint::new defaults to an empty ApIdentity → empty summary
    assert_eq!(router_identity_details(&ap()), None);
}

#[test]
fn full_identity_rows_in_baseline_order() {
    let mut point = ap();
    point.identity.set(IdSource::Oui, IdKey::Manufacturer, Some("Acme"));
    point.identity.set(IdSource::Oui, IdKey::ModelName, Some("X1"));
    point.identity.set(IdSource::Oui, IdKey::DeviceName, Some("Acme X1 Pro"));
    point.identity.set(IdSource::WscM1, IdKey::SerialNumber, Some("SN123"));
    point.identity.set(IdSource::Oui, IdKey::DeviceType, Some("WiFi AP"));
    assert_eq!(
        rows_for(&point),
        vec![
            "Acme X1 (WiFi AP)",
            "Model: X1 (IEEE OUI)",
            "Manuf: Acme (IEEE OUI)",
            "Device: Acme X1 Pro (IEEE OUI)",
            "Serial: SN123 (WSC M1)",
            "Device Type: WiFi AP (IEEE OUI)",
        ]
    );
}

#[test]
fn device_name_equal_to_model_is_suppressed() {
    let mut point = ap();
    point.identity.set(IdSource::Oui, IdKey::Manufacturer, Some("Acme"));
    point.identity.set(IdSource::Oui, IdKey::ModelName, Some("X1"));
    point.identity.set(IdSource::Oui, IdKey::DeviceName, Some("X1"));
    let rows = rows_for(&point);
    assert_eq!(rows.len(), 3);
    assert!(!rows.iter().any(|row| row.starts_with("Device: ")));
}

#[test]
fn model_falls_back_to_device_name() {
    let mut point = ap();
    point.identity.set(IdSource::Oui, IdKey::Manufacturer, Some("Acme"));
    point.identity.set(IdSource::Oui, IdKey::DeviceName, Some("X1"));
    // model() falls back to the device name; the Device row is then suppressed
    assert_eq!(rows_for(&point), vec!["Acme X1", "Model: X1 (IEEE OUI)", "Manuf: Acme (IEEE OUI)"]);
}

#[test]
fn silicon_odm_manufacturer_yields_wsc_chipset_row() {
    let mut point = ap();
    point.identity.set(IdSource::WscM1, IdKey::Manufacturer, Some("Realtek"));
    point.identity.set(IdSource::Oui, IdKey::Manufacturer, Some("Acme"));
    point.identity.set(IdSource::Oui, IdKey::ModelName, Some("X1"));
    // "Realtek" is a silicon ODM: the canonical manufacturer becomes the OUI
    // "Acme", while the raw WSC value stays as the Chipset row; the OUI row
    // itself is suppressed (manufacturer == OUI vendor, source is Oui).
    assert_eq!(
        rows_for(&point),
        vec!["Acme X1", "Model: X1 (IEEE OUI)", "Manuf: Acme (IEEE OUI)", "Chipset: Realtek (WSC)",]
    );
}

#[test]
fn oui_vendor_row_when_manufacturer_is_not_oui() {
    let mut point = ap();
    point.identity.set(IdSource::WscM1, IdKey::Manufacturer, Some("WSCCo"));
    point.identity.set(IdSource::Oui, IdKey::Manufacturer, Some("Acme"));
    point.identity.set(IdSource::Oui, IdKey::ModelName, Some("X1"));
    assert_eq!(
        rows_for(&point),
        vec!["WSCCo X1", "Model: X1 (IEEE OUI)", "Manuf: WSCCo (WSC M1)", "IEEE OUI: Acme",]
    );
}
