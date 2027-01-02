//! Router identity detail rows (port of `focus_model.py:222-257`).
//!
//! The Focus dashboard's identity block: the summary line, then
//! model/manufacturer/device/serial/type rows with their evidence-source
//! labels, plus the WSC chipset and IEEE OUI manufacturer rows when they
//! differ from the canonical manufacturer. Plain text — the baseline's
//! `[bold]`/`[dim]`/escape markup is dropped per the typed-difference
//! convention.

use wifit3_types::AccessPoint;
use wifit3_types::models::{IdKey, IdSource};

#[cfg(test)]
mod tests;

/// Source label for a detail row; a missing source prints as empty parens
/// (baseline fidelity: `({src_label})` with `""`).
fn src_label(source: Option<IdSource>) -> &'static str {
    source.map_or("", IdSource::label)
}

/// Identity detail rows for the Focus dashboard, or `None` when the AP's
/// identity carries no summary (`router_identity_details`,
/// focus_model.py:222-257).
pub fn router_identity_details(ap: &AccessPoint) -> Option<String> {
    let ident = &ap.identity;
    let summary = ident.summary();
    if summary.is_empty() {
        return None;
    }
    let mut rows = vec![summary];
    let mut mfr_src: Option<IdSource> = None;

    if let Some(model) = ident.model() {
        // Baseline chain: the model_source property, else the ModelName, else
        // the ModelNumber evidence source (focus_model.py:228-231).
        let model_src = ident
            .model_source()
            .or(ident.get(IdKey::ModelName).1)
            .or(ident.get(IdKey::ModelNumber).1);
        rows.push(format!("Model: {model} ({})", src_label(model_src)));
    }
    if let Some(manufacturer) = ident.manufacturer() {
        mfr_src = ident.manufacturer_source().or(ident.get(IdKey::Manufacturer).1);
        rows.push(format!("Manuf: {manufacturer} ({})", src_label(mfr_src)));
    }
    // The device name only shows when it differs from the model
    // (focus_model.py:236-239).
    if let Some(device_name) = ident.device_name().filter(|name| ident.model() != Some(*name)) {
        let dev_src = ident.get(IdKey::DeviceName).1;
        rows.push(format!("Device: {device_name} ({})", src_label(dev_src)));
    }
    if let Some(serial) = ident.serial_number() {
        let sn_src = ident.get(IdKey::SerialNumber).1;
        rows.push(format!("Serial: {serial} ({})", src_label(sn_src)));
    }
    if let Some(device_type) = ident.device_type() {
        let dt_src = ident.get(IdKey::DeviceType).1;
        rows.push(format!("Device Type: {device_type} ({})", src_label(dt_src)));
    }
    // A WSC manufacturer that differs from the canonical one doubles as the
    // chipset label (focus_model.py:249-251).
    let wsc_mfr = ident
        .get_source_value(IdKey::Manufacturer, IdSource::WscM1)
        .or_else(|| ident.get_source_value(IdKey::Manufacturer, IdSource::WscBeacon));
    if let Some(wsc) = wsc_mfr.filter(|wsc| ident.manufacturer() != Some(*wsc)) {
        rows.push(format!("Chipset: {wsc} (WSC)"));
    }
    // The OUI vendor shows when it differs from the manufacturer, or when the
    // canonical manufacturer did not come from the OUI (focus_model.py:253-255).
    let oui_vendor = ident.get_source_value(IdKey::Manufacturer, IdSource::Oui);
    if let Some(oui) = oui_vendor
        .filter(|oui| ident.manufacturer() != Some(*oui) || mfr_src != Some(IdSource::Oui))
    {
        rows.push(format!("IEEE OUI: {oui}"));
    }
    Some(rows.join("\n"))
}
