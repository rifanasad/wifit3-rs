//! The supported VID:PID map: registry rows resolved to device identity.
//!
//! Mirrors the baseline `wifit3.device.manager.supported_ids()` walk: every
//! `SUPPORTED_IDS` row becomes one claim keyed by `(vid, pid)`, shared-VID/PID
//! families keep only the resolver's default driver (the non-default chips are
//! reached through `resolve_driver` on the live device), and a slot claimed by
//! two packages is a registry bug, not a lookup ambiguity.

use std::collections::HashMap;
use std::sync::OnceLock;

use wifit3_drivers::{DriverId, SupportedId, setup_key};
use wifit3_types::{ProductName, UsbDeviceIdentity};

/// One supported `(vid, pid)` slot: the catalog identity plus its setup key.
#[derive(Debug, Clone)]
pub struct Claim {
    pub identity: UsbDeviceIdentity,
    pub driver: DriverId,
    pub key: &'static str,
}

/// `{(vid, pid): Claim}` for every supported vid:pid, in registry order.
pub fn supported_map() -> &'static HashMap<(u16, u16), Claim> {
    static MAP: OnceLock<HashMap<(u16, u16), Claim>> = OnceLock::new();
    MAP.get_or_init(build_map)
}

fn build_map() -> HashMap<(u16, u16), Claim> {
    let mut map: HashMap<(u16, u16), Claim> = HashMap::new();
    for row in wifit3_drivers::SUPPORTED_IDS {
        let slot = (row.vid, row.pid);
        let family = wifit3_drivers::family_resolver(slot.0, slot.1);
        if family.is_some_and(|resolver| resolver.default_driver != row.driver) {
            continue; // a shared vid:pid's non-default chip resolves on the live device
        }
        let previous = map.insert(slot, claim_for_row(row));
        if previous.is_some() {
            panic!(
                "VID:PID {:04x}:{:04x} claimed by two packages; add a family resolver",
                slot.0, slot.1
            );
        }
    }
    map
}

pub fn claim_for_row(row: &'static SupportedId) -> Claim {
    let products =
        row.products.iter().map(|label| ProductName::new(label.brand, label.model)).collect();
    let identity =
        UsbDeviceIdentity::from_raw(row.vid, row.pid, row.chipset).with_products(products);
    let key = setup_key(row.driver).unwrap_or_else(|| row.driver.as_str());
    Claim { identity, driver: row.driver, key }
}

/// Every ZeroCD (mass-storage stub) VID:PID any driver opts into, merged.
pub fn zerocd_ids() -> Vec<(u16, u16)> {
    let mut ids: Vec<(u16, u16)> = Vec::new();
    for row in wifit3_drivers::ZEROCD_IDS {
        let slot = (row.vid, row.pid);
        if !ids.contains(&slot) {
            ids.push(slot);
        }
    }
    ids
}

/// The catalog row for `vid:pid`, or `None` when no driver claims it.
pub fn supported_identity(vid: u16, pid: u16) -> Option<&'static Claim> {
    supported_map().get(&(vid, pid))
}

/// Every `SUPPORTED_IDS` row claiming `vid:pid` (duplicate claims included).
pub fn rows_for_usb(vid: u16, pid: u16) -> Vec<&'static SupportedId> {
    wifit3_drivers::ids_for_usb(vid, pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_covers_the_registry_without_duplicate_slots() {
        let map = supported_map();
        assert!(map.len() > 400);
        assert!(supported_identity(0x0cf3, 0x9271).is_some());
        assert!(supported_identity(0xdead, 0xbeef).is_none());
    }

    #[test]
    fn shared_family_keeps_only_the_default_driver() {
        // 2357:0137 is claimed by mt76x2u (default) and rtl8822cu; only the default maps.
        let claim = supported_identity(0x2357, 0x0137).expect("family slot");
        assert_eq!(claim.driver, wifit3_drivers::DriverId::Mt76x2u);
        assert_eq!(claim.key, "mt76x2u");
    }

    #[test]
    fn setup_key_falls_back_to_the_directory_name() {
        let claim = supported_identity(0x0cf3, 0x9271).expect("ar9271");
        assert_eq!(claim.key, "ar9271"); // _SETUP_KEY_BY_DIR maps ar9271_v2 -> ar9271
    }

    #[test]
    fn zerocd_ids_merge_across_drivers() {
        let ids = zerocd_ids();
        assert!(ids.contains(&(0x0bda, 0x1a2b)));
        assert!(ids.contains(&(0x0e8d, 0x2870)));
    }
}
