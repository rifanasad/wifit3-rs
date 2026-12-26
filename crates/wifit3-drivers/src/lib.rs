//! Static driver registry, USB ID lookup and family disambiguation.
//!
//! The generated module is produced from the pinned wifit3-termux baseline by
//! `scripts/generate_registry.py`. Phase 1 exposes the data and the pure decision
//! functions for the three shared-VID/PID families; no driver bring-up code exists yet.

mod generated;

pub use generated::*;

use std::collections::HashSet;

use wifit3_types::UsbId;

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Outcome of the USB probe used to disambiguate a shared VID/PID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// The vendor control read succeeded with this 4-byte little-endian value.
    VendorControlValue(u32),
    /// The active-configuration endpoint scan succeeded; true when bulk-IN 0x85 exists.
    BulkIn85(bool),
    /// The probe failed (control transfer error or descriptor read error).
    Error,
}

/// Metadata for one driver directory.
pub fn metadata(driver: DriverId) -> &'static DriverMetadata {
    DRIVER_METADATA.iter().find(|m| m.id == driver).expect("every DriverId has metadata")
}

/// Every `SUPPORTED_IDS` row claimed by `driver`.
pub fn supported_ids_for(driver: DriverId) -> impl Iterator<Item = &'static SupportedId> {
    SUPPORTED_IDS.iter().filter(move |row| row.driver == driver)
}

/// Rows claiming a USB VID/PID pair, in registry order.
pub fn ids_for_usb(vid: u16, pid: u16) -> Vec<&'static SupportedId> {
    SUPPORTED_IDS.iter().filter(|row| row.vid == vid && row.pid == pid).collect()
}

/// Driver IDs claiming a USB VID/PID pair, in registry order.
pub fn drivers_for_usb(vid: u16, pid: u16) -> Vec<DriverId> {
    ids_for_usb(vid, pid).into_iter().map(|row| row.driver).collect()
}

/// Convenience wrapper around [`drivers_for_usb`] for a parsed [`UsbId`].
pub fn drivers_for(id: UsbId) -> Vec<DriverId> {
    drivers_for_usb(id.vid, id.pid)
}

/// The duplicate-claim record for a USB VID/PID, when more than one driver claims it.
pub fn duplicate_claim(vid: u16, pid: u16) -> Option<&'static DuplicateClaim> {
    DUPLICATE_CLAIMS.iter().find(|claim| claim.vid == vid && claim.pid == pid)
}

/// The family resolver for a shared USB VID/PID, when one exists.
pub fn family_resolver(vid: u16, pid: u16) -> Option<&'static FamilyResolver> {
    FAMILY_RESOLVERS.iter().find(|resolver| resolver.vid == vid && resolver.pid == pid)
}

/// Apply the baseline family-resolution rule to one probe outcome.
///
/// Error outcomes fall back to the resolver's `default_driver`, matching
/// `device/manager.py` in the baseline.
pub fn resolve_family(resolver: &FamilyResolver, outcome: ProbeOutcome) -> DriverId {
    match (resolver.probe, outcome) {
        (FamilyProbe::VendorControlAsicVersion, ProbeOutcome::VendorControlValue(rev)) => {
            let asic = rev >> 16;
            match (resolver.vid, resolver.pid) {
                (0x148f, 0x760a) => {
                    if asic == 0x7601 {
                        DriverId::Mt7601u
                    } else {
                        DriverId::Mt76x0u
                    }
                }
                (0x7392, 0xb711) => {
                    if matches!(asic, 0x7610 | 0x7630 | 0x7650) {
                        DriverId::Mt76x0u
                    } else {
                        DriverId::Mt76x2u
                    }
                }
                _ => resolver.default_driver,
            }
        }
        (FamilyProbe::EndpointScanBulkIn85, ProbeOutcome::BulkIn85(has_bulk_in_85)) => {
            match (resolver.vid, resolver.pid) {
                (0x2357, 0x0137) => {
                    if has_bulk_in_85 {
                        DriverId::Mt76x2u
                    } else {
                        DriverId::Rtl8822cu
                    }
                }
                _ => resolver.default_driver,
            }
        }
        _ => resolver.default_driver,
    }
}

/// Resolve a USB VID/PID that is claimed by more than one driver.
///
/// Returns `None` when the VID/PID is not a shared family or has no resolver.
pub fn resolve_usb_family(vid: u16, pid: u16, outcome: ProbeOutcome) -> Option<DriverId> {
    family_resolver(vid, pid).map(|resolver| resolve_family(resolver, outcome))
}

/// Claim count for one USB ID, used by the smoke self-test.
pub fn claim_count(vid: u16, pid: u16) -> usize {
    SUPPORTED_IDS.iter().filter(|row| row.vid == vid && row.pid == pid).count()
}

/// All driver IDs that ship a setup script (`device/manager.py` `_SETUP_KEY_BY_DIR`).
pub fn setup_key(driver: DriverId) -> Option<&'static str> {
    SETUP_KEYS.iter().find(|entry| entry.driver == driver).map(|entry| entry.key)
}

/// Reverse lookup for a setup key under `src/wifit3/setup/`.
pub fn driver_by_setup_key(key: &str) -> Option<DriverId> {
    SETUP_KEYS.iter().find(|entry| entry.key == key).map(|entry| entry.driver)
}

/// Shared base module by directory name.
pub fn shared_base(name: &str) -> Option<&'static SharedBase> {
    SHARED_BASES.iter().find(|base| base.name == name)
}

/// Look up a driver by its baseline directory name (e.g. `rtl8821au_dkms`).
pub fn driver_by_name(name: &str) -> Option<DriverId> {
    DriverId::ALL.iter().copied().find(|driver| driver.as_str() == name)
}

/// Structural verification of the generated registry against its frozen invariants.
pub fn self_check() -> Result<(), String> {
    if DRIVER_METADATA.len() != DRIVER_COUNT || DRIVER_COUNT != 27 {
        return Err(format!(
            "driver metadata has {} entries, expected {DRIVER_COUNT} (27)",
            DRIVER_METADATA.len()
        ));
    }
    if SHARED_BASES.len() != SHARED_BASE_COUNT || SHARED_BASE_COUNT != 2 {
        return Err("shared base count does not match the pinned baseline".to_string());
    }
    if SUPPORTED_IDS.len() != TOTAL_ID_ROWS || TOTAL_ID_ROWS != 416 {
        return Err(format!(
            "supported ID table has {} rows, expected {TOTAL_ID_ROWS} (416)",
            SUPPORTED_IDS.len()
        ));
    }
    if ZEROCD_IDS.len() != ZEROCD_COUNT || ZEROCD_COUNT != 5 {
        return Err("zero-CD table size does not match the pinned baseline".to_string());
    }
    if FamilyProbe::VendorControlAsicVersion == FamilyProbe::EndpointScanBulkIn85 {
        return Err("family probe variants collapsed".to_string());
    }
    if FAMILY_RESOLVERS.len() != FAMILY_RESOLVER_COUNT || DUPLICATE_CLAIMS.len() != 3 {
        return Err("family resolver table size does not match the duplicate claims".to_string());
    }
    if SETUP_KEYS.len() != SETUP_KEY_COUNT || SETUP_KEY_COUNT != 8 {
        return Err("setup key table size does not match the pinned baseline".to_string());
    }
    if DriverId::ALL.len() != DRIVER_COUNT {
        return Err("DriverId::ALL length differs from DRIVER_COUNT".to_string());
    }
    let mut names = HashSet::new();
    let mut ids = HashSet::new();
    for (index, driver) in DriverId::ALL.iter().copied().enumerate() {
        if !names.insert(driver.as_str()) {
            return Err(format!("duplicate driver name {}", driver.as_str()));
        }
        if driver.as_str().is_empty()
            || driver.display_name().is_empty()
            || driver.family().as_str().is_empty()
        {
            return Err(format!("driver {} has empty metadata", driver.as_str()));
        }
        let meta = &DRIVER_METADATA[index];
        if meta.id != driver {
            return Err(format!(
                "driver metadata order differs at index {index}: {:?} != {:?}",
                meta.id, driver
            ));
        }
        if !ids.insert(meta.id) {
            return Err(format!("duplicate driver metadata for {:?}", meta.id));
        }
        let rows = supported_ids_for(driver).count();
        if rows != meta.id_rows {
            return Err(format!(
                "driver {} metadata claims {} ID rows but the table has {rows}",
                driver.as_str(),
                meta.id_rows
            ));
        }
        let zero_cd = ZEROCD_IDS.iter().filter(|z| z.driver == driver).count();
        if zero_cd != meta.zerocd_rows {
            return Err(format!(
                "driver {} metadata claims {} zero-CD rows but the table has {zero_cd}",
                driver.as_str(),
                meta.zerocd_rows
            ));
        }
        if meta.port_status != "not-started" {
            return Err(format!(
                "driver {} has unexpected Phase 1 status {}",
                driver.as_str(),
                meta.port_status
            ));
        }
    }
    let mut slots: HashSet<(u16, u16)> = HashSet::new();
    for row in SUPPORTED_IDS {
        if row.chipset.is_empty() {
            return Err(format!(
                "supported ID {:04x}:{:04x} has no chipset string",
                row.vid, row.pid
            ));
        }
        if row.chipset.chars().count() > wifit3_types::NAME_MAX {
            return Err(format!(
                "supported ID {:04x}:{:04x} chipset {:?} exceeds NAME_MAX",
                row.vid, row.pid, row.chipset
            ));
        }
        for product in row.products {
            if product.brand.is_empty()
                || product.model.is_empty()
                || product.model.chars().count() > wifit3_types::NAME_MAX
            {
                return Err(format!(
                    "supported ID {:04x}:{:04x} has an invalid product label",
                    row.vid, row.pid
                ));
            }
            if row.products.len() > 1 && product.oui_vendor.is_none() {
                return Err(format!(
                    "shared supported ID {:04x}:{:04x} product {:?} lacks an OUI vendor",
                    row.vid, row.pid, product.model
                ));
            }
        }
        slots.insert((row.vid, row.pid));
    }
    if slots.len() != UNIQUE_CLAIM_COUNT || UNIQUE_CLAIM_COUNT != 413 {
        return Err(format!(
            "supported ID table has {} unique slots, expected {UNIQUE_CLAIM_COUNT} (413)",
            slots.len()
        ));
    }
    if DUPLICATE_CLAIMS.len() != DUPLICATE_CLAIM_COUNT {
        return Err("duplicate claim count mismatch".to_string());
    }
    let mut extra_claims = 0usize;
    for claim in DUPLICATE_CLAIMS {
        let actual = claim_count(claim.vid, claim.pid);
        if actual != claim.claimants.len() || actual < 2 {
            return Err(format!(
                "duplicate claim {:04x}:{:04x} lists {} claimants but the table has {actual}",
                claim.vid,
                claim.pid,
                claim.claimants.len()
            ));
        }
        extra_claims += actual - 1;
        let Some(resolver) = family_resolver(claim.vid, claim.pid) else {
            return Err(format!(
                "duplicate claim {:04x}:{:04x} has no family resolver",
                claim.vid, claim.pid
            ));
        };
        if resolver.candidates != claim.claimants {
            return Err(format!(
                "resolver candidates for {:04x}:{:04x} differ from the claimants",
                claim.vid, claim.pid
            ));
        }
        if !claim.claimants.contains(&resolver.default_driver) {
            return Err(format!(
                "resolver default for {:04x}:{:04x} is not a candidate",
                claim.vid, claim.pid
            ));
        }
    }
    if extra_claims != DUPLICATE_CLAIM_COUNT || DUPLICATE_CLAIM_COUNT != 3 {
        return Err(format!("duplicate claims add {extra_claims} extra rows"));
    }
    if TOTAL_ID_ROWS - UNIQUE_CLAIM_COUNT != DUPLICATE_CLAIM_COUNT {
        return Err("row/claim arithmetic is inconsistent".to_string());
    }
    let mut keys = HashSet::new();
    for entry in SETUP_KEYS {
        if !keys.insert(entry.key) || !ids.contains(&entry.driver) {
            return Err(format!("invalid setup key entry {}", entry.key));
        }
    }
    let mut bases = HashSet::new();
    for base in SHARED_BASES {
        if !bases.insert(base.name) || base.py_files == 0 || base.description.is_empty() {
            return Err(format!("invalid shared base entry {}", base.name));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_invariants_hold() {
        assert_eq!(DRIVER_COUNT, 27);
        assert_eq!(SHARED_BASE_COUNT, 2);
        assert_eq!(TOTAL_ID_ROWS, 416);
        assert_eq!(UNIQUE_CLAIM_COUNT, 413);
        assert_eq!(DUPLICATE_CLAIM_COUNT, 3);
        assert_eq!(ZEROCD_COUNT, 5);
        assert_eq!(FAMILY_RESOLVER_COUNT, 3);
        assert_eq!(SETUP_KEY_COUNT, 8);
        assert_eq!(CHIP_SOURCE_PY_COUNT, 506);
        assert_eq!(CHIP_TEST_PY_COUNT, 322);
        assert_eq!(CHIP_MAINTAINER_FILE_COUNT, 127);
        assert_eq!(CHIP_ASSET_COUNT, 64);
        assert_eq!(CHIP_ASSET_BYTES, 7_755_139);
        assert!(self_check().is_ok(), "{:?}", self_check());
    }

    #[test]
    fn driver_ids_cover_all_directories() {
        assert_eq!(DriverId::ALL.len(), 27);
        let names: Vec<&str> = DriverId::ALL.iter().map(|d| d.as_str()).collect();
        assert!(names.contains(&"ar9271_v2"));
        assert!(names.contains(&"rtl8822cu"));
        assert!(names.contains(&"rt5370"));
        assert_eq!(names.len(), 27);
        for driver in DriverId::ALL {
            let meta = metadata(*driver);
            assert_eq!(meta.id, *driver);
            assert_eq!(meta.display_name, driver.display_name());
            assert_eq!(meta.family, driver.family());
        }
    }

    #[test]
    fn phase_one_reports_every_driver_not_started() {
        for meta in DRIVER_METADATA {
            assert_eq!(meta.port_status, "not-started");
            assert!(!meta.display_name.is_empty());
            assert!(!meta.port_status_gate.is_empty());
            assert!(!meta.source_repo.is_empty());
            assert_eq!(meta.family, meta.id.family());
        }
    }

    #[test]
    fn duplicate_claims_match_family_resolvers() {
        assert_eq!(DUPLICATE_CLAIMS.len(), 3);
        for claim in DUPLICATE_CLAIMS {
            let resolver = family_resolver(claim.vid, claim.pid).expect("resolver");
            assert_eq!(resolver.candidates, claim.claimants);
            assert!(claim.claimants.contains(&resolver.default_driver));
            let mut actual = drivers_for_usb(claim.vid, claim.pid);
            actual.sort();
            let mut expected = claim.claimants.to_vec();
            expected.sort();
            assert_eq!(actual, expected);
        }
        assert!(duplicate_claim(0x0bda, 0x8812).is_none(), "only three VID/PID pairs are shared");
    }

    #[test]
    fn family_148f_760a_uses_asic_version() {
        let resolver = family_resolver(0x148f, 0x760a).expect("resolver");
        assert_eq!(resolver.probe, FamilyProbe::VendorControlAsicVersion);
        assert_eq!(resolver.default_driver, DriverId::Mt7601u);
        assert_eq!(
            resolve_family(resolver, ProbeOutcome::VendorControlValue(0x7601_0101)),
            DriverId::Mt7601u
        );
        assert_eq!(
            resolve_family(resolver, ProbeOutcome::VendorControlValue(0x7610_0000)),
            DriverId::Mt76x0u
        );
        assert_eq!(resolve_family(resolver, ProbeOutcome::Error), DriverId::Mt7601u);
        assert_eq!(
            resolve_usb_family(0x148f, 0x760a, ProbeOutcome::VendorControlValue(0x7610_0000)),
            Some(DriverId::Mt76x0u)
        );
    }

    #[test]
    fn family_7392_b711_uses_asic_version() {
        let resolver = family_resolver(0x7392, 0xb711).expect("resolver");
        assert_eq!(resolver.default_driver, DriverId::Mt76x2u);
        for asic in [0x7610u32, 0x7630, 0x7650] {
            assert_eq!(
                resolve_family(resolver, ProbeOutcome::VendorControlValue(asic << 16)),
                DriverId::Mt76x0u
            );
        }
        for asic in [0x7601u32, 0x7662, 0x7612] {
            assert_eq!(
                resolve_family(resolver, ProbeOutcome::VendorControlValue(asic << 16)),
                DriverId::Mt76x2u
            );
        }
        assert_eq!(resolve_family(resolver, ProbeOutcome::Error), DriverId::Mt76x2u);
    }

    #[test]
    fn family_2357_0137_uses_endpoint_scan() {
        let resolver = family_resolver(0x2357, 0x0137).expect("resolver");
        assert_eq!(resolver.probe, FamilyProbe::EndpointScanBulkIn85);
        assert_eq!(resolver.default_driver, DriverId::Mt76x2u);
        assert_eq!(resolve_family(resolver, ProbeOutcome::BulkIn85(true)), DriverId::Mt76x2u);
        assert_eq!(resolve_family(resolver, ProbeOutcome::BulkIn85(false)), DriverId::Rtl8822cu);
        assert_eq!(resolve_family(resolver, ProbeOutcome::Error), DriverId::Mt76x2u);
        assert_eq!(
            resolve_usb_family(0x2357, 0x0137, ProbeOutcome::BulkIn85(false)),
            Some(DriverId::Rtl8822cu)
        );
    }

    #[test]
    fn zerocd_table_matches_baseline() {
        let expected = [
            (DriverId::Mt76x2u, 0x0bdau16, 0x1a2bu16),
            (DriverId::Mt76x2u, 0x0e8d, 0x2870),
            (DriverId::Rtl8821cuDkms, 0x0bda, 0x1a2b),
            (DriverId::Rtl8852au, 0x0bda, 0x1a2b),
            (DriverId::Rtl8922au, 0x0bda, 0x1a2b),
        ];
        assert_eq!(ZEROCD_IDS.len(), expected.len());
        for (driver, vid, pid) in expected {
            assert!(
                ZEROCD_IDS.iter().any(|z| z.driver == driver && z.vid == vid && z.pid == pid),
                "missing zero-CD entry {driver:?} {vid:04x}:{pid:04x}"
            );
        }
    }

    #[test]
    fn setup_keys_match_device_manager() {
        let expected = [
            (DriverId::Ar9271V2, "ar9271"),
            (DriverId::Rtl8188eusDkms, "rtl8188eus"),
            (DriverId::Rtl8188ftvDkms, "rtl8188ftv"),
            (DriverId::Rtl8812auDkms, "rtl8812au"),
            (DriverId::Rtl8814auDkms, "rtl8814au"),
            (DriverId::Rtl8821auDkms, "rtl8821au"),
            (DriverId::Rtl8821cuDkms, "rtl8821cu"),
            (DriverId::Rtl8822buDkms, "rtl8822bu"),
        ];
        assert_eq!(SETUP_KEYS.len(), expected.len());
        for (driver, key) in expected {
            assert_eq!(setup_key(driver), Some(key));
            assert_eq!(driver_by_setup_key(key), Some(driver));
        }
        assert_eq!(setup_key(DriverId::Rt2870), None);
        assert_eq!(driver_by_setup_key("nope"), None);
    }

    #[test]
    fn shared_bases_match_baseline() {
        assert_eq!(SHARED_BASES.len(), 2);
        let a = shared_base("rtl88xxau_base").expect("rtl88xxau_base");
        assert_eq!(a.py_files, 10);
        let b = shared_base("rtw88_base").expect("rtw88_base");
        assert_eq!(b.py_files, 6);
        assert_eq!(a.py_files + b.py_files, 16);
        assert!(shared_base("missing_base").is_none());
    }

    #[test]
    fn usb_lookups_and_name_lookup_work() {
        let id: UsbId = "0bda:8812".parse().expect("usb id");
        assert!(drivers_for(id).contains(&DriverId::Rtl8812auDkms));
        assert_eq!(claim_count(id.vid, id.pid), 1);
        assert!(ids_for_usb(0xdead, 0xbeef).is_empty());
        assert!(drivers_for_usb(0xdead, 0xbeef).is_empty());
        assert_eq!(driver_by_name("rtl8821au_dkms"), Some(DriverId::Rtl8821auDkms));
        assert_eq!(driver_by_name("no_such_driver"), None);
        let mut total = 0usize;
        for driver in DriverId::ALL {
            total += supported_ids_for(*driver).count();
        }
        assert_eq!(total, TOTAL_ID_ROWS);
    }
}
