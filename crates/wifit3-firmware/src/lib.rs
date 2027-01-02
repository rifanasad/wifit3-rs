//! Embedded firmware, chipset data tables and vendor firmware licence texts.
//!
//! The generated module is produced from the pinned wifit3-termux baseline by
//! `scripts/generate_assets.py`; the byte slices are compiled into the executable.

mod generated;

pub use generated::*;

use std::collections::HashSet;

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Summary counts for the `--smoke` report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestSummary {
    pub firmware: usize,
    pub chip_data: usize,
    pub licenses: usize,
    pub embedded: usize,
    pub total_bytes: usize,
}

pub fn manifest_summary() -> ManifestSummary {
    ManifestSummary {
        firmware: FIRMWARE_COUNT,
        chip_data: CHIP_DATA_COUNT,
        licenses: LICENSE_COUNT,
        embedded: EMBEDDED_COUNT,
        total_bytes: EMBEDDED_TOTAL_BYTES,
    }
}

/// Structural verification of the generated manifest. The SHA-256 digests are
/// recomputed by the root `--smoke` command through `sha2`.
pub fn self_check() -> Result<(), String> {
    if ASSETS.len() != EMBEDDED_COUNT {
        return Err("embedded manifest length mismatch".to_string());
    }
    let firmware = ASSETS.iter().filter(|a| a.kind == "firmware").count();
    let chip_data = ASSETS.iter().filter(|a| a.kind == "chip-data").count();
    let licenses = ASSETS.iter().filter(|a| a.kind == "license-text").count();
    if firmware != FIRMWARE_COUNT || chip_data != CHIP_DATA_COUNT {
        return Err("embedded manifest kind counts mismatch".to_string());
    }
    if licenses != LICENSE_COUNT || license_count() != 6 {
        return Err("embedded manifest licence count mismatch".to_string());
    }
    if firmware != 26 || chip_data != 5 || licenses != 6 || EMBEDDED_COUNT != 37 {
        return Err("embedded manifest counts differ from the pinned baseline".to_string());
    }
    let mut ids = HashSet::new();
    let mut total = 0usize;
    for asset in ASSETS {
        if !ids.insert(asset.id) {
            return Err(format!("duplicate embedded asset id: {}", asset.id));
        }
        if asset.bytes.len() != asset.size {
            return Err(format!("size mismatch for {}", asset.id));
        }
        if asset.id.is_empty() || asset.path.is_empty() || asset.license.is_empty() {
            return Err("embedded asset is missing required metadata".to_string());
        }
        if asset.kind == "firmware" && asset.consumers.is_empty() {
            return Err(format!("firmware {} has no consumer driver", asset.id));
        }
        total += asset.size;
    }
    if total != EMBEDDED_TOTAL_BYTES {
        return Err(format!("total embedded bytes {total} != {EMBEDDED_TOTAL_BYTES}"));
    }
    Ok(())
}

pub fn license_count() -> usize {
    ASSETS.iter().filter(|a| a.kind == "license-text").count()
}

/// Look up an asset by its stable id (used by driver bring-up in later phases).
pub fn asset_by_id(id: &str) -> Option<&'static wifit3_types::EmbeddedAsset> {
    ASSETS.iter().find(|a| a.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_counts_match_pinned_baseline() {
        assert_eq!(FIRMWARE_COUNT, 26);
        assert_eq!(CHIP_DATA_COUNT, 5);
        assert_eq!(LICENSE_COUNT, 6);
        assert_eq!(EMBEDDED_COUNT, 37);
        assert_eq!(ASSETS.len(), 37);
        assert!(self_check().is_ok());
    }

    #[test]
    fn rt2870_firmware_serves_all_six_ralink_drivers() {
        let asset = asset_by_id("fw:rt2870.bin").expect("rt2870.bin embedded");
        let consumers: &[&str] = &["rt2870", "rt3070", "rt3572", "rt5370", "rt5372", "rt5572"];
        assert_eq!(asset.consumers, consumers);
        assert_eq!(asset.size, 8192);
        assert_eq!(asset.license, "LICENCE.ralink-firmware.txt");
    }

    #[test]
    fn canonical_firmware_set_is_baseline_hybrid_phase13_1() {
        // LIVE-derived slices/renames are excluded (Phase 13.1 option C).
        let excluded = [
            "rt3070_fw.bin",
            "rt3072_fw.bin",
            "rt5370_fw.bin",
            "rt5372_fw.bin",
            "rt5572.bin",
            "mt7610e_linux-firmware.bin",
            "mt7610u_linux-firmware.bin",
            "mt7610u_pcap_body.bin",
            "mt7662_ilm.bin",
            "mt7662_dlm.bin",
            "mt7662_rom_patch_body.bin",
        ];
        for name in excluded {
            assert!(asset_by_id(&format!("fw:{name}")).is_none(), "{name} must not be embedded");
        }
        let mt7610e = asset_by_id("fw:mt7610e.bin").expect("mt7610e");
        let mt7610u = asset_by_id("fw:mt7610u.bin").expect("mt7610u");
        assert_eq!((mt7610e.size, mt7610e.license), (80_680, "LICENCE.mediatek"));
        assert_eq!((mt7610u.size, mt7610u.license), (80_288, "LICENCE.mediatek"));
        // LIVE's misnamed mt7610u_pcap_body.bin is mt7610e[32:].
        assert_eq!(mt7610e.bytes[32..].len(), 80_648);
        assert_eq!(asset_by_id("fw:mt7662.bin").expect("mt7662").size, 81_908);
        assert_eq!(asset_by_id("fw:mt7662_rom_patch.bin").expect("rom patch").size, 26_350);
        let used: HashSet<&str> = ASSETS
            .iter()
            .filter(|a| a.kind == "firmware" || a.kind == "chip-data")
            .map(|a| a.license)
            .collect();
        let emitted: HashSet<&str> = ASSETS
            .iter()
            .filter(|a| a.kind == "license-text")
            .map(|a| a.path.rsplit('/').next().unwrap_or(a.path))
            .collect();
        assert_eq!(used, emitted);
    }

    #[test]
    fn realtek_license_variants_are_distinct() {
        let old = asset_by_id("license:LICENCE.rtlwifi_firmware.v2010.txt");
        let new = asset_by_id("license:LICENCE.rtlwifi_firmware.v2025.txt");
        let old = old.expect("2010 text");
        let new = new.expect("2025 text");
        assert_ne!(old.sha256, new.sha256);
        assert_eq!(old.size, new.size);
        let fw8852a = asset_by_id("fw:rtw8852a_fw-1.bin").expect("8852a");
        let fw8822c = asset_by_id("fw:rtl8822c_fw_nic.bin").expect("8822c");
        assert_eq!(fw8852a.license, "LICENCE.rtlwifi_firmware.v2025.txt");
        assert_eq!(fw8822c.license, "LICENCE.rtlwifi_firmware.v2010.txt");
    }
}
