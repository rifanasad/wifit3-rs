//! The per-chipset setup target: one opt-in unit for the privileged setup flow.
//!
//! Mirrors `wifit3.setup.__init__`: the unit is a *driver* (= chipset), not a
//! single physical device, because the modprobe blacklist is module-granular.
//! `key` names the per-chipset rule/blacklist file pair.

/// One opt-in unit for the Zadig-style hand-wifit3-this-chipset flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupTarget {
    pub key: String,
    pub description: String,
    pub ids: Vec<(u16, u16)>,
    pub module_hints: Vec<String>,
    pub replug_after_modprobe: bool,
}

/// The `SetupTarget` for the driver that claims `vid:pid`, or None.
///
/// Live module discovery (sysfs / `modprobe -R`) is authoritative at install
/// time; the driver's optional conflicting-module hints ride along as fallback.
/// The per-chip driver attributes (`CONFLICTING_LINUX_MODULES`,
/// `LINUX_REPLUG_AFTER_MODPROBE`) are ported with the chipset drivers
/// (Phases 4-6), so both stay empty here until then: a plugged card still
/// resolves live, only the unplugged degenerate path loses its hint fallback.
pub fn target_for_vidpid(vid: u16, pid: u16) -> Option<SetupTarget> {
    let claim = crate::device::registry::supported_identity(vid, pid)?;
    let key = claim.key.to_string();
    let description = claim.identity.description();
    let ids: Vec<(u16, u16)> = crate::device::registry::supported_map()
        .iter()
        .filter(|(_, other)| other.key == claim.key)
        .map(|(slot, _)| *slot)
        .collect();
    let mut ids = ids;
    ids.sort_unstable();
    ids.dedup();
    Some(SetupTarget {
        key,
        description,
        ids,
        module_hints: Vec::new(),
        replug_after_modprobe: false,
    })
}
