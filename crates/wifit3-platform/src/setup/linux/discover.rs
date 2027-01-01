//! Live kernel-module discovery from sysfs and `modprobe -R`.
//!
//! Mirrors the baseline `_matching_usb_dirs` / `_bound_modules` /
//! `_card_modaliases` / `_resolve_via_modalias`: the module list is discovered live
//! from the plugged-in card (sysfs bound-driver ∪ `modprobe -R` on its modalias),
//! so it reflects what is actually installed rather than a hand-list that rots.

use std::path::{Path, PathBuf};

use crate::setup::linux::rules::{NEVER_BLACKLIST, SYSFS_USB};
use crate::setup::target::SetupTarget;

fn read_text(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|text| text.trim().to_string())
}

/// The sysfs device dirs whose idVendor:idProduct is in `ids`.
pub fn matching_usb_dirs(ids: &[(u16, u16)]) -> Vec<PathBuf> {
    let base = PathBuf::from(SYSFS_USB);
    if !base.exists() {
        return Vec::new();
    }
    let want: Vec<(String, String)> =
        ids.iter().map(|(v, p)| (format!("{v:04x}"), format!("{p:04x}"))).collect();
    let Ok(entries) = std::fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        let Some(vid) = read_text(&dir.join("idVendor")) else {
            continue;
        };
        let Some(pid) = read_text(&dir.join("idProduct")) else {
            continue;
        };
        if want.contains(&(vid.to_lowercase(), pid.to_lowercase())) {
            out.push(dir);
        }
    }
    out
}

/// The kernel driver(s) currently bound to the card's interfaces.
pub fn bound_modules(ids: &[(u16, u16)]) -> Vec<String> {
    let mut mods: Vec<String> = Vec::new();
    for dir in matching_usb_dirs(ids) {
        let name = dir.file_name().unwrap_or_default().to_string_lossy().to_string();
        let Ok(interfaces) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut matches: Vec<PathBuf> = Vec::new();
        for entry in interfaces.flatten() {
            let path = entry.path();
            let Some(text) = path.file_name().unwrap_or_default().to_str() else {
                continue;
            };
            if text.starts_with(&format!("{name}:")) {
                matches.push(path);
            }
        }
        matches.sort();
        for intf in matches {
            let link = intf.join("driver");
            let Ok(metadata) = std::fs::symlink_metadata(&link) else {
                continue;
            };
            if !metadata.file_type().is_symlink() {
                continue;
            }
            if let Ok(target) = std::fs::read_link(&link) {
                if let Some(basename) = target.file_name().and_then(|n| n.to_str()) {
                    if !mods.iter().any(|m| m == basename) {
                        mods.push(basename.to_string());
                    }
                }
                let modlink = link.join("module");
                if let Ok(modmeta) = std::fs::symlink_metadata(&modlink) {
                    if modmeta.file_type().is_symlink() {
                        if let Ok(modtarget) = std::fs::read_link(&modlink) {
                            if let Some(basename) = modtarget.file_name().and_then(|n| n.to_str()) {
                                if !mods.iter().any(|m| m == basename) {
                                    mods.push(basename.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    mods
}

/// Every modalias for a matching card: device-level and per-interface.
pub fn card_modaliases(ids: &[(u16, u16)]) -> Vec<String> {
    let mut out = Vec::new();
    for dir in matching_usb_dirs(ids) {
        if let Some(alias) = read_text(&dir.join("modalias")) {
            if !alias.is_empty() && !out.contains(&alias) {
                out.push(alias);
            }
        }
        let name = dir.file_name().unwrap_or_default().to_string_lossy().to_string();
        let Ok(interfaces) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut matches: Vec<PathBuf> = Vec::new();
        for entry in interfaces.flatten() {
            let path = entry.path();
            let Some(text) = path.file_name().unwrap_or_default().to_str() else {
                continue;
            };
            if text.starts_with(&format!("{name}:")) {
                matches.push(path);
            }
        }
        matches.sort();
        for intf in matches {
            if let Some(alias) = read_text(&intf.join("modalias")) {
                if !alias.is_empty() && !out.contains(&alias) {
                    out.push(alias);
                }
            }
        }
    }
    out
}

/// Every module that could claim this card per the installed alias table.
pub fn resolve_via_modalias(ids: &[(u16, u16)]) -> Vec<String> {
    if find_in_path("modprobe").is_none() {
        return Vec::new();
    }
    let mut mods: Vec<String> = Vec::new();
    for alias in card_modaliases(ids) {
        let Ok(output) =
            crate::run_with_timeout("modprobe", &["-R", &alias], std::time::Duration::from_secs(5))
        else {
            continue;
        };
        for token in output.stdout.split_whitespace() {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if !mods.iter().any(|m| m == token) {
                mods.push(token.to_string());
            }
        }
    }
    mods
}

/// Find `name` on PATH the way `shutil.which` does.
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let Ok(paths) = std::env::var("PATH") else {
        return None;
    };
    for dir in paths.split(':') {
        if dir.is_empty() {
            continue;
        }
        let candidate = PathBuf::from(dir).join(name);
        if candidate.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let Ok(metadata) = std::fs::metadata(&candidate) {
                    if metadata.mode() & 0o111 != 0 {
                        return Some(candidate);
                    }
                }
            }
            #[cfg(not(unix))]
            {
                return Some(candidate);
            }
        }
    }
    None
}

/// Is a real kernel Wi-Fi driver bound to this card (i.e. it is tainted)?
pub fn kernel_driver_bound(ids: &[(u16, u16)]) -> bool {
    bound_modules(ids).iter().any(|module| !NEVER_BLACKLIST.contains(&module.as_str()))
}

/// The module name(s) to blacklist for `target`.
pub fn discover_kernel_modules(target: &SetupTarget) -> Vec<String> {
    let ids = &target.ids;
    let mut mods = bound_modules(ids);
    for module in resolve_via_modalias(ids) {
        if !mods.contains(&module) {
            mods.push(module);
        }
    }
    for hint in &target.module_hints {
        if !hint.is_empty() && !mods.contains(hint) {
            mods.push(hint.clone());
        }
    }
    let cleaned: Vec<String> =
        mods.into_iter().filter(|module| !NEVER_BLACKLIST.contains(&module.as_str())).collect();
    let mut cleaned = cleaned;
    cleaned.sort();
    cleaned.dedup();
    cleaned
}
