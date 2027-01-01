//! Uninstall planning: shared-module reference counting across wifit3's own files.
//!
//! Mirrors the baseline: modprobe unions every modprobe.d conf, so a module
//! stays blacklisted while any wifit3 conf still lists it. We never compute
//! "what to unblacklist"; we read across our own files to tell the user which
//! sibling still blocks a card and offer a wide uninstall. Only ever our own
//! `wifit3-*` files are read or deleted.

use std::path::{Path, PathBuf};

use crate::setup::linux::rules::{blacklist_path, rule_path};
use crate::setup::target::SetupTarget;

/// Another installed wifit3 chipset whose blacklist shares >=1 kernel module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingConf {
    pub key: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallPlan {
    pub key: String,
    pub siblings: Vec<SiblingConf>,
    pub has_own_files: bool,
}

impl UninstallPlan {
    pub fn removable(&self) -> bool {
        self.has_own_files || !self.siblings.is_empty()
    }
}

/// The kernel modules a wifit3 blacklist conf blocks: its `blacklist <mod>` lines.
pub fn modules_in_conf(path: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut mods = Vec::new();
    for line in text.lines() {
        let stripped = line.trim();
        if let Some(rest) = stripped.strip_prefix("blacklist ") {
            let name = rest.trim().to_string();
            if !name.is_empty() && !mods.contains(&name) {
                mods.push(name);
            }
        }
    }
    mods
}

/// Every installed wifit3 blacklist conf, keyed by its filename-safe chipset key.
pub fn installed_blacklist_confs() -> Vec<(String, PathBuf)> {
    let base = PathBuf::from(crate::setup::linux::rules::blacklist_dir());
    let Ok(entries) = std::fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(rest) = name.strip_prefix("wifit3-").and_then(|r| r.strip_suffix(".conf")) {
            out.push((rest.to_string(), path));
        }
    }
    out.sort();
    out
}

/// Recover the human chipset label from a conf's header comment.
pub fn desc_from_conf(path: &Path) -> Option<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return None;
    };
    for line in text.lines() {
        let stripped = line.trim();
        let Some(fields) = hands_fields(stripped) else {
            continue;
        };
        return Some(fields.0);
    }
    None
}

fn hands_fields(line: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix("# wifit3 hands ")?;
    let inner = rest.strip_suffix(" to userland")?;
    let open = inner.rfind(" (")?;
    let desc = inner[..open].trim().to_string();
    let key_part = &inner[open + 2..];
    let key = key_part.strip_suffix(')')?.trim().to_string();
    Some((desc, key))
}

/// The wifit3 chipset keys whose blacklist conf blocks `module`.
pub fn confs_blacklisting(module: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for (key, path) in installed_blacklist_confs() {
        if modules_in_conf(&path).iter().any(|m| m == module) {
            keys.push(key);
        }
    }
    keys.sort();
    keys
}

/// The kernel modules `target` blocks: its own conf if installed, else live discovery.
pub fn target_modules(target: &SetupTarget) -> Vec<String> {
    let own = PathBuf::from(blacklist_path(&target.key));
    if own.exists() {
        return modules_in_conf(&own);
    }
    crate::setup::linux::discover::discover_kernel_modules(target)
}

/// What removing `target` entails.
pub fn plan_uninstall(target: &SetupTarget) -> UninstallPlan {
    let own_modules = target_modules(target);
    let self_key = crate::setup::linux::rules::safe(&target.key);
    let mut siblings = Vec::new();
    for (key, path) in installed_blacklist_confs() {
        if key == self_key {
            continue;
        }
        let shared = modules_in_conf(&path).iter().any(|m| own_modules.contains(m));
        if shared {
            let description = desc_from_conf(&path).unwrap_or_else(|| key.clone());
            siblings.push(SiblingConf { key, description });
        }
    }
    let has_own = PathBuf::from(blacklist_path(&target.key)).exists()
        || PathBuf::from(rule_path(&target.key)).exists();
    UninstallPlan { key: target.key.clone(), siblings, has_own_files: has_own }
}

/// After removing `removed_keys`, which modules stay blocked and by whom.
pub fn residual_blocked(
    own_modules: &[String],
    removed_keys: &[String],
) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    if own_modules.is_empty() {
        return out;
    }
    for (key, path) in installed_blacklist_confs() {
        if removed_keys.contains(&key) {
            continue;
        }
        for module in modules_in_conf(&path) {
            if own_modules.contains(&module) {
                match out.iter_mut().find(|(m, _)| m == &module) {
                    Some(entry) => {
                        if !entry.1.contains(&key) {
                            entry.1.push(key.clone());
                        }
                    }
                    None => out.push((module, vec![key.clone()])),
                }
            }
        }
    }
    out
}

/// Dedupe keys preserving order.
pub fn dedupe(keys: &[String]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for key in keys {
        if !seen.contains(key) {
            seen.push(key.clone());
        }
    }
    seen
}
