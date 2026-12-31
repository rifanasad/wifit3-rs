//! The privileged shell builders: one elevation prompt composes every step.
//!
//! Mirrors the baseline `_install_cmd` / `_remove_cmd`; every interpolated value
//! is shell-quoted because the string is handed to `sh -c`.

use crate::setup::linux::rules::{blacklist_path, quote, rule_path};

pub fn install_cmd(
    tmp_rule: Option<&str>,
    key: &str,
    tmp_blacklist: Option<&str>,
    modules: &[String],
    group: Option<&str>,
    user: Option<&str>,
    node: Option<&str>,
) -> String {
    let mut steps: Vec<String> = Vec::new();
    if let Some(tmp_rule) = tmp_rule {
        steps.push(format!("install -m 0644 {} {}", quote(tmp_rule), quote(&rule_path(key))));
    }
    if let Some(tmp_blacklist) = tmp_blacklist {
        steps.push(format!(
            "install -m 0644 {} {}",
            quote(tmp_blacklist),
            quote(&blacklist_path(key))
        ));
    }
    steps.push("udevadm control --reload-rules".to_string());
    if !modules.is_empty() {
        let mods: Vec<String> = modules.iter().map(|m| quote(m)).collect();
        steps.push(format!("(modprobe -r {} 2>/dev/null || true)", mods.join(" ")));
    }
    if let (Some(group), Some(node)) = (group, node) {
        steps.push(format!("(chgrp {} {} || true)", quote(group), quote(node)));
        steps.push(format!("(chmod 0660 {} || true)", quote(node)));
    } else if let (Some(user), Some(node)) = (user, node) {
        steps.push(format!("(chown {} {} || true)", quote(user), quote(node)));
        steps.push(format!("(chmod 0600 {} || true)", quote(node)));
    }
    steps.join(" && ")
}

pub fn remove_cmd(keys: &[String], node: Option<&str>) -> String {
    let mut paths: Vec<String> = Vec::new();
    for key in keys {
        paths.push(quote(&rule_path(key)));
        paths.push(quote(&blacklist_path(key)));
    }
    let mut steps = vec![format!("rm -f {}", paths.join(" "))];
    steps.push("udevadm control --reload-rules".to_string());
    if let Some(node) = node {
        steps.push(format!("(chown root:root {} 2>/dev/null || true)", quote(node)));
    }
    steps.join(" && ")
}
