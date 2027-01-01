//! `remove_rule`: return a chipset (and wide-radius siblings) to the kernel.
//!
//! Mirrors the baseline narrow/wide classification: the success message names
//! residual blockers when a sibling we are *not* removing still holds the shared
//! module, and a dismissed authorization leaves the rules installed.

use std::path::PathBuf;

use crate::setup::base::SetupResult;
use crate::setup::linux::SetupError;
use crate::setup::linux::cmd;
use crate::setup::linux::elevate::RunTerm;
use crate::setup::linux::rules::{REMOVED_MSG, blacklist_path, rule_path};
use crate::setup::linux::uninstall::{dedupe, modules_in_conf, residual_blocked};
use crate::setup::target::SetupTarget;

pub fn remove_rule<'a>(
    target: &SetupTarget,
    seam: &'a dyn crate::setup::linux::elevate::ExecSeam,
    run_with_terminal: &mut RunTerm<'a>,
    node: Option<&str>,
    also_keys: &[String],
    platform: &str,
) -> Result<SetupResult, SetupError> {
    if platform != "linux" {
        return Err(SetupError::NotLinux);
    }
    let keys = dedupe(&[vec![target.key.clone()], also_keys.to_vec()].concat());
    let any_installed = keys.iter().any(|key| {
        PathBuf::from(rule_path(key)).exists() || PathBuf::from(blacklist_path(key)).exists()
    });
    if !any_installed {
        return Ok(SetupResult {
            ok: true,
            cancelled: false,
            detail: Some(rule_path(&target.key)),
            message: "No wifit3 rules installed for this chipset. Nothing to remove.".to_string(),
            wdi_code: None,
        });
    }

    let own_path = PathBuf::from(blacklist_path(&target.key));
    let own_modules = if own_path.exists() { modules_in_conf(&own_path) } else { Vec::new() };
    let removed_keys: Vec<String> =
        keys.iter().map(|k| crate::setup::linux::rules::safe(k)).collect();

    let command = cmd::remove_cmd(&keys, node);
    if unsafe { libc::geteuid() == 0 } {
        let rc = seam.run_as_root(&command);
        if rc == 0 {
            return Ok(after_ok(target, &own_modules, &removed_keys));
        }
        return Ok(SetupResult {
            ok: false,
            cancelled: false,
            detail: Some(rule_path(&target.key)),
            message: format!("Couldn't remove the udev rule + blocklist (exit {rc})."),
            wdi_code: None,
        });
    }
    let Some(escalation) = seam.choose() else {
        let rmpaths: Vec<String> =
            keys.iter().flat_map(|key| vec![rule_path(key), blacklist_path(key)]).collect();
        let quoted: Vec<String> =
            rmpaths.iter().map(|p| crate::setup::linux::rules::quote(p)).collect();
        return Ok(SetupResult {
            ok: false,
            cancelled: false,
            detail: Some(format!(
                "sudo rm -f {} && sudo udevadm control --reload-rules",
                quoted.join(" ")
            )),
            message:
                "No graphical elevator (pkexec/sudo) found to remove the udev rule + blocklist."
                    .to_string(),
            wdi_code: None,
        });
    };
    let rc = crate::setup::linux::elevate::elevate(
        &command,
        &escalation,
        &format!("removing the udev rule + modprobe blocklist for {}", target.description),
        seam,
        run_with_terminal,
    );
    let Some(rc) = rc else {
        return Ok(SetupResult {
            ok: false,
            cancelled: false,
            detail: Some(rule_path(&target.key)),
            message: "Couldn't hand the terminal over for the password prompt.".to_string(),
            wdi_code: None,
        });
    };
    if rc == 0 {
        return Ok(after_ok(target, &own_modules, &removed_keys));
    }
    if rc == 126 || rc == 130 {
        return Ok(SetupResult {
            ok: false,
            cancelled: true,
            detail: None,
            message: "Authorization dismissed. The udev rule + blocklist are still installed."
                .to_string(),
            wdi_code: None,
        });
    }
    Ok(SetupResult {
        ok: false,
        cancelled: false,
        detail: Some(rule_path(&target.key)),
        message: format!("Couldn't remove the udev rule + blocklist (exit {rc})."),
        wdi_code: None,
    })
}

fn after_ok(target: &SetupTarget, own_modules: &[String], removed_keys: &[String]) -> SetupResult {
    let residual = residual_blocked(own_modules, removed_keys);
    let detail = rule_path(&target.key);
    if residual.is_empty() {
        SetupResult {
            ok: true,
            cancelled: false,
            detail: Some(detail),
            message: REMOVED_MSG.to_string(),
            wdi_code: None,
        }
    } else {
        let mods: Vec<String> = {
            let mut sorted: Vec<String> = residual.iter().map(|(m, _)| m.clone()).collect();
            sorted.sort();
            sorted
        };
        let blockers: Vec<String> =
            residual.iter().flat_map(|(_, who)| who.clone()).collect::<Vec<String>>();
        let mut unique_blockers = dedupe(&blockers);
        unique_blockers.sort();
        SetupResult {
            ok: true,
            cancelled: false,
            detail: Some(detail),
            message: format!(
                "Removed wifit3's rules for this card. Kernel module(s) {} stay blocked by chipset(s) {} still handed to wifit3. Uninstall those too to fully restore this card. Replug to apply.",
                mods.join(", "),
                unique_blockers.join(", ")
            ),
            wdi_code: None,
        }
    }
}
