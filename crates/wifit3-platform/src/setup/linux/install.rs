//! `install_rule`: stage the pair, elevate once, classify the outcome.
//!
//! Mirrors the baseline classification: success hands the replug message,
//! 126/130 is a dismissed authorization (cancelled), anything else is a failure
//! with the manual-install hint as detail.

use crate::setup::base::SetupResult;
use crate::setup::linux::cmd;
use crate::setup::linux::elevate::{RunTerm, manual_hint, stage};
use crate::setup::linux::rules::{blacklist_path, safe};
use crate::setup::linux::{SetupError, access_group, current_user, discover};
use crate::setup::target::SetupTarget;

pub fn install_rule<'a>(
    target: &SetupTarget,
    seam: &'a dyn crate::setup::linux::elevate::ExecSeam,
    run_with_terminal: &mut RunTerm<'a>,
    node: Option<&str>,
    platform: &str,
) -> Result<SetupResult, SetupError> {
    if platform != "linux" {
        return Err(SetupError::NotLinux);
    }
    let modules = discover::discover_kernel_modules(target);
    let is_root = unsafe { libc::geteuid() == 0 };
    let group = if is_root { None } else { access_group() };
    let user = if is_root || group.is_some() { None } else { Some(current_user()) };

    let rule_text = if is_root {
        None
    } else {
        Some(crate::setup::linux::rules::emit_udev_text(target, group.as_deref(), user.as_deref()))
    };
    let blacklist_text =
        if modules.is_empty() { None } else { Some(emit_blacklist(target, &modules)) };

    let tmp_rule = stage(&format!("wifit3-{}.rules", safe(&target.key)), rule_text.as_deref());
    let tmp_blacklist =
        stage(&format!("wifit3-{}.conf", safe(&target.key)), blacklist_text.as_deref());
    let Some(tmp_rule) = tmp_rule else {
        if let Some(tmp) = &tmp_blacklist {
            let _ = std::fs::remove_file(tmp);
        }
        return Ok(SetupResult::simple(false, "Couldn't stage the setup files."));
    };

    let command = cmd::install_cmd(
        Some(&tmp_rule),
        &target.key,
        tmp_blacklist.as_deref(),
        &modules,
        group.as_deref(),
        user.as_deref(),
        node,
    );
    let outcome = run_installed(command, target, seam, is_root, &modules, run_with_terminal);
    let _ = std::fs::remove_file(&tmp_rule);
    if let Some(tmp) = &tmp_blacklist {
        let _ = std::fs::remove_file(tmp);
    }
    outcome
}

fn emit_blacklist(target: &SetupTarget, modules: &[String]) -> String {
    crate::setup::linux::rules::emit_blacklist_text(target, modules)
}

fn run_installed<'a>(
    command: String,
    target: &SetupTarget,
    seam: &'a dyn crate::setup::linux::elevate::ExecSeam,
    is_root: bool,
    modules: &[String],
    run_with_terminal: &mut RunTerm<'a>,
) -> Result<SetupResult, SetupError> {
    if is_root {
        let rc = seam.run_as_root(&command);
        return Ok(classify(rc, target, modules));
    }
    let Some(escalation) = seam.choose() else {
        return Ok(SetupResult {
            ok: false,
            cancelled: false,
            detail: Some(manual_hint(&target.key)),
            message:
                "No graphical elevator (pkexec/sudo) found to install the udev rule + blocklist."
                    .to_string(),
            wdi_code: None,
        });
    };
    let rc = crate::setup::linux::elevate::elevate(
        &command,
        &escalation,
        &format!("installing the udev rule + modprobe blocklist for {}", target.description),
        seam,
        run_with_terminal,
    );
    let Some(rc) = rc else {
        return Ok(SetupResult {
            ok: false,
            cancelled: false,
            detail: Some(manual_hint(&target.key)),
            message: "Couldn't hand the terminal over for the password prompt.".to_string(),
            wdi_code: None,
        });
    };
    Ok(classify(rc, target, modules))
}

fn classify(rc: i32, target: &SetupTarget, modules: &[String]) -> SetupResult {
    if rc == 0 {
        let detail = if modules.is_empty() {
            "Couldn't determine the kernel module to blacklist. The card may be re-grabbed on replug. Tell us the chipset so we can add a fallback hint.".to_string()
        } else {
            blacklist_path(&target.key)
        };
        SetupResult {
            ok: true,
            cancelled: false,
            detail: Some(detail),
            message: crate::setup::linux::rules::REPLUG_MSG.to_string(),
            wdi_code: None,
        }
    } else if rc == 126 || rc == 130 {
        SetupResult {
            ok: false,
            cancelled: true,
            detail: None,
            message: "Authorization dismissed. The udev rule + blocklist were not installed."
                .to_string(),
            wdi_code: None,
        }
    } else {
        SetupResult {
            ok: false,
            cancelled: false,
            detail: Some(manual_hint(&target.key)),
            message: format!("Couldn't install the udev rule + blocklist (exit {rc})."),
            wdi_code: None,
        }
    }
}
