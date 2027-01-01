//! Batch 10.2 tests: deterministic emitters, exec-seam dry runs, classification.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::setup::linux::cmd;
use crate::setup::linux::elevate::{Escalation, ExecSeam, RunTerm};
use crate::setup::linux::rules::{
    blacklist_path, emit_blacklist_text, emit_udev_text, quote, rule_path, safe,
};
use crate::setup::target::SetupTarget;

static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial_guard() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn target(key: &str, ids: Vec<(u16, u16)>, hints: Vec<&str>) -> SetupTarget {
    SetupTarget {
        key: key.to_string(),
        description: format!("Chip {key}"),
        ids,
        module_hints: hints.iter().map(|h| h.to_string()).collect(),
        replug_after_modprobe: false,
    }
}

#[test]
fn paths_are_per_chipset_and_sanitized() {
    let _g = serial_guard();
    crate::setup::linux::rules::override_paths(None, None, None);
    assert_eq!(rule_path("ar9271"), "/etc/udev/rules.d/60-wifit3-ar9271.rules");
    assert_eq!(blacklist_path("ar9271"), "/etc/modprobe.d/wifit3-ar9271.conf");
    assert_eq!(blacklist_path("../evil"), "/etc/modprobe.d/wifit3----evil.conf");
    assert_eq!(safe("a b/c"), "a-b-c");
}

#[test]
fn quote_wraps_unsafe_paths() {
    let _g = serial_guard();
    assert_eq!(quote("safe-path"), "safe-path");
    assert_eq!(quote("/tmp/a b/x.conf"), "'/tmp/a b/x.conf'");
    assert_eq!(quote("it's"), "'it'\\''s'");
    assert_eq!(quote(""), "''");
}

#[test]
fn emit_udev_text_is_per_chipset() {
    let _g = serial_guard();
    let t = target("ar9271", vec![(0x0cf3, 0x9271)], vec![]);
    let text = emit_udev_text(&t, Some("sudo"), None);
    assert_eq!(text.matches("SUBSYSTEM==\"usb\"").count(), 1);
    assert!(text.contains("ATTR{idVendor}==\"0cf3\""));
    assert!(text.contains("GROUP=\"sudo\", MODE=\"0660\""));
    for line in text.lines() {
        if line.starts_with("SUBSYSTEM") {
            assert!(!line.contains('#'));
        }
    }
    let user_text = emit_udev_text(&t, None, Some("tester"));
    assert!(user_text.contains("OWNER=\"tester\", MODE=\"0600\""));
    assert!(!user_text.contains("GROUP="));
}

#[test]
fn emit_blacklist_text_blacklists_and_neutralizes() {
    let _g = serial_guard();
    let t = target("ar9271", vec![], vec![]);
    let text = emit_blacklist_text(&t, &["ath9k_htc".to_string()]);
    assert!(text.contains("blacklist ath9k_htc"));
    assert!(text.contains("install ath9k_htc /bin/true"));
}

#[test]
fn install_cmd_composes_every_step() {
    let _g = serial_guard();
    crate::setup::linux::rules::override_paths(None, None, None);
    let command = cmd::install_cmd(
        Some("/t/r.rules"),
        "ar9271",
        Some("/t/b.conf"),
        &["ath9k_htc".to_string()],
        Some("sudo"),
        None,
        Some("/dev/bus/usb/003/053"),
    );
    assert!(
        command.contains("install -m 0644 /t/r.rules /etc/udev/rules.d/60-wifit3-ar9271.rules")
    );
    assert!(command.contains("udevadm control --reload-rules"));
    assert!(command.contains("modprobe -r ath9k_htc"));
    assert!(command.contains("(chgrp sudo /dev/bus/usb/003/053 || true)"));
    assert!(command.contains("(chmod 0660 /dev/bus/usb/003/053 || true)"));
    let user_command = cmd::install_cmd(
        Some("/t/r.rules"),
        "ar9271",
        Some("/t/b.conf"),
        &[],
        None,
        Some("tester"),
        Some("/dev/bus/usb/003/053"),
    );
    assert!(user_command.contains("(chown tester /dev/bus/usb/003/053 || true)"));
    assert!(!user_command.contains("chgrp"));
}

#[test]
fn remove_cmd_deletes_pair_and_revokes_node_once() {
    let _g = serial_guard();
    crate::setup::linux::rules::override_paths(None, None, None);
    let command = cmd::remove_cmd(
        &["rt5372".to_string(), "rt2800usb".to_string()],
        Some("/dev/bus/usb/003/053"),
    );
    assert!(command.contains(rule_path("rt5372").as_str()));
    assert!(command.contains(blacklist_path("rt2800usb").as_str()));
    assert_eq!(command.matches("chown root:root").count(), 1);
}

struct FakeExec {
    calls: Arc<Mutex<Vec<String>>>,
    rc: i32,
    escalation: Option<Escalation>,
}

impl FakeExec {
    fn new(rc: i32) -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            rc,
            escalation: Some(Escalation {
                argv: vec!["/usr/bin/sudo".into(), "-n".into()],
                needs_terminal: false,
            }),
        }
    }
}

impl ExecSeam for FakeExec {
    fn run_privileged(&self, shell_cmd: &str, _escalation: &Escalation) -> i32 {
        self.calls.lock().unwrap().push(shell_cmd.to_string());
        self.rc
    }
    fn run_as_root(&self, shell_cmd: &str) -> i32 {
        self.calls.lock().unwrap().push(format!("root:{shell_cmd}"));
        self.rc
    }
    fn choose(&self) -> Option<Escalation> {
        self.escalation.clone()
    }
}

fn terminal_of(state: Arc<Mutex<usize>>, result: Option<i32>) -> Box<RunTerm<'static>> {
    Box::new(move |run| {
        *state.lock().unwrap() += 1;
        #[allow(clippy::manual_map)]
        match result {
            Some(value) => Some(value.max(run())),
            None => None,
        }
    })
}

#[test]
fn install_rule_dry_run_stages_cleans_up_and_classifies() {
    let _g = serial_guard();
    let udev = format!("{}/wt-udev", std::env::temp_dir().to_string_lossy());
    let modprobe = format!("{}/wt-modprobe", std::env::temp_dir().to_string_lossy());
    crate::setup::linux::rules::override_paths(None, Some(&udev), Some(&modprobe));
    std::fs::create_dir_all(&udev).unwrap();
    std::fs::create_dir_all(&modprobe).unwrap();
    let seam: &'static FakeExec = Box::leak(Box::new(FakeExec::new(0)));
    let calls = Arc::clone(&seam.calls);
    let handed = Arc::new(Mutex::new(0usize));
    let mut terminal: Box<crate::setup::linux::elevate::RunTerm<'_>> =
        terminal_of(Arc::clone(&handed), Some(0));
    let t = target("ar9271", vec![(0x0cf3, 0x9271)], vec!["ath9k_htc"]);
    let result =
        crate::setup::linux::install::install_rule(&t, seam, terminal.as_mut(), None, "linux")
            .expect("linux");
    assert!(result.ok);
    assert!(result.message.contains("replug"));
    let guard = calls.lock().unwrap();
    assert!(guard.iter().any(|c| c.contains("60-wifit3-ar9271.rules")));
    assert!(guard.iter().any(|c| c.contains("modprobe -r ath9k_htc")));
    drop(guard);
    let leftovers: Vec<PathBuf> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|path| {
            let text = path.to_string_lossy().to_string();
            text.contains("wifit3-") && text.contains("ar9271")
        })
        .collect();
    assert!(leftovers.is_empty(), "staged pair must be cleaned up");
}

#[test]
fn install_rule_declined_elevation_is_cancelled() {
    let _g = serial_guard();
    let seam: &'static FakeExec = Box::leak(Box::new(FakeExec::new(126)));
    let mut terminal: Box<crate::setup::linux::elevate::RunTerm<'_>> =
        terminal_of(Arc::new(Mutex::new(0)), Some(0));
    let t = target("ar9271", vec![(0x0cf3, 0x9271)], vec!["ath9k_htc"]);
    let result =
        crate::setup::linux::install::install_rule(&t, seam, terminal.as_mut(), None, "linux")
            .expect("linux");
    assert!(!result.ok);
    assert!(result.cancelled);
    assert!(result.message.contains("Authorization dismissed"));
}

#[test]
fn install_rule_failure_carries_manual_hint() {
    let _g = serial_guard();
    let seam: &'static FakeExec = Box::leak(Box::new(FakeExec::new(1)));
    let mut terminal: Box<crate::setup::linux::elevate::RunTerm<'_>> =
        terminal_of(Arc::new(Mutex::new(0)), Some(0));
    let t = target("ar9271", vec![(0x0cf3, 0x9271)], vec!["ath9k_htc"]);
    let result =
        crate::setup::linux::install::install_rule(&t, seam, terminal.as_mut(), None, "linux")
            .expect("linux");
    assert!(!result.ok);
    assert!(!result.cancelled);
    assert!(result.message.contains("exit 1"));
    assert!(result.detail.as_deref().unwrap_or("").contains("manually"));
}

#[test]
fn remove_rule_absent_is_benign_noop() {
    let _g = serial_guard();
    crate::setup::linux::rules::override_paths(None, None, None);
    let seam: &'static FakeExec = Box::leak(Box::new(FakeExec::new(0)));
    let mut terminal: Box<crate::setup::linux::elevate::RunTerm<'_>> =
        terminal_of(Arc::new(Mutex::new(0)), Some(0));
    let t = target("ar9271", vec![(0x0cf3, 0x9271)], vec![]);
    let result =
        crate::setup::linux::remove::remove_rule(&t, seam, terminal.as_mut(), None, &[], "linux")
            .expect("linux");
    assert!(result.ok);
    assert!(result.message.contains("Nothing to remove"));
}

#[test]
fn remove_rule_narrow_reports_residual_sibling() {
    let _g = serial_guard();
    let udev = format!("{}/wt-udev2", std::env::temp_dir().to_string_lossy());
    let modprobe = format!("{}/wt-modprobe2", std::env::temp_dir().to_string_lossy());
    crate::setup::linux::rules::override_paths(None, Some(&udev), Some(&modprobe));
    std::fs::create_dir_all(&udev).unwrap();
    std::fs::create_dir_all(&modprobe).unwrap();
    write_conf("rt5372", "Ralink RT5372", &["rt2800usb"]);
    write_conf("rt2800usb", "Ralink RT5572", &["rt2800usb"]);
    let seam: &'static FakeExec = Box::leak(Box::new(FakeExec::new(0)));
    let mut terminal: Box<crate::setup::linux::elevate::RunTerm<'_>> =
        terminal_of(Arc::new(Mutex::new(0)), Some(0));
    let t = target("rt5372", vec![(0x148f, 0x5572)], vec![]);
    let result =
        crate::setup::linux::remove::remove_rule(&t, seam, terminal.as_mut(), None, &[], "linux")
            .expect("linux");
    assert!(result.ok);
    assert!(result.message.contains("rt2800usb"));
    assert!(result.message.contains("blocked"));
    crate::setup::linux::rules::override_paths(None, None, None);
}

#[test]
fn remove_rule_wide_clears_the_family() {
    let _g = serial_guard();
    let udev = format!("{}/wt-udev3", std::env::temp_dir().to_string_lossy());
    let modprobe = format!("{}/wt-modprobe3", std::env::temp_dir().to_string_lossy());
    crate::setup::linux::rules::override_paths(None, Some(&udev), Some(&modprobe));
    std::fs::create_dir_all(&udev).unwrap();
    std::fs::create_dir_all(&modprobe).unwrap();
    write_conf("rt5372", "Ralink RT5372", &["rt2800usb"]);
    write_conf("rt2800usb", "Ralink RT5572", &["rt2800usb"]);
    let seam: &'static FakeExec = Box::leak(Box::new(FakeExec::new(0)));
    let mut terminal: Box<crate::setup::linux::elevate::RunTerm<'_>> =
        terminal_of(Arc::new(Mutex::new(0)), Some(0));
    let t = target("rt5372", vec![(0x148f, 0x5572)], vec![]);
    let result = crate::setup::linux::remove::remove_rule(
        &t,
        seam,
        terminal.as_mut(),
        None,
        &["rt2800usb".to_string()],
        "linux",
    )
    .expect("linux");
    assert!(result.ok);
    assert!(result.message.to_lowercase().contains("replug"));
    assert!(!result.message.contains("blocked"));
    crate::setup::linux::rules::override_paths(None, None, None);
}

fn write_conf(key: &str, description: &str, modules: &[&str]) {
    let mut lines =
        vec![format!("# wifit3 hands {description} ({key}) to userland"), String::new()];
    for module in modules {
        lines.push(format!("blacklist {module}"));
        lines.push(format!("install {module} /bin/true"));
    }
    let path = crate::setup::linux::rules::blacklist_path(key);
    std::fs::write(path, lines.join("\n") + "\n").unwrap();
}
