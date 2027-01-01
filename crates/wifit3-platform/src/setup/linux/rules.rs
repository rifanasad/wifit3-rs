//! Per-chipset file naming and the deterministic rule/blacklist emitters.
//!
//! Mirrors the baseline `wifit3.setup.linux` emitters: the udev access rule
//! grants every VID:PID this driver claims to the admin group (or the user
//! outside sudo/wheel), and the modprobe blacklist closes `blacklist` plus
//! `install … /bin/true` so nothing pulls the kernel driver back in.

pub const RULE_DIR: &str = "/etc/udev/rules.d";
pub const BLACKLIST_DIR: &str = "/etc/modprobe.d";
pub const SYSFS_USB: &str = "/sys/bus/usb/devices";

use std::sync::{Mutex, OnceLock};

struct Overrides {
    sysfs: Option<String>,
    rule: Option<String>,
    blacklist: Option<String>,
}

static OVERRIDES: OnceLock<Mutex<Overrides>> = OnceLock::new();

fn overrides() -> &'static Mutex<Overrides> {
    OVERRIDES.get_or_init(|| Mutex::new(Overrides { sysfs: None, rule: None, blacklist: None }))
}

/// Test seam: repoint the platform dirs without touching /etc or /sys.
pub fn override_paths(sysfs: Option<&str>, rule: Option<&str>, blacklist: Option<&str>) {
    let mut guard = overrides().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.sysfs = sysfs.map(str::to_string);
    guard.rule = rule.map(str::to_string);
    guard.blacklist = blacklist.map(str::to_string);
}

pub fn rule_dir() -> String {
    overrides()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .rule
        .clone()
        .unwrap_or_else(|| RULE_DIR.to_string())
}

pub fn blacklist_dir() -> String {
    overrides()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .blacklist
        .clone()
        .unwrap_or_else(|| BLACKLIST_DIR.to_string())
}

pub fn sysfs_dir() -> String {
    overrides()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .sysfs
        .clone()
        .unwrap_or_else(|| SYSFS_USB.to_string())
}

/// The shared mac80211/cfg80211 stack (and usbfs) must never land in a blacklist.
pub const NEVER_BLACKLIST: &[&str] = &[
    "usbcore",
    "usbfs",
    "usbhid",
    "rfkill",
    "mac80211",
    "cfg80211",
    "ath",
    "ath9k_common",
    "ath9k_hw",
    "btusb",
    "bluetooth",
    "btrtl",
    "btintel",
    "btbcm",
    "btmtk",
];

pub const REMOVED_MSG: &str = "Removed the udev rule + blocklist for this chipset. Replug the card to restore its normal \
     Wi-Fi driver.";
pub const REPLUG_MSG: &str =
    "udev rule + blocklist installed. Unplug and replug the card, then press START.";

use crate::setup::target::SetupTarget;

/// The per-chipset access rule: every VID:PID this driver claims, granted to
/// `group`, else to `user`.
pub fn emit_udev_text(target: &SetupTarget, group: Option<&str>, user: Option<&str>) -> String {
    let access = match group {
        Some(name) => format!("GROUP=\"{name}\", MODE=\"0660\""),
        None => format!("OWNER=\"{}\", MODE=\"0600\"", user.unwrap_or("root")),
    };
    let mut lines = vec![
        format!("# wifit3 device-access rule: {} ({})", target.description, target.key),
        String::new(),
    ];
    let mut seen: Vec<(u16, u16)> = Vec::new();
    for &(vid, pid) in &target.ids {
        if seen.contains(&(vid, pid)) {
            continue;
        }
        seen.push((vid, pid));
        lines.push(format!(
            "SUBSYSTEM==\"usb\", ATTR{{idVendor}}==\"{vid:04x}\", ATTR{{idProduct}}==\"{pid:04x}\", {access}"
        ));
    }
    lines.join("\n") + "\n"
}

/// The per-chipset modprobe blacklist; `install … /bin/true` closes the loads
/// `blacklist` alone misses.
pub fn emit_blacklist_text(target: &SetupTarget, modules: &[String]) -> String {
    let mut lines = vec![
        format!("# wifit3 hands {} ({}) to userland", target.description, target.key),
        "# Stops the kernel driver binding + uploading firmware (which taints the cold-boot state"
            .to_string(),
        "# the wifit3 port replays). Delete this file (uninstall) to return the card to normal."
            .to_string(),
        String::new(),
    ];
    for module in modules {
        lines.push(format!("blacklist {module}"));
        lines.push(format!("install {module} /bin/true"));
    }
    lines.join("\n") + "\n"
}

/// Filename-safe chipset key.
pub fn safe(key: &str) -> String {
    let cleaned: String = key
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '_' || c == '-' { c } else { '-' })
        .collect();
    if cleaned.is_empty() { "chip".to_string() } else { cleaned }
}

pub fn rule_path(key: &str) -> String {
    // 60- sorts after 50-udev-default so our GROUP/MODE wins.
    format!("{}/60-wifit3-{}.rules", rule_dir(), safe(key))
}

pub fn blacklist_path(key: &str) -> String {
    format!("{}/wifit3-{}.conf", blacklist_dir(), safe(key))
}

/// Shell-quote one path fragment the way `shlex.quote` does.
pub fn quote(text: &str) -> String {
    if text.is_empty() {
        return "''".to_string();
    }
    let safe_chars = text.chars().all(|c| {
        c.is_alphanumeric()
            || matches!(c, '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '_' | '-')
    });
    if safe_chars { text.to_string() } else { format!("'{}'", text.replace('\'', "'\\''")) }
}
