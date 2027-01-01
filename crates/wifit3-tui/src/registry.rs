//! The frozen 18-screen registry (plan §28.2) and its headless mount probe.
//!
//! The inventory itself is frozen; this module only re-locates it out of the
//! crate root. [`mount_all_headless`] validates the registry and maps each
//! entry to a [`HeadlessMount`] without a terminal or hardware.

use std::collections::HashSet;

use crate::SCREEN_COUNT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenSpec {
    pub id: &'static str,
    pub rust_component: &'static str,
    pub baseline_components: &'static [&'static str],
    pub title: &'static str,
    pub phase: &'static str,
}

#[rustfmt::skip]
pub static SCREENS: &[ScreenSpec] = &[
    ScreenSpec {
        id: "splash",
        rust_component: "SplashScreen",
        baseline_components: &["SplashView"],
        title: "Splash / devices",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "scanner",
        rust_component: "ScannerScreen",
        baseline_components: &["ScannerView"],
        title: "Scanner",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "focus",
        rust_component: "FocusScreen",
        baseline_components: &["FocusViewV2", "screen.py"],
        title: "Focus",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "campaign-controls",
        rust_component: "CampaignControlPanel",
        baseline_components: &["campaign_controls.py"],
        title: "Campaign controls",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "clients",
        rust_component: "ClientList",
        baseline_components: &["clients_list.py"],
        title: "Clients",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "packet-dashboard",
        rust_component: "PacketDashboard",
        baseline_components: &["packet_dashboard.py"],
        title: "Packet dashboard",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "endpoint-cards",
        rust_component: "EndpointCards",
        baseline_components: &["card_endpoint.py", "router_endpoint.py"],
        title: "Endpoint cards",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "target-dialogs",
        rust_component: "TargetDialogs",
        baseline_components: &["decloak_modal.py", "eviltwin_modal.py"],
        title: "Target dialogs",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "action-dialogs",
        rust_component: "ActionDialogs",
        baseline_components: &["tx_picker.py", "verify_menu.py"],
        title: "Action dialogs",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "vault",
        rust_component: "VaultScreen",
        baseline_components: &["VaultDrawer"],
        title: "Vault",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "table-components",
        rust_component: "TableComponents",
        baseline_components: &["table.py", "rows.py", "item.py", "key_row.py"],
        title: "Table components",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "capture-detail",
        rust_component: "CaptureDetailView",
        baseline_components: &["handshakes.py", "hashlines.py", "sae_commits.py"],
        title: "Capture detail",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "job-monitor",
        rust_component: "JobMonitor",
        baseline_components: &["job_pane.py", "global_tracker.py"],
        title: "Job monitor",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "credential-modals",
        rust_component: "CredentialModals",
        baseline_components: &["add_credential.py", "import_results.py", "confirm.py"],
        title: "Credential modals",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "settings-modals",
        rust_component: "SettingsModals",
        baseline_components: &["pref.py", "nickname.py", "path_picker.py"],
        title: "Settings and pickers",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "device-dialogs",
        rust_component: "DeviceDialogs",
        baseline_components: &[
            "bringup_progress.py",
            "setup_error.py",
            "replug.py",
            "confirm_install.py",
            "confirm_uninstall.py",
            "new_device.py",
        ],
        title: "Device setup dialogs",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "theme-widgets",
        rust_component: "ThemeWidgets",
        baseline_components: &[
            "themes.py",
            "colors.py",
            "ansi_art.py",
            "signal_bar.py",
            "wiffy.py",
            "toasts.py",
        ],
        title: "Theme and widgets",
        phase: "phase-11",
    },
    ScreenSpec {
        id: "log-widgets",
        rust_component: "LogWidgets",
        baseline_components: &[
            "clipboard.py",
            "selectable_rich_log.py",
            "capture_log.py",
            "pmkid_log.py",
            "eapol_aggregate.py",
        ],
        title: "Log and detail widgets",
        phase: "phase-11",
    },
];

/// Result of mounting one screen against the headless backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadlessMount {
    pub screen: &'static str,
    pub title: &'static str,
    pub rust_component: &'static str,
}

pub fn screen(id: &str) -> Option<&'static ScreenSpec> {
    SCREENS.iter().find(|spec| spec.id == id)
}

/// Mount every registered screen without a terminal or hardware.
pub fn mount_all_headless() -> Result<Vec<HeadlessMount>, String> {
    if SCREENS.len() != SCREEN_COUNT || SCREEN_COUNT != 18 {
        return Err(format!("screen registry has {} entries; want {SCREEN_COUNT}", SCREENS.len()));
    }
    let mut seen = HashSet::new();
    let mut mounts = Vec::with_capacity(SCREENS.len());
    for spec in SCREENS {
        if !seen.insert(spec.id) {
            return Err(format!("duplicate screen id: {}", spec.id));
        }
        if spec.id.is_empty() || spec.title.is_empty() || spec.rust_component.is_empty() {
            return Err(format!("screen {} has empty metadata", spec.id));
        }
        if spec.baseline_components.is_empty() {
            return Err(format!("screen {} maps no baseline component", spec.id));
        }
        if spec.phase.is_empty() {
            return Err(format!("screen {} has no target phase", spec.id));
        }
        mounts.push(HeadlessMount {
            screen: spec.id,
            title: spec.title,
            rust_component: spec.rust_component,
        });
    }
    Ok(mounts)
}
