//! TUI screen registry and embedded ANSI art assets.
//!
//! Phase 1 freezes the screen inventory from plan section 28.2 and embeds the 46 UI
//! assets. [`mount_all_headless`] proves the registry and assets load without a terminal or
//! hardware.
//!
//! Phase 11 adds a dependency-free runtime foundation (ADR-0003): [`AppRuntime`],
//! [`ScreenRouter`], the typed event channel, modal stack, focus/keymap, semantic
//! theme registry and [`HeadlessBackend`]. It deliberately has no terminal or
//! rendering library; the ratatui/crossterm backend and per-screen rendering land
//! in the rendering lane and plug into the same channel, event types and view
//! state.

mod app;
mod ctx;
mod events;
mod focus;
mod generated_assets;
mod headless;
mod modal;
mod router;
mod runtime;
mod screen;
mod screens;
mod theme;
mod widgets;

pub use app::TuiApp;
pub use ctx::{Ctx, ViewState, view_state};
pub use events::{
    ActionId, DEFAULT_EVENT_CAPACITY, Event, Key, KeyEvent, Navigation, Tick, event_channel,
};
pub use focus::{BindError, FocusDir, FocusError, FocusTree, KeyBinding, KeyMap};
pub use headless::{HeadlessBackend, run_headless};
pub use modal::{ModalDelivery, ModalError, ModalId, ModalOutcome, ModalStack};
pub use router::{RouterError, ScreenRouter};
pub use runtime::{
    AppRuntime, Backend, ControlFlow, EventHandler, MAX_EVENTS_PER_STEP, RunReport, RuntimeError,
    StepStatus,
};
pub use screen::{Screen, ScreenError, ScreenSnapshot, ScreenTransition};
pub use screens::{
    BringupFlow, BringupProgress, Campaign, CampaignControls, CampaignInput, CardEndpoint,
    ClientRow, ClientSnapshot, ClientsList, ConfirmInstall, ConfirmUninstall, DashboardRow,
    DecloakInput, DecloakInputModal, DeviceRow, DeviceState, EnterpriseInput, EnterpriseModal,
    EvilTwinInput, EvilTwinModal, FakeMacSupport, FingerprintModal, FocusScreen, FocusWorkspace,
    HostForm, HostIface, LogBand, NewDevice, PacketDashboard, PortalConfig, PortalInput,
    PortalModal, PuntMode, RealFs, Replug, ReplugOutcome, ReplugPhase, RouterAction,
    RouterEndpoint, RouterUpdate, RouterUpdateResult, ScannerScreen, SetupError, SortColumn,
    SplashScreen, TxDevicePicker, TxDeviceRow, VaultGroup, VaultScreen, VaultTab, VaultWorkspace,
    VerifyKey, VerifyKeyMenu, WordlistIo, WpsPinModal, WpsSettings, dashboard_rows, matches_filter,
    render_signal_bar,
};
pub use theme::{
    Color, ColorMode, NamedColor, ROLE_COUNT, Role, Style, Theme, ThemeError, ThemeRegistry,
    builtin_plain_theme, builtin_wifit3_theme,
};
pub use widgets::{
    EncryptionFilter, EncryptionType, ScanFilter, Toast, ToastLevel, ToastQueue,
    format_channel_label, is_dfs_channel, text_matches,
};

pub use generated_assets::*;

use std::collections::HashSet;

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
pub const SCREEN_COUNT: usize = 18;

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

pub fn asset_by_id(id: &str) -> Option<&'static wifit3_types::EmbeddedAsset> {
    UI_ASSETS.iter().find(|asset| asset.id == id)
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

/// Structural verification of the embedded UI assets. The SHA-256 digests are
/// recomputed by the root `--smoke` command through `sha2`.
pub fn self_check() -> Result<(), String> {
    if UI_ASSETS.len() != UI_ASSET_COUNT || UI_ASSET_COUNT != 46 {
        return Err("UI asset count mismatch".to_string());
    }
    let mut ids = HashSet::new();
    let mut total = 0usize;
    for asset in UI_ASSETS {
        if !ids.insert(asset.id) {
            return Err(format!("duplicate UI asset id: {}", asset.id));
        }
        if asset.bytes.len() != asset.size || asset.size == 0 {
            return Err(format!("UI asset {} has a bad size", asset.id));
        }
        if asset.kind != "ui-asset" {
            return Err(format!("UI asset {} has kind {}", asset.id, asset.kind));
        }
        total += asset.size;
    }
    if total != UI_TOTAL_BYTES {
        return Err(format!("UI asset bytes {total} != {UI_TOTAL_BYTES}"));
    }
    if asset_by_id("ui:logo.ans").is_none() {
        return Err("logo asset missing".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_registry_matches_plan_table() {
        assert_eq!(SCREENS.len(), SCREEN_COUNT);
        assert_eq!(SCREEN_COUNT, 18);
        let unique: HashSet<&str> = SCREENS.iter().map(|s| s.id).collect();
        assert_eq!(unique.len(), 18);
        let scanner = screen("scanner").expect("scanner screen");
        assert_eq!(scanner.rust_component, "ScannerScreen");
        assert_eq!(scanner.baseline_components, &["ScannerView"]);
        assert!(screen("vault").is_some());
        assert!(screen("no-such-screen").is_none());
        let device = screen("device-dialogs").expect("device dialogs");
        assert_eq!(device.baseline_components.len(), 6);
    }

    #[test]
    fn parity_document_covers_every_registered_screen() {
        // Ties the frozen SCREENS registry to the parity checklist so a new or
        // renamed screen cannot land without a PARITY.md entry.
        let parity = include_str!("../PARITY.md");
        assert_eq!(SCREENS.len(), SCREEN_COUNT);
        for spec in SCREENS {
            assert!(parity.contains(spec.id), "PARITY.md is missing the screen id {:?}", spec.id);
        }
    }

    #[test]
    fn every_screen_mounts_headlessly() {
        let mounts = mount_all_headless().expect("headless mounts");
        assert_eq!(mounts.len(), 18);
        assert!(mounts.iter().all(|m| !m.rust_component.is_empty()));
        assert!(mounts.iter().any(|m| m.screen == "splash"));
        assert!(mounts.iter().any(|m| m.screen == "log-widgets"));
    }

    #[test]
    fn ui_assets_are_embedded() {
        assert!(self_check().is_ok(), "{:?}", self_check());
        assert_eq!(UI_ASSETS.len(), 46);
        let cards = UI_ASSETS.iter().filter(|a| a.id.starts_with("ui:cards/")).count();
        let wiffy = UI_ASSETS.iter().filter(|a| a.id.starts_with("ui:wiffy/")).count();
        assert_eq!(cards, 37);
        assert_eq!(wiffy, 4);
        let logo = asset_by_id("ui:logo.ans").expect("logo");
        assert_eq!(logo.bytes.len(), logo.size);
        assert!(logo.size > 0);
        assert!(asset_by_id("ui:missing.ans").is_none());
        let sum: usize = UI_ASSETS.iter().map(|a| a.size).sum();
        assert_eq!(sum, UI_TOTAL_BYTES);
    }
}
