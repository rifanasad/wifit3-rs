//! TUI screen registry and embedded ANSI art assets.
//!
//! Phase 1 freezes the screen inventory from plan section 28.2 (in `registry`)
//! and embeds the 46 UI assets. [`mount_all_headless`] proves the registry and
//! assets load without a terminal or hardware.
//!
//! Phase 11 adds a dependency-free runtime foundation (ADR-0003): [`AppRuntime`],
//! [`ScreenRouter`], the typed event channel, modal stack, focus/keymap, semantic
//! theme registry and [`HeadlessBackend`]. It deliberately has no terminal or
//! rendering library; the ratatui/crossterm backend and per-screen rendering land
//! in the rendering lane and plug into the same channel, event types and view
//! state.

mod app;
pub mod clipboard;
mod ctx;
mod events;
mod focus;
mod generated_assets;
mod headless;
mod modal;
mod registry;
pub mod render;
mod router;
mod runtime;
mod screen;
mod screens;
mod theme;
mod widgets;

pub use app::{SharedApp, TuiApp};
pub use clipboard::{Clipboard, MemoryClipboard, SharedClipboard};
pub use ctx::{Ctx, ViewState, view_state};
pub use events::{
    ActionId, DEFAULT_EVENT_CAPACITY, Event, Key, KeyEvent, Navigation, Tick, event_channel,
};
pub use focus::{BindError, FocusDir, FocusError, FocusTree, KeyBinding, KeyMap};
pub use headless::{HeadlessBackend, run_headless};
pub use modal::{ModalDelivery, ModalError, ModalId, ModalOutcome, ModalStack};
pub use registry::{HeadlessMount, SCREENS, ScreenSpec, mount_all_headless, screen};
pub use router::{RouterError, ScreenRouter};
pub use runtime::{
    AppRuntime, Backend, ControlFlow, EventHandler, MAX_EVENTS_PER_STEP, RunReport, RuntimeError,
    SessionError, SessionReport, StepStatus, run_default_tui, run_terminal_session,
};
pub use screen::{Screen, ScreenError, ScreenSnapshot, ScreenTransition};
pub use screens::{
    APRow, APTable, Actionability, ApStateView, BringupFlow, BringupProgress,
    CRACK_READY_THRESHOLD, Campaign, CampaignControls, CampaignInput, CardEndpoint, ClientRow,
    ClientSnapshot, ClientsList, Column, ConfirmInstall, ConfirmUninstall, DEFAULT_SETTLE_S,
    DashboardRow, DecloakInput, DecloakInputModal, DeviceRow, DeviceState, EapolAggregator,
    EapolFrameSeen, EncryptionSummary, EnterpriseInput, EnterpriseModal, EvilTwinInput,
    EvilTwinModal, FakeAuth, FakeAuthPhase, FakeAuthProgress, FakeMacSupport, FingerprintModal,
    FocusScreen, FocusWorkspace, HandshakeCaptured, HandshakeCounts, HeadlineInputs, HostForm,
    HostIface, KeyView, LogBand, NewDevice, PacketDashboard, PmkidFail, PmkidLog, PortalConfig,
    PortalInput, PortalModal, PuntMode, RealFs, Replug, ReplugOutcome, ReplugPhase, RouterAction,
    RouterEndpoint, RouterUpdate, RouterUpdateResult, RowChange, RowExtras, RowsReport,
    ScannerScreen, SelectableLog, Selection, SetupError, SortColumn, SplashScreen, TxDevicePicker,
    TxDeviceRow, VaultGroup, VaultScreen, VaultTab, VaultWorkspace, VerifyKey, VerifyKeyMenu,
    WordlistIo, WpsPinModal, WpsSettings, beacon_rate, count_handshakes, dashboard_rows,
    deauth_blocked, device_on_channel, eap_methods, eapol_fields, fakeauth_value,
    format_encryption, format_iv_count, is_wep, matches_filter, other_long_running_tx,
    pbc_ignore_reasons, pmf_status, psk_capture_supported, render_signal_bar,
    router_identity_details, sae_commit_status_label, sae_pwe_label, sae_status, saved_psk_badge,
    saved_psk_note, short_sta, simplified_akms, status_headlines, status_under_dash, tick_mark,
    wep_key_hex_and_ascii, wep_status_lines,
};
pub use theme::{
    Color, ColorMode, NamedColor, ROLE_COUNT, Role, Style, Theme, ThemeError, ThemeRegistry,
    builtin_plain_theme, builtin_wifit3_theme,
};
pub use widgets::{
    EncryptionFilter, EncryptionType, ScanFilter, Toast, ToastLevel, ToastQueue, WiffyPlayer,
    WiffyState, format_channel_label, is_dfs_channel, render_plain, text_matches,
};

pub use generated_assets::*;

use std::collections::HashSet;

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
pub const SCREEN_COUNT: usize = 18;

pub fn asset_by_id(id: &str) -> Option<&'static wifit3_types::EmbeddedAsset> {
    UI_ASSETS.iter().find(|asset| asset.id == id)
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
