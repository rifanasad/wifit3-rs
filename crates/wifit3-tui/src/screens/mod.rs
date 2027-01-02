//! Headless screen controllers for Splash, Scanner, Focus and Vault.
//!
//! Each controller implements [`crate::screen::Screen`]: it registers scoped
//! keybindings on mount, handles actions/events against the shared [`crate::ctx::Ctx`]
//! and returns plain-text snapshots for parity assertions.

mod beacon_rate;
mod campaign;
mod campaign_controls;
mod campaign_inputs;
mod capture_detail;
mod clients;
mod config_toml;
mod credential_modals;
mod decloak;
mod decloak_modal;
mod detail_format;
mod device_dialogs;
mod eapol_aggregate;
mod encryption_format;
mod endpoint_cards;
mod enterprise_modal;
mod eviltwin_modal;
mod focus;
mod focus_headlines;
mod focus_identity;
mod focus_model;
mod focus_status;
mod focus_view;
mod focus_workspace;
mod host_form;
mod iface;
mod job_monitor;
mod log_band;
mod packet_dashboard;
mod path_picker;
mod pmkid_log;
mod portal_modal;
mod scanner;
mod scanner_sort;
mod selectable_log;
mod settings_config;
mod settings_modals;
mod splash;
mod table_components;
mod table_rows;
mod tx_picker;
mod vault;
mod vault_data;
mod vault_models;
mod vault_workspace;
mod verify_menu;
mod wps_modal;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_support;

pub use beacon_rate::beacon_rate;
pub use campaign::Campaign;
pub use campaign_controls::CampaignControls;
pub use campaign_inputs::{
    CampaignInput, DecloakInput, EnterpriseInput, EvilTwinInput, PortalInput, PuntMode, WpsSettings,
};
pub use clients::{ClientRow, ClientSnapshot, ClientsList, FingerprintModal};
pub use decloak_modal::{DecloakInputModal, RealFs, WordlistIo};
pub use device_dialogs::{
    BringupFlow, BringupProgress, ConfirmInstall, ConfirmUninstall, NewDevice, Replug,
    ReplugOutcome, ReplugPhase, SetupError,
};
pub use eapol_aggregate::{
    DEFAULT_SETTLE_S, EapolAggregator, EapolFrameSeen, HandshakeCaptured, eapol_fields,
    saved_psk_badge, saved_psk_note, short_sta, tick_mark,
};
pub use encryption_format::{
    Actionability, EncryptionSummary, format_encryption, format_iv_count, psk_capture_supported,
    sae_commit_status_label, sae_pwe_label, simplified_akms,
};
pub use endpoint_cards::{
    CardEndpoint, RouterAction, RouterEndpoint, RouterUpdate, RouterUpdateResult, render_signal_bar,
};
pub use enterprise_modal::EnterpriseModal;
pub use eviltwin_modal::EvilTwinModal;
pub use focus::FocusScreen;
pub use focus_headlines::{ApStateView, HeadlineInputs, KeyView, status_headlines};
pub use focus_identity::router_identity_details;
pub use focus_model::{
    HandshakeCounts, count_handshakes, deauth_blocked, device_on_channel, is_wep,
    other_long_running_tx,
};
pub use focus_status::{
    CRACK_READY_THRESHOLD, FakeAuth, FakeAuthPhase, FakeAuthProgress, eap_methods, fakeauth_value,
    pmf_status, sae_status, status_under_dash, wep_key_hex_and_ascii, wep_status_lines,
};
pub use focus_workspace::FocusWorkspace;
pub use host_form::HostForm;
pub use iface::{FakeMacSupport, HostIface};
pub use log_band::LogBand;
pub use packet_dashboard::{DashboardRow, PacketDashboard, dashboard_rows};
pub use pmkid_log::{PmkidFail, PmkidLog};
pub use portal_modal::{PortalConfig, PortalModal};
pub use scanner::{
    APRow, APTable, Column, RowChange, RowExtras, RowsReport, ScannerScreen, SortColumn,
};
pub use selectable_log::{SelectableLog, Selection};
pub use splash::{DeviceRow, DeviceState, SplashScreen};
pub use tx_picker::{TxDevicePicker, TxDeviceRow};
pub use vault::{VaultGroup, VaultScreen, VaultTab, matches_filter};
pub use vault_workspace::VaultWorkspace;
pub use verify_menu::{VerifyKey, VerifyKeyMenu};
pub use wps_modal::{WpsPinModal, pbc_ignore_reasons};
