//! Vault workspace tying the Phase 11.4 headless models together.
//!
//! Mirrors the `FocusWorkspace` pattern: the Vault screen owns one workspace
//! that carries the vault table model (`TableComponents` over `table_rows`),
//! the capture detail view (`CaptureDetailView` over `detail_format` and
//! `vault_models`), the job monitor, and the modal slots for credential
//! modals, settings modals and the config seam.

use wifit3_types::PersistedCapture;

use super::capture_detail::CaptureDetailView;
use super::credential_modals::{
    AddCredentialModal, ConfirmModal, ImportResult, ImportResultsModal, credential_kinds,
};
use super::job_monitor::JobMonitor;
use super::settings_config::Config;
use super::settings_modals::{NicknameModal, PreferencesModal};
use super::table_components::TableComponents;
use super::vault_data::VaultTab;

#[derive(Debug, Clone)]
pub struct VaultWorkspace {
    pub table: TableComponents,
    pub detail: CaptureDetailView,
    pub jobs: JobMonitor,
    pub add_credential: Option<AddCredentialModal>,
    pub import_results: Option<ImportResultsModal>,
    pub confirm: Option<ConfirmModal>,
    pub preferences: Option<PreferencesModal>,
    pub nickname: Option<NicknameModal>,
    config: Config,
}

impl Default for VaultWorkspace {
    fn default() -> Self {
        Self {
            table: TableComponents::new(),
            detail: CaptureDetailView::new(),
            jobs: JobMonitor::new(80),
            add_credential: None,
            import_results: None,
            confirm: None,
            preferences: None,
            nickname: None,
            config: Config::default(),
        }
    }
}

impl VaultWorkspace {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Feed the vault captures into the table model.
    pub fn set_captures(&mut self, captures: Vec<PersistedCapture>) {
        self.table.set_captures(captures);
        self.load_selected_detail();
    }

    /// Move the table selection; `action` uses the screen action ids
    /// (`vault:prev`, `vault:next`, `vault:top`, `vault:bottom`).
    pub fn move_selection(&mut self, action: &str) {
        let action = action.strip_prefix("vault:").unwrap_or(action);
        self.table.move_selection(action);
    }

    pub fn set_tab(&mut self, tab: VaultTab) {
        self.table.set_tab(tab);
    }

    pub fn set_filter_text(&mut self, text: &str) {
        self.table.set_filter_text(text);
    }

    /// Load the capture detail for the currently selected AP (if any).
    pub fn load_selected_detail(&mut self) {
        let Some(bssid) = self.table.selected_bssid().map(str::to_string) else {
            return;
        };
        let ssid = self
            .table
            .row(&bssid)
            .and_then(|row| if row.ssid.is_empty() { None } else { Some(row.ssid) });
        self.detail.load(&bssid, ssid.as_deref(), None, Vec::new());
    }

    pub fn open_add_credential(&mut self, ssid: &str, bssid: &str) {
        if self.add_credential.is_none() {
            let kind = credential_kinds()[0].0;
            let mut modal = AddCredentialModal::new(ssid, bssid, None);
            modal.set_kind(kind);
            self.add_credential = Some(modal);
        }
    }

    pub fn open_import_results(&mut self) {
        if self.import_results.is_none() {
            let result = ImportResult {
                files: 0,
                handshakes: 0,
                pmkids: 0,
                keys: 0,
                bssids: Default::default(),
                duplicates: 0,
                problems: Vec::new(),
            };
            self.import_results = Some(ImportResultsModal::new(result));
        }
    }

    pub fn open_confirm(&mut self, prompt: &str) {
        if self.confirm.is_none() {
            self.confirm = Some(ConfirmModal::new(prompt));
        }
    }

    pub fn open_preferences(&mut self) {
        if self.preferences.is_none() {
            let themes = vec![];
            self.preferences = Some(PreferencesModal::new(self.config(), themes));
        }
    }

    pub fn open_nickname(&mut self) {
        if self.nickname.is_none() {
            let bssid = self.table.selected_bssid().map(str::to_string).unwrap_or_default();
            self.nickname = Some(NicknameModal::new(&self.config, None, &bssid));
        }
    }
}
