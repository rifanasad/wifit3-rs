//! Headless Vault screen controller: AP grouping, tabs, text filter, selection.

use wifit3_types::{Bssid, PersistedCapture};

use crate::ctx::Ctx;
use crate::events::{Event, Key, Navigation};
use crate::runtime::ControlFlow;
use crate::screen::{Screen, ScreenError, ScreenSnapshot, bind_screen_keys, unbind_screen_keys};

use super::vault_data;
pub use super::vault_data::{VaultGroup, VaultTab, matches_filter};
use super::vault_workspace::VaultWorkspace;

const BINDINGS: &[(Key, &str)] = &[
    (Key::Esc, "vault:close"),
    (Key::Char('v'), "vault:close"),
    (Key::Up, "vault:prev"),
    (Key::Char('k'), "vault:prev"),
    (Key::Down, "vault:next"),
    (Key::Char('j'), "vault:next"),
    (Key::Home, "vault:top"),
    (Key::Char('g'), "vault:top"),
    (Key::End, "vault:bottom"),
    (Key::Char('G'), "vault:bottom"),
    (Key::Tab, "vault:next-tab"),
    (Key::BackTab, "vault:prev-tab"),
    (Key::Enter, "vault:open"),
    (Key::Char('f'), "vault:edit-filter"),
    (Key::Char('/'), "vault:edit-filter"),
    (Key::Char('a'), "vault:open-add-credential"),
    (Key::Char('i'), "vault:open-import-results"),
    (Key::Char('p'), "vault:open-preferences"),
    (Key::Char('n'), "vault:open-nickname"),
];

#[derive(Debug, Clone, Default)]
pub struct VaultScreen {
    captures: Vec<PersistedCapture>,
    tab: VaultTab,
    filter_text: String,
    selected: usize,
    editing: bool,
    edit_buffer: String,
    status: String,
    workspace: VaultWorkspace,
}

impl VaultScreen {
    pub fn new() -> Self {
        Self { workspace: VaultWorkspace::new(), ..Self::default() }
    }

    pub fn set_captures(&mut self, captures: Vec<PersistedCapture>) {
        self.workspace.set_captures(captures.clone());
        self.captures = captures;
        self.selected = 0;
        self.tab = self.effective_tab();
    }

    pub fn add_capture(&mut self, capture: PersistedCapture) {
        self.captures.push(capture);
    }

    pub fn captures(&self) -> &[PersistedCapture] {
        &self.captures
    }

    pub fn set_filter_text(&mut self, text: impl Into<String>) {
        self.filter_text = text.into();
        self.selected = 0;
        self.workspace.set_filter_text(&self.filter_text);
    }

    pub fn clear_filter(&mut self) {
        self.filter_text.clear();
        self.selected = 0;
        self.workspace.set_filter_text("");
    }

    pub fn filter_text(&self) -> &str {
        &self.filter_text
    }

    pub fn tab(&self) -> VaultTab {
        self.tab
    }

    pub fn set_tab(&mut self, tab: VaultTab) {
        self.tab = if self.available_tabs().contains(&tab) { tab } else { VaultTab::All };
        self.selected = 0;
        self.workspace.set_tab(self.tab);
    }

    pub fn editing(&self) -> bool {
        self.editing
    }

    pub fn edit_buffer(&self) -> &str {
        &self.edit_buffer
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    /// Sub-component workspace (table model, detail view, job monitor and
    /// modal slots) bound to the Vault screen.
    pub fn workspace(&self) -> &VaultWorkspace {
        &self.workspace
    }

    pub fn workspace_mut(&mut self) -> &mut VaultWorkspace {
        &mut self.workspace
    }

    pub fn selected_index(&self) -> usize {
        self.selected
    }

    pub fn available_tabs(&self) -> Vec<VaultTab> {
        vault_data::available_tabs(&self.captures)
    }

    fn effective_tab(&self) -> VaultTab {
        if self.available_tabs().contains(&self.tab) { self.tab } else { VaultTab::All }
    }

    pub fn visible_groups(&self) -> Vec<VaultGroup> {
        vault_data::visible_groups(&self.captures, self.effective_tab(), self.filter_text.trim())
    }

    pub fn visible_bssids(&self) -> Vec<Bssid> {
        self.visible_groups().into_iter().map(|group| group.bssid).collect()
    }

    pub fn selected_bssid(&self) -> Option<Bssid> {
        let groups = self.visible_groups();
        if groups.is_empty() {
            return None;
        }
        groups.get(self.selected.min(groups.len() - 1)).map(|group| group.bssid)
    }

    fn move_selection(&mut self, action: &str) {
        let len = self.visible_groups().len();
        if len == 0 {
            self.selected = 0;
            return;
        }
        self.selected = self.selected.min(len - 1);
        match action {
            "vault:prev" => self.selected = self.selected.saturating_sub(1),
            "vault:next" => self.selected = (self.selected + 1).min(len - 1),
            "vault:top" => self.selected = 0,
            "vault:bottom" => self.selected = len - 1,
            _ => {}
        }
        self.workspace.move_selection(action);
        self.workspace.load_selected_detail();
    }

    fn cycle_tab(&mut self, forward: bool) {
        let tabs = self.available_tabs();
        if tabs.is_empty() {
            return;
        }
        let current = self.effective_tab();
        let index = tabs.iter().position(|tab| *tab == current).unwrap_or(0);
        let next =
            if forward { (index + 1) % tabs.len() } else { (index + tabs.len() - 1) % tabs.len() };
        self.tab = tabs[next];
        self.selected = 0;
        self.workspace.set_tab(self.tab);
    }

    fn rebind_after_edit(&mut self, ctx: &mut Ctx<'_>) -> Result<(), ScreenError> {
        bind_screen_keys(ctx, self.id(), BINDINGS)
    }

    fn handle_edit_key(&mut self, ctx: &mut Ctx<'_>, key: Key) -> Result<(), ScreenError> {
        match key {
            Key::Char(ch) => self.edit_buffer.push(ch),
            Key::Backspace => {
                self.edit_buffer.pop();
            }
            Key::Enter => {
                self.filter_text = self.edit_buffer.clone();
                self.editing = false;
                self.selected = 0;
                self.status = format!("filter {}", self.filter_text);
                self.workspace.set_filter_text(&self.filter_text);
                self.workspace.load_selected_detail();
                self.rebind_after_edit(ctx)?;
            }
            Key::Esc => {
                self.editing = false;
                self.edit_buffer.clear();
                self.status = "filter cancelled".to_string();
                self.workspace.set_filter_text("");
                self.rebind_after_edit(ctx)?;
            }
            _ => {}
        }
        Ok(())
    }
}

impl Screen for VaultScreen {
    fn id(&self) -> &'static str {
        "vault"
    }

    fn bindings(&self) -> &'static [(Key, &'static str)] {
        BINDINGS
    }

    fn unmount(&mut self, ctx: &mut Ctx<'_>) -> Result<(), ScreenError> {
        unbind_screen_keys(ctx, self.id(), BINDINGS);
        self.editing = false;
        self.edit_buffer.clear();
        Ok(())
    }

    fn handle(&mut self, ctx: &mut Ctx<'_>, event: Event) -> Result<ControlFlow, ScreenError> {
        if self.editing {
            if let Event::Key(key) = event {
                self.handle_edit_key(ctx, key.key)?;
            }
            return Ok(ControlFlow::Continue);
        }
        let Event::Action(action) = event else {
            return Ok(ControlFlow::Continue);
        };
        match action.as_str() {
            "vault:close" => {
                ctx.navigate(Navigation::Pop)
                    .map_err(|error| ScreenError::failed(self.id(), error.to_string()))?;
            }
            "vault:prev" | "vault:next" | "vault:top" | "vault:bottom" => {
                self.move_selection(&action);
            }
            "vault:next-tab" => self.cycle_tab(true),
            "vault:prev-tab" => self.cycle_tab(false),
            "vault:edit-filter" => {
                self.editing = true;
                self.edit_buffer = self.filter_text.clone();
                unbind_screen_keys(ctx, self.id(), BINDINGS);
            }
            "vault:open" => {
                self.status = match self.selected_bssid() {
                    Some(bssid) => format!("open {bssid}"),
                    None => "no capture selected".to_string(),
                };
            }
            "vault:open-add-credential" => {
                let bssid =
                    self.selected_bssid().map(|bssid| bssid.to_string()).unwrap_or_default();
                let ssid = self
                    .workspace
                    .table
                    .row(&bssid)
                    .and_then(|row| if row.ssid.is_empty() { None } else { Some(row.ssid) })
                    .unwrap_or_default();
                self.workspace.open_add_credential(&ssid, &bssid);
                self.status = "add credential modal".to_string();
            }
            "vault:open-import-results" => {
                self.workspace.open_import_results();
                self.status = "import results modal".to_string();
            }
            "vault:open-preferences" => {
                self.workspace.open_preferences();
                self.status = "preferences modal".to_string();
            }
            "vault:open-nickname" => {
                self.workspace.open_nickname();
                self.status = "nickname modal".to_string();
            }
            _ => {}
        }
        Ok(ControlFlow::Continue)
    }

    fn snapshot(&self) -> ScreenSnapshot {
        let groups = self.visible_groups();
        let mut snapshot = ScreenSnapshot::new(self.id(), "Vault");
        snapshot = snapshot.with_line(format!(
            "tab={} available={} filter={:?} editing={} selected={} status={}",
            self.effective_tab().label(),
            self.available_tabs().iter().map(|tab| tab.label()).collect::<Vec<_>>().join(","),
            self.filter_text,
            self.editing,
            self.selected,
            self.status
        ));
        for (index, group) in groups.iter().enumerate() {
            let cursor = if index == self.selected { ">" } else { " " };
            snapshot = snapshot.with_line(format!(
                "{cursor} {} {} ({} captures)",
                group.bssid,
                if group.ssid.is_empty() { "<hidden>" } else { &group.ssid },
                group.captures.len()
            ));
        }
        snapshot
    }
}
