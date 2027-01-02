use super::*;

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

    pub(crate) fn effective_tab(&self) -> VaultTab {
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

    pub(crate) fn move_selection(&mut self, action: &str) {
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

    pub(crate) fn cycle_tab(&mut self, forward: bool) {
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

    pub(crate) fn handle_edit_key(
        &mut self,
        ctx: &mut Ctx<'_>,
        key: Key,
    ) -> Result<(), ScreenError> {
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
