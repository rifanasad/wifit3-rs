use super::*;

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
