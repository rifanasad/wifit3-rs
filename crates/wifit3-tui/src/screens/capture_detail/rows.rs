use super::*;
impl CaptureDetailView {
    fn show_columns(&self) -> (bool, bool) {
        let Some(state) = &self.state else {
            return (false, false);
        };
        let clients: BTreeSet<&str> = state.hashlines.iter().map(|h| h.mac_sta.as_str()).collect();
        (clients.len() > 1, state.ssids.len() > 1)
    }

    pub fn key_rows(&self) -> Vec<KeyRowView> {
        let Some(state) = &self.state else {
            return Vec::new();
        };
        let total = state.hashlines.len();
        state
            .keys
            .iter()
            .map(|key| {
                let key_id = key.id();
                let status = state.key_statuses.get(&key_id).copied().unwrap_or_default();
                let expanded = self.history_expanded(key);
                let has_history =
                    !key.live_verifications.is_empty() || !key.hashline_ids.is_empty();
                KeyRowView {
                    key_id,
                    kind: key.kind,
                    badge: key_badge(key.kind),
                    status,
                    expanded,
                    has_history,
                    toggle_label: if expanded { COLLAPSE_LABEL } else { EXPAND_LABEL },
                    toggle_tooltip: if expanded { COLLAPSE_TOOLTIP } else { EXPAND_TOOLTIP },
                    summary: key_summary_text(key, status, total),
                    tooltip: key_details(key, status, total),
                    key_text: key_text(key),
                    history: if expanded { self.history_rows(key) } else { Vec::new() },
                }
            })
            .collect()
    }

    fn history_rows(&self, key: &Key) -> Vec<String> {
        let state = match &self.state {
            Some(state) => state,
            None => return Vec::new(),
        };
        let (show_client, show_ssid) = self.show_columns();
        let mut rows: Vec<(Option<i64>, String)> = key
            .live_verifications
            .iter()
            .map(|verification| {
                (
                    Some(verification.at),
                    live_verification_text(
                        verification.at,
                        verification.correct,
                        self.now,
                        show_client,
                    ),
                )
            })
            .collect();
        let matched: Vec<DatedHashline> = state
            .hashlines
            .iter()
            .filter(|hashline| key.hashline_ids.contains(&hashline.id))
            .cloned()
            .collect();
        for group in hashline_groups(&matched) {
            let text = hashline_prompt(&group, self.now, show_client, show_ssid, "", 0);
            rows.push((group[0].first_captured(), text));
        }
        rows.sort_by_key(|row| std::cmp::Reverse(epoch_sort_key(row.0)));
        rows.into_iter().map(|(_, text)| text).collect()
    }

    pub fn copy_key(&mut self, key_id: &KeyId) -> Option<(String, String)> {
        let key = self.state.as_ref()?.keys.iter().find(|key| &key.id() == key_id)?;
        let text = if key.kind == CaptureType::WpsPin && key.value.is_empty() {
            self.clipboard = Some(String::new());
            self.last_notification = Some("PIN is empty".to_string());
            (String::new(), "PIN is empty".to_string())
        } else {
            let text = key_text(key);
            self.clipboard = Some(text.clone());
            self.last_notification = Some("Copied to clipboard".to_string());
            (text, "Copied to clipboard".to_string())
        };
        Some(text)
    }

    pub fn clipboard(&self) -> Option<&str> {
        self.clipboard.as_deref()
    }

    pub fn last_notification(&self) -> Option<&str> {
        self.last_notification.as_deref()
    }

    pub fn delete_key(&mut self, key_id: &KeyId) -> Option<Key> {
        let key = self.state.as_ref()?.keys.iter().find(|key| &key.id() == key_id)?.clone();
        self.pending_delete = Some(key.clone());
        Some(key)
    }

    pub fn pending_delete(&self) -> Option<&Key> {
        self.pending_delete.as_ref()
    }

    pub fn hashline_rows(&self) -> Vec<HashlineRowView> {
        let Some(state) = &self.state else {
            return Vec::new();
        };
        let (show_client, show_ssid) = self.show_columns();
        let groups = hashline_groups(&state.uncracked);
        let ticked: Vec<bool> = groups
            .iter()
            .map(|group| !group.iter().all(|hashline| self.unticked.contains(&hashline.id)))
            .collect();
        let counts: Vec<String> = groups
            .iter()
            .map(|group| exhausted_count_text(group, &state.exhausted_wordlists))
            .collect();
        let width = counts.iter().map(|text| text.chars().count()).max().unwrap_or(0);
        groups
            .iter()
            .zip(ticked.iter())
            .zip(counts.iter())
            .enumerate()
            .map(|(index, ((group, &is_ticked), count))| {
                let mut tooltip = hashline_tooltip(group, group[0].authorized).to_string();
                let names = exhausted_names(group, &state.exhausted_wordlists);
                if !names.is_empty() {
                    let plural = if names.len() == 1 { "wordlist" } else { "wordlists" };
                    tooltip.push_str(&format!(
                        "\n\nExhausted {} {plural}:\n{}",
                        names.len(),
                        names.iter().map(|name| format!("- {name}")).collect::<Vec<_>>().join("\n")
                    ));
                }
                HashlineRowView {
                    group_index: index,
                    text: hashline_prompt(group, self.now, show_client, show_ssid, count, width),
                    tooltip,
                    ticked: is_ticked,
                    ids: group.iter().map(|hashline| hashline.id.clone()).collect(),
                }
            })
            .collect()
    }

    pub fn selected_hashlines(&self) -> Vec<DatedHashline> {
        let Some(state) = &self.state else {
            return Vec::new();
        };
        hashline_groups(&state.uncracked)
            .into_iter()
            .filter(|group| !group.iter().all(|hashline| self.unticked.contains(&hashline.id)))
            .flatten()
            .collect()
    }

    pub fn selected_count_text(&self) -> String {
        let count = self.selected_hashlines().len();
        format!("{count} hashline{} selected", if count == 1 { "" } else { "s" })
    }

    pub fn toggle_hashline_group(&mut self, group_index: usize) {
        let Some(state) = &self.state else {
            return;
        };
        let groups = hashline_groups(&state.uncracked);
        let Some(group) = groups.get(group_index) else {
            return;
        };
        let ids: BTreeSet<String> = group.iter().map(|hashline| hashline.id.clone()).collect();
        if ids.iter().all(|id| self.unticked.contains(id)) {
            for id in &ids {
                self.unticked.remove(id);
            }
        } else {
            for id in &ids {
                self.unticked.insert(id.clone());
            }
        }
    }

    pub fn set_unticked(&mut self, ids: impl IntoIterator<Item = String>) {
        self.unticked = ids.into_iter().collect();
    }

    pub fn highlighted_group(&self) -> Option<usize> {
        self.highlighted_group
    }

    pub fn set_highlighted_group(&mut self, index: Option<usize>) {
        self.highlighted_group = index;
    }
}
