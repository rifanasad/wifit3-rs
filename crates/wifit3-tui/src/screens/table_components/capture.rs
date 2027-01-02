use super::*;

impl TableComponents {
    pub fn set_captures(&mut self, captures: Vec<PersistedCapture>) {
        let mut grouped: BTreeMap<String, ApGroup> = BTreeMap::new();
        for capture in captures {
            let key = capture.bssid.to_string();
            let group =
                grouped.entry(key).or_insert_with(|| ApGroup { ssid: None, captures: Vec::new() });
            if group.ssid.is_none() {
                group.ssid = capture.ssid.clone().filter(|ssid| !ssid.is_empty()).or_else(|| {
                    capture.ssid_bytes.as_ref().map(|bytes| displayable_ssid(bytes.as_bytes()))
                });
            }
            group.captures.push(capture);
        }
        self.aps = grouped;
        if !self.available_tabs().contains(&self.current_tab) {
            self.current_tab = VaultTab::All;
        }
        let shown = self.shown_bssids();
        if let Some(selected) = &self.selected {
            if !shown.contains(selected) {
                self.selected = None;
                self.selected_index = self.selected_index.min(shown.len().saturating_sub(1));
            }
        }
        if self.selected.is_none() && !shown.is_empty() {
            let index = self.selected_index.min(shown.len() - 1);
            self.selected = Some(shown[index].clone());
            self.selected_index = index;
        }
        if shown.is_empty() {
            self.selected_index = 0;
        }
    }

    pub fn set_nickname(&mut self, bssid: &str, nickname: Option<&str>) {
        let key = bssid.to_lowercase();
        match nickname.filter(|value| !value.is_empty()) {
            Some(nickname) => {
                self.nicknames.insert(key, nickname.to_string());
            }
            None => {
                self.nicknames.remove(&key);
            }
        }
    }

    pub fn set_stale(&mut self, bssid: &Bssid, stale: bool) {
        let key = bssid.to_string();
        if stale {
            self.stale.insert(key);
        } else {
            self.stale.remove(&key);
        }
    }
}
