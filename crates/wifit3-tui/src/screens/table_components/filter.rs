use super::*;

impl TableComponents {
    pub fn set_filter_text(&mut self, query: &str) {
        let trimmed = query.trim();
        if trimmed == self.filter_text {
            return;
        }
        self.filter_text = trimmed.to_string();
        self.selected = None;
        self.selected_index = 0;
        self.select_first();
    }

    pub fn filter_text(&self) -> &str {
        &self.filter_text
    }

    pub fn tab(&self) -> VaultTab {
        self.current_tab
    }

    pub fn set_tab(&mut self, tab: VaultTab) {
        let effective = if self.available_tabs().contains(&tab) { tab } else { VaultTab::All };
        if effective == self.current_tab {
            return;
        }
        self.current_tab = effective;
        self.selected = None;
        self.selected_index = 0;
        self.select_first();
    }

    pub fn available_tabs(&self) -> Vec<VaultTab> {
        let mut tabs = vec![VaultTab::All];
        for tab in VaultTab::ALL.into_iter().skip(1) {
            if self.aps.values().any(|group| tab_matches(tab, &group.captures)) {
                tabs.push(tab);
            }
        }
        tabs
    }

    fn passes_filter(&self, bssid: &str, group: &ApGroup) -> bool {
        if self.filter_text.is_empty() {
            return true;
        }
        let mut fields: Vec<&str> = vec![
            group.ssid.as_deref().unwrap_or(""),
            bssid,
            self.nicknames.get(&bssid.to_lowercase()).map(String::as_str).unwrap_or(""),
        ];
        fields.extend(group.captures.iter().map(|capture| capture_name(&capture.path)));
        matches_filter(&self.filter_text, &fields)
    }

    pub fn shown_bssids(&self) -> Vec<String> {
        let mut shown: Vec<(&String, &ApGroup)> = self
            .aps
            .iter()
            .filter(|(bssid, group)| self.passes_filter(bssid, group))
            .filter(|(_, group)| tab_matches(self.current_tab, &group.captures))
            .collect();
        shown.sort_by(|(left_bssid, left), (right_bssid, right)| {
            let left_ssid = left.ssid.as_deref().unwrap_or("").to_lowercase();
            let right_ssid = right.ssid.as_deref().unwrap_or("").to_lowercase();
            left_ssid.cmp(&right_ssid).then_with(|| left_bssid.cmp(right_bssid))
        });
        shown.into_iter().map(|(bssid, _)| bssid.clone()).collect()
    }

    fn select_first(&mut self) {
        let shown = self.shown_bssids();
        self.selected = shown.first().cloned();
        self.selected_index = 0;
    }
}
