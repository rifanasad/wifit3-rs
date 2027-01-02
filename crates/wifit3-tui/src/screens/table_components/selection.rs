use super::*;

impl TableComponents {
    pub fn selected_bssid(&self) -> Option<&str> {
        self.selected.as_deref()
    }

    pub fn selected_index(&self) -> usize {
        self.selected_index
    }

    pub fn move_selection(&mut self, action: &str) {
        let shown = self.shown_bssids();
        if shown.is_empty() {
            self.selected = None;
            self.selected_index = 0;
            return;
        }
        let current = self
            .selected
            .as_ref()
            .and_then(|bssid| shown.iter().position(|item| item == bssid))
            .unwrap_or_else(|| self.selected_index.min(shown.len() - 1));
        let next = match action {
            "prev" => current.saturating_sub(1),
            "next" => (current + 1).min(shown.len() - 1),
            "top" => 0,
            "bottom" => shown.len() - 1,
            _ => current,
        };
        self.selected = Some(shown[next].clone());
        self.selected_index = next;
    }

    pub fn refresh(&mut self) {
        let shown = self.shown_bssids();
        if let Some(selected) = &self.selected {
            if let Some(index) = shown.iter().position(|bssid| bssid == selected) {
                self.selected_index = index;
            } else {
                self.selected = shown.first().cloned();
                self.selected_index = 0;
            }
        } else {
            self.selected = shown.first().cloned();
            self.selected_index = 0;
        }
    }
}
