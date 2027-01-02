use super::*;
impl CaptureDetailView {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_now(&mut self, now: i64) {
        self.now = now;
    }

    pub fn set_tall_wide(&mut self, tall_wide: bool) {
        self.tall_wide = tall_wide;
    }

    pub fn set_show_ap_context(&mut self, in_array: bool, active_campaign: Option<&str>) {
        self.in_array = in_array;
        self.active_campaign = active_campaign.map(str::to_string);
    }

    pub fn load(
        &mut self,
        bssid: &str,
        ssid: Option<&str>,
        state: Option<ApState>,
        handshakes: Vec<HandshakeRow>,
    ) {
        let same_ap = bssid == self.bssid;
        let same_state = state == self.state && handshakes == self.handshakes;
        if !same_ap {
            self.expanded_by_user.clear();
        }
        self.bssid = bssid.to_string();
        self.ssid = ssid.map(str::to_string);
        self.state = state;
        self.handshakes = handshakes;
        if same_ap && same_state {
            return;
        }
        self.unticked.clear();
        self.highlighted_group = None;
        self.highlighted_handshake = None;
        self.highlighted_sae = None;
        self.show_ap_pressed = None;
        self.pending_delete = None;
        self.pending_launch = None;
        self.dwpa_request = None;
    }

    pub fn state(&self) -> Option<&ApState> {
        self.state.as_ref()
    }

    pub fn bssid(&self) -> &str {
        &self.bssid
    }

    pub fn title(&self) -> String {
        match &self.state {
            Some(state) => {
                format!(" {} ({}) ", self.ssid.as_deref().unwrap_or(HIDDEN_SSID), state.bssid)
            }
            None => VAULT_DETAIL_TITLE.to_string(),
        }
    }

    pub fn empty_text(&self) -> &'static str {
        EMPTY_DETAIL_TEXT
    }

    pub fn history_expanded(&self, key: &Key) -> bool {
        self.expanded_by_user.get(&key.id()).copied().unwrap_or(self.tall_wide)
    }

    pub fn toggle_key(&mut self, key_id: &KeyId) {
        let expanded = self.expanded_by_user.get(key_id).copied().unwrap_or(self.tall_wide);
        self.expanded_by_user.insert(key_id.clone(), !expanded);
    }

    pub fn set_key_expanded(&mut self, key_id: KeyId, expanded: bool) {
        self.expanded_by_user.insert(key_id, expanded);
    }

    pub fn ssid_lines(&self) -> Vec<SsidLine> {
        let Some(state) = &self.state else {
            return Vec::new();
        };
        if state.ssids.len() <= 1 {
            let ssid = state
                .ssids
                .first()
                .map(|history| history.displayed_ssid())
                .unwrap_or_else(|| HIDDEN_SSID.to_string());
            return vec![SsidLine { section: "SSID".to_string(), ssid, dates: None }];
        }
        state
            .ssids
            .iter()
            .enumerate()
            .map(|(index, history)| {
                let first = date_text_at(history.first_seen, self.now);
                let last = date_text_at(history.last_seen, self.now);
                let dates = if first == last { first } else { format!("{first} → {last}") };
                SsidLine {
                    section: if index == 0 { "SSID".to_string() } else { String::new() },
                    ssid: history.displayed_ssid(),
                    dates: Some(dates),
                }
            })
            .collect()
    }

    pub fn status_badge(&self) -> Option<StatusBadge> {
        let state = self.state.as_ref()?;
        let status = state.status;
        let chip_text = state
            .status_key
            .as_ref()
            .map(|key| format!("{}: {}", key_badge(key.kind), key_text(key)));
        let chip_style = state.status_key.as_ref().map(|_| status.chip_style());
        let text = match &chip_text {
            Some(chip) => format!("{chip} {}", status.value()),
            None => status.value().to_string(),
        };
        Some(StatusBadge { status, chip_text, chip_style, text })
    }

    pub fn status_text(&self) -> String {
        self.status_badge().map(|badge| badge.text).unwrap_or_default()
    }
}
