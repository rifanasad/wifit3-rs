use super::*;
impl CaptureDetailView {
    pub fn handshake_views(&self) -> Vec<HandshakeView> {
        let (total, uncracked) = self.uncracked_handshakes();
        let (show_ssid, show_client) = self.handshake_columns();
        let label_width =
            uncracked.iter().map(|h| h.messages_label.chars().count()).max().unwrap_or(0);
        let _ = total;
        uncracked
            .into_iter()
            .map(|handshake| HandshakeView {
                text: handshake_prompt(&handshake, self.now, show_client, show_ssid, label_width),
                tooltip: verdict_tooltip(handshake.authorized),
                authorized: handshake.authorized,
            })
            .collect()
    }

    fn uncracked_handshakes(&self) -> (usize, Vec<HandshakeRow>) {
        let psks: Vec<&str> = self
            .state
            .as_ref()
            .map(|state| {
                state
                    .keys
                    .iter()
                    .filter(|key| key.kind == CaptureType::WpaPsk)
                    .map(|key| key.value.as_str())
                    .collect()
            })
            .unwrap_or_default();
        let uncracked = self
            .handshakes
            .iter()
            .filter(|handshake| !psks.iter().any(|psk| handshake.matches_psk(psk)))
            .cloned()
            .collect();
        (self.handshakes.len(), uncracked)
    }

    fn handshake_columns(&self) -> (bool, bool) {
        let clients: BTreeSet<&str> =
            self.handshakes.iter().map(|h| h.client_mac.as_str()).collect();
        let ssids = self.state.as_ref().map(|state| state.ssids.len()).unwrap_or(0);
        (ssids > 1, clients.len() > 1)
    }

    pub fn handshake_counts(&self) -> (usize, usize) {
        let (total, uncracked) = self.uncracked_handshakes();
        (uncracked.len(), total)
    }

    pub fn has_uncracked_handshakes(&self) -> bool {
        self.handshake_counts().0 > 0
    }

    pub fn sae_views(&self) -> Vec<SaeView> {
        let Some(state) = &self.state else {
            return Vec::new();
        };
        let clients: BTreeSet<&str> =
            state.sae_commits.iter().map(|commit| commit.client_mac.as_str()).collect();
        let show_client = clients.len() > 1;
        state
            .sae_commits
            .iter()
            .map(|commit| {
                let count = exhausted_count_text_for_commit(commit, &state.exhausted_wordlists);
                let width = if count.is_empty() { 0 } else { count.chars().count() };
                SaeView {
                    text: sae_prompt(commit, self.now, show_client, &count, width),
                    tooltip: pwe_tooltip(commit),
                    pwe: pwe_column(commit).0,
                }
            })
            .collect()
    }

    pub fn no_crackable(&self) -> Option<String> {
        let state = self.state.as_ref()?;
        let files = &state.handshake_and_pmkid_files;
        if files.is_empty() || !state.hashlines.is_empty() || !self.handshakes.is_empty() {
            return None;
        }
        let count = files.len();
        let date = date_text_at(Some(files[0].timestamp.get() as i64), self.now);
        Some(format!(
            "{count} capture{}, none crackable ({date})",
            if count == 1 { "" } else { "s" }
        ))
    }
}
