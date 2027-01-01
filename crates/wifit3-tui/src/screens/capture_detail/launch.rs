use super::*;
impl CaptureDetailView {
    pub fn cracker_buttons(&self) -> Vec<CrackerButton> {
        let state = self.state.as_ref();
        let visible = state.is_some_and(|state| {
            state.hashline_capture.is_some()
                && state.uncracked.iter().any(|hashline| !hashline.raw.is_empty())
        });
        let disabled = self.selected_hashlines().is_empty();
        [
            (ToolName::CpuCrack, "CPU Crack"),
            (ToolName::Hashcat, "Hashcat"),
            (ToolName::Hashtopolis, "Hashtopolis"),
        ]
        .into_iter()
        .map(|(tool, label)| CrackerButton { tool, label, visible, disabled })
        .collect()
    }

    pub fn press_cracker(&mut self, tool: ToolName) -> Option<LaunchRequest> {
        let button = self.cracker_buttons().into_iter().find(|button| button.tool == tool)?;
        if !button.visible || button.disabled {
            return None;
        }
        let state = self.state.as_ref()?;
        let capture = state.hashline_capture.as_ref()?;
        let _ = capture;
        let request = LaunchRequest {
            tool,
            bssid: state.bssid.clone(),
            hashlines: self.selected_hashlines().iter().map(|h| h.raw.clone()).collect(),
        };
        self.pending_launch = Some(request.clone());
        Some(request)
    }

    pub fn pending_launch(&self) -> Option<&LaunchRequest> {
        self.pending_launch.as_ref()
    }

    pub fn highlighted_handshake(&self) -> Option<&HandshakeRow> {
        self.highlighted_handshake.and_then(|index| self.handshakes.get(index))
    }

    pub fn set_highlighted_handshake(&mut self, index: Option<usize>) {
        self.highlighted_handshake = index;
    }

    pub fn highlighted_sae(&self) -> Option<usize> {
        self.highlighted_sae
    }

    pub fn set_highlighted_sae(&mut self, index: Option<usize>) {
        self.highlighted_sae = index;
    }

    pub fn dwpa_button_label(&self) -> &'static str {
        DWPA_LABEL
    }

    pub fn dwpa_tooltip(&self) -> &'static str {
        DWPA_TOOLTIP
    }

    pub fn press_dwpa(&mut self) -> Option<HandshakeRow> {
        let handshake = self.highlighted_handshake()?.clone();
        self.dwpa_request = Some(handshake.clone());
        Some(handshake)
    }

    pub fn dwpa_request(&self) -> Option<&HandshakeRow> {
        self.dwpa_request.as_ref()
    }

    pub fn show_ap_label(&self) -> &'static str {
        SHOW_AP_LABEL
    }

    pub fn show_ap_available(&self) -> bool {
        self.state.is_some() && self.in_array
    }

    pub fn show_ap_tooltip(&self) -> String {
        match &self.active_campaign {
            Some(active) => format!("Disabled; {active} campaign is active"),
            None => SHOW_AP_TOOLTIP.to_string(),
        }
    }

    pub fn press_show_ap(&mut self) -> Option<String> {
        if !self.show_ap_available() || self.active_campaign.is_some() {
            return None;
        }
        let bssid = self.state.as_ref()?.bssid.clone();
        self.show_ap_pressed = Some(bssid.clone());
        Some(bssid)
    }

    pub fn show_ap_pressed(&self) -> Option<&str> {
        self.show_ap_pressed.as_deref()
    }

    pub fn press_add_key(&self) -> bool {
        self.state.is_some()
    }

    pub fn render_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let Some(state) = &self.state else {
            lines.push(EMPTY_DETAIL_TEXT.to_string());
            return lines;
        };
        lines.push(self.status_text());
        for line in self.ssid_lines() {
            let mut text = format!("{} {}", line.section, line.ssid);
            if let Some(dates) = line.dates {
                text = format!("{text} {dates}");
            }
            lines.push(text.trim().to_string());
        }
        lines.push(format!("{STATUS_KEYS} {STATUS_ADD_KEY}"));
        if state.keys.is_empty() {
            lines.push(STATUS_NONE_YET.to_string());
        }
        for row in self.key_rows() {
            lines.push(format!("{} {} {}", row.toggle_label, row.summary, "Copy Delete"));
            for history in &row.history {
                lines.push(format!("  {history}"));
            }
        }
        if let Some(none) = self.no_crackable() {
            lines.push(none);
        }
        if !state.uncracked.is_empty() {
            lines.push(format!(
                "{STATUS_UNCRACKED_HASHES} ({}/{} hashlines)",
                state.uncracked.len(),
                state.hashlines.len()
            ));
            for row in self.hashline_rows() {
                lines.push(format!("{} {}", if row.ticked { "[x]" } else { "[ ]" }, row.text));
            }
            lines.push(self.selected_count_text());
        }
        if self.has_uncracked_handshakes() {
            let (count, total) = self.handshake_counts();
            lines.push(format!("{STATUS_UNCRACKED_HANDSHAKES} ({count}/{total} captures)"));
            for view in self.handshake_views() {
                lines.push(view.text);
            }
            lines.push(DWPA_LABEL.to_string());
        }
        for view in self.sae_views() {
            lines.push(view.text);
        }
        lines
    }
}
