use super::*;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigureRequest {
    pub tool: ToolName,
    pub confirm_label: String,
    pub probed_ssids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PreferencesModal {
    config: Config,
    theme: String,
    sort_delay: f64,
    enable_dfs_channels: bool,
    save_pcap: bool,
    save_probed_ssids: bool,
    captures_dir: PathInput,
    chosen_tool: String,
    themes: Vec<String>,
    original_theme: String,
    original_sort_delay: f64,
    pending_revert: Option<(ToolName, String)>,
    probed_ssids: Vec<String>,
    notifications: Vec<Notification>,
    saved_config: Option<Config>,
    refreshed: bool,
    dismissed: bool,
}

impl PreferencesModal {
    pub fn new(config: &Config, themes: Vec<(String, bool)>) -> Self {
        let captures_dir = PathInput::new(&config.captures_dir, true, CAPTURES_DIR_TITLE, "", true);
        Self {
            config: config.clone(),
            theme: config.theme.clone(),
            sort_delay: config.scanner_sort_delay,
            enable_dfs_channels: config.enable_dfs_channels,
            save_pcap: config.save_pcap,
            save_probed_ssids: config.save_probed_ssids,
            captures_dir,
            chosen_tool: selected_auto_crack(config),
            themes: sorted_themes(&themes),
            original_theme: config.theme.clone(),
            original_sort_delay: config.scanner_sort_delay,
            pending_revert: None,
            probed_ssids: Vec::new(),
            notifications: Vec::new(),
            saved_config: None,
            refreshed: false,
            dismissed: false,
        }
    }

    pub fn set_probed_ssids(&mut self, probed: Vec<String>) {
        self.probed_ssids = probed;
    }

    pub fn title(&self) -> &'static str {
        PREFERENCES_TITLE
    }

    pub fn themes(&self) -> &[String] {
        &self.themes
    }

    pub fn theme(&self) -> &str {
        &self.theme
    }

    pub fn select_theme(&mut self, theme: &str) {
        self.theme = theme.to_string();
    }

    pub fn sort_delay_options(&self) -> [(String, f64); 7] {
        SORT_DELAY_OPTIONS
            .iter()
            .map(|(label, value)| ((*label).to_string(), *value))
            .collect::<Vec<_>>()
            .try_into()
            .expect("seven options")
    }

    pub fn sort_delay(&self) -> f64 {
        self.sort_delay
    }

    pub fn select_sort_delay(&mut self, value: f64) {
        self.sort_delay = value;
    }

    pub fn enable_dfs_channels(&self) -> bool {
        self.enable_dfs_channels
    }

    pub fn set_enable_dfs_channels(&mut self, value: bool) {
        self.enable_dfs_channels = value;
    }

    pub fn save_pcap(&self) -> bool {
        self.save_pcap
    }

    pub fn set_save_pcap(&mut self, value: bool) {
        self.save_pcap = value;
    }

    pub fn save_probed_ssids(&self) -> bool {
        self.save_probed_ssids
    }

    pub fn set_save_probed_ssids(&mut self, value: bool) {
        self.save_probed_ssids = value;
    }

    pub fn captures_dir(&self) -> &PathInput {
        &self.captures_dir
    }

    pub fn captures_dir_mut(&mut self) -> &mut PathInput {
        &mut self.captures_dir
    }

    pub fn auto_crack_options(&self) -> Vec<(String, String)> {
        auto_crack_options()
    }

    pub fn chosen_auto_crack(&self) -> &str {
        &self.chosen_tool
    }

    pub fn configure_button_visible(&self) -> bool {
        !self.chosen_tool.is_empty()
    }

    pub fn choose_auto_crack(&mut self, value: &str) {
        self.chosen_tool = value.to_string();
    }

    /// Selecting a tool that still lacks saved config asks the caller to open
    /// its configure modal; the previous choice is restored if it stays unset.
    pub fn select_auto_crack(&mut self, value: &str) -> Option<ConfigureRequest> {
        if value == self.chosen_tool {
            return None;
        }
        let previous = self.chosen_tool.clone();
        self.choose_auto_crack(value);
        let tool = ToolName::parse(value)?;
        if auto_crack_tool(&self.config, tool) {
            self.pending_revert = None;
            return None;
        }
        self.pending_revert = Some((tool, previous.clone()));
        Some(self.configure_request(tool))
    }

    pub fn configure_pressed(&mut self) -> Option<ConfigureRequest> {
        let tool = ToolName::parse(&self.chosen_tool)?;
        Some(self.configure_request(tool))
    }

    fn configure_request(&self, tool: ToolName) -> ConfigureRequest {
        ConfigureRequest {
            tool,
            confirm_label: SAVE_LABEL.to_string(),
            probed_ssids: self.probed_ssids.clone(),
        }
    }

    /// Result of the nested configure modal: copy its settings over, and undo
    /// the selection when the tool is still unconfigured.
    pub fn complete_configure(&mut self, updated: Option<&Config>) {
        if let Some(updated) = updated {
            self.config.cpu_crack = updated.cpu_crack.clone();
            self.config.hashcat = updated.hashcat.clone();
            self.config.hashtopolis = updated.hashtopolis.clone();
        }
        if let Some((tool, previous)) = self.pending_revert.clone() {
            if !auto_crack_tool(&self.config, tool) {
                self.choose_auto_crack(&previous);
            }
            self.pending_revert = None;
        }
    }

    pub fn notifications(&self) -> &[Notification] {
        &self.notifications
    }

    pub fn refreshed(&self) -> bool {
        self.refreshed
    }

    pub fn dismissed(&self) -> bool {
        self.dismissed
    }

    pub fn saved_config(&self) -> Option<&Config> {
        self.saved_config.as_ref()
    }

    pub fn save(&mut self, store: &dyn ConfigStore) {
        self.config.theme = self.theme.clone();
        self.config.captures_dir = self.captures_dir.value().to_string();
        self.refreshed = true;
        self.config.save_pcap = self.save_pcap;
        self.config.save_probed_ssids = self.save_probed_ssids;
        self.config.enable_dfs_channels = self.enable_dfs_channels;
        self.config.auto_crack = ToolName::parse(&self.chosen_tool);
        self.config.scanner_sort_delay = self.sort_delay;
        if let Err(err) = self.config.save_with(store) {
            self.notifications.push(Notification::new(
                err.to_string(),
                Some(CONFIG_ERROR_TITLE),
                None,
            ));
        }
        self.saved_config = Some(self.config.clone());
        self.dismissed = true;
    }

    pub fn cancel(&mut self) {
        self.config.theme = self.original_theme.clone();
        self.config.scanner_sort_delay = self.original_sort_delay;
        self.theme = self.original_theme.clone();
        self.sort_delay = self.original_sort_delay;
        self.dismissed = true;
    }
}
