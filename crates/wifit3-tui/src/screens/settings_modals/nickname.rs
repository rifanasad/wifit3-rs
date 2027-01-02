use super::*;
#[derive(Debug, Clone)]
pub struct NicknameModal {
    config: Config,
    ssid: Option<String>,
    bssid: String,
    value: String,
    notifications: Vec<Notification>,
    outcome: Option<bool>,
}

impl NicknameModal {
    pub fn new(config: &Config, ssid: Option<&str>, bssid: &str) -> Self {
        Self {
            config: config.clone(),
            ssid: ssid.map(str::to_string),
            bssid: bssid.to_string(),
            value: config.nickname(bssid).unwrap_or("").to_string(),
            notifications: Vec::new(),
            outcome: None,
        }
    }

    pub fn title(&self) -> &'static str {
        NICKNAME_TITLE
    }

    pub fn network_text(&self) -> &str {
        match &self.ssid {
            Some(ssid) if !ssid.is_empty() => ssid,
            _ => HIDDEN_NETWORK,
        }
    }

    pub fn placeholder(&self) -> &'static str {
        NICKNAME_PLACEHOLDER
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn set_value(&mut self, value: &str) {
        self.value = value.to_string();
    }

    pub fn notifications(&self) -> &[Notification] {
        &self.notifications
    }

    pub fn outcome(&self) -> Option<bool> {
        self.outcome
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn save(&mut self, store: &dyn ConfigStore) -> bool {
        let nickname = self.value.trim().to_string();
        self.config.set_nickname(&self.bssid, &nickname);
        if let Err(err) = self.config.save_with(store) {
            self.notifications.push(Notification::new(
                err.to_string(),
                Some(CONFIG_TITLE),
                Some("error"),
            ));
        }
        let message = if nickname.is_empty() { "Nickname cleared" } else { "Nickname saved" };
        self.notifications.push(Notification::new(message, None, None));
        self.outcome = Some(true);
        true
    }

    pub fn cancel(&mut self) -> bool {
        self.outcome = Some(false);
        false
    }
}
