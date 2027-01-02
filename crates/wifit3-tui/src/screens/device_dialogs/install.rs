#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmInstall {
    pub title: String,
    pub link_label: String,
    pub warning: String,
    pub verb: String,
    pub confirm_label: String,
    pub also: String,
    pub full: String,
    pub short: String,
}

impl ConfirmInstall {
    pub fn new(description: impl Into<String>) -> Self {
        Self::with_options(description, None, None, None, None, None, None, None)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn with_options(
        description: impl Into<String>,
        chipset: Option<String>,
        title: Option<String>,
        link_label: Option<String>,
        warning: Option<String>,
        verb: Option<String>,
        confirm_label: Option<String>,
        also: Option<String>,
    ) -> Self {
        let full = description.into();
        let short = (chipset
            .clone()
            .unwrap_or_else(|| full.split('(').next().unwrap_or("").trim().to_string()))
        .chars()
        .take(18)
        .collect();
        Self {
            title: title.unwrap_or_else(|| {
                "Wifit3 needs the WinUSB driver to talk to this card".to_string()
            }),
            link_label: link_label.unwrap_or_else(|| "WinUSB Driver".to_string()),
            warning: warning.unwrap_or_default(),
            verb: verb.unwrap_or_else(|| "Install WinUSB for".to_string()),
            confirm_label: confirm_label.unwrap_or_else(|| "Install".to_string()),
            also: also.unwrap_or_default(),
            full,
            short,
        }
    }

    pub fn question(&self) -> String {
        format!(
            "{} {}{}?",
            self.verb,
            self.full,
            if self.also.is_empty() { String::new() } else { format!(" {}", self.also) }
        )
    }

    pub fn decide(&mut self, yes: bool) -> bool {
        yes
    }
}
