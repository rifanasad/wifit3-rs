#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmUninstall {
    pub name: String,
    pub os_kind: String,
    pub siblings: Vec<String>,
    pub has_own_files: bool,
}

impl ConfirmUninstall {
    pub fn new(name: impl Into<String>, os_kind: impl Into<String>) -> Self {
        Self { name: name.into(), os_kind: os_kind.into(), siblings: vec![], has_own_files: true }
    }
    pub fn with_siblings(mut self, siblings: Vec<String>, has_own_files: bool) -> Self {
        self.siblings = siblings;
        self.has_own_files = has_own_files;
        self
    }

    pub fn body_text(&self) -> String {
        let os =
            if self.os_kind == "win" || self.os_kind == "linux" { &self.os_kind } else { "win" };
        let base = if os == "win" {
            format!(
                "This removes the WinUSB driver wifit3 installed for {}, so Windows sees it as a normal wireless adapter again.",
                self.name
            )
        } else {
            format!("This uninstalls Wifit3's udev and modprobe rules for {}.", self.name)
        };
        if self.siblings.is_empty() {
            return base;
        }
        let others = self.siblings.join(", ");
        let n = self.siblings.len();
        if self.has_own_files {
            format!(
                "{}\n\nThe kernel module is also blocked by {} other rule{}:\n{}",
                base,
                n,
                if n == 1 { "" } else { "s" },
                others
            )
        } else {
            format!(
                "The card returns to normal (kernel-bound) on the next replug.\n\nRemove wifit3's {} udev + modprobe rule{} for {}?",
                n,
                if n == 1 { "" } else { "s" },
                others
            )
        }
    }

    pub fn choices(&self) -> Vec<&'static str> {
        if !self.siblings.is_empty() && self.has_own_files {
            vec!["narrow", "wide"]
        } else if !self.siblings.is_empty() {
            vec!["wide"]
        } else {
            vec!["narrow"]
        }
    }

    pub fn decide(&mut self, choice: Option<&str>) -> Option<String> {
        choice.map(|s| s.to_string())
    }
}
