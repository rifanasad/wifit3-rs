//! Decloak hidden-network launch modal: candidate SSIDs and probe methods.
//!
//! Mirrors `focus_v2/decloak_modal.py`. File system access for the optional
//! wordlist (`is_file`, `line_count`, `wordlist_head`) is injected through
//! [`WordlistIo`] so the modal works headless with deterministic test doubles;
//! [`RealFs`] uses `std::fs`.
//!
//! The IO seam lives in `io` and the estimate/status recompute in `estimate`.

use super::campaign_inputs::DecloakInput;
use super::decloak::{
    TRUNCATE_SECONDS, basename, candidates_from_base, seconds_per_ssid, sendable_ssids,
};

pub const PICK_METHOD_ERROR: &str = "Pick at least one method";
pub const NO_CANDIDATE_ERROR: &str = "No candidate SSIDs to send";

mod estimate;
mod io;

pub use io::{RealFs, WordlistIo};

#[derive(Debug, Clone)]
pub struct DecloakInputModal {
    pub bssid: String,
    base_ssid: String,
    remembered: String,
    candidates_text: String,
    wordlist_path: String,
    candidates_visible: bool,
    use_directed_probe: bool,
    use_broadcast_probe: bool,
    use_authassoc_probe: bool,
    truncate_seconds: Option<u64>,
    wordlist_lines: usize,
    visible_truncates: Vec<u64>,
    status: String,
    status_error: bool,
}

impl DecloakInputModal {
    pub fn new(bssid: &str, base_ssid: &str, remembered: &str) -> Self {
        let methods = DecloakInput::default();
        let mut modal = Self {
            bssid: bssid.to_string(),
            base_ssid: base_ssid.to_string(),
            remembered: remembered.to_string(),
            candidates_text: String::new(),
            wordlist_path: String::new(),
            candidates_visible: true,
            use_directed_probe: methods.use_directed_probe,
            use_broadcast_probe: methods.use_broadcast_probe,
            use_authassoc_probe: methods.use_authassoc_probe,
            truncate_seconds: None,
            wordlist_lines: 0,
            visible_truncates: Vec::new(),
            status: String::new(),
            status_error: false,
        };
        modal.candidates_text = modal.guesses(base_ssid).join("\n");
        modal.update_estimate();
        modal
    }

    pub fn title_text(&self) -> String {
        format!("Decloak Hidden Network ({})", self.bssid)
    }

    pub fn base_ssid(&self) -> &str {
        &self.base_ssid
    }

    pub fn candidates_text(&self) -> &str {
        &self.candidates_text
    }

    pub fn wordlist_path(&self) -> &str {
        &self.wordlist_path
    }

    pub fn candidates_visible(&self) -> bool {
        self.candidates_visible
    }

    pub fn methods(&self) -> DecloakInput {
        DecloakInput {
            candidate_ssids: Vec::new(),
            use_directed_probe: self.use_directed_probe,
            use_broadcast_probe: self.use_broadcast_probe,
            use_authassoc_probe: self.use_authassoc_probe,
        }
    }

    pub fn truncate_seconds(&self) -> Option<u64> {
        self.truncate_seconds
    }

    pub fn wordlist_lines(&self) -> usize {
        self.wordlist_lines
    }

    pub fn visible_truncates(&self) -> &[u64] {
        &self.visible_truncates
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn status_error(&self) -> bool {
        self.status_error
    }

    fn guesses(&self, base_ssid: &str) -> Vec<String> {
        candidates_from_base(base_ssid, &self.remembered)
    }

    fn set_status(&mut self, message: impl Into<String>, error: bool) {
        self.status = message.into();
        self.status_error = error;
    }

    /// Base SSID edited: remember it, drop any picked wordlist when non-empty,
    /// and regenerate the candidate guesses.
    pub fn edit_base_ssid(&mut self, value: &str) {
        self.base_ssid = value.to_string();
        if !value.is_empty() {
            self.wordlist_path.clear();
        }
        self.candidates_visible = self.wordlist_path.is_empty();
        self.candidates_text = self.guesses(value).join("\n");
        self.update_estimate();
    }

    /// Wordlist path edited. A non-empty path that is not a file yet is treated
    /// as still-being-typed and ignored; an empty path clears the line count.
    pub fn edit_wordlist(&mut self, value: &str, io: &impl WordlistIo) {
        self.wordlist_path = value.to_string();
        if !value.is_empty() && !io.is_file(value) {
            return;
        }
        self.candidates_visible = value.is_empty();
        if value.is_empty() {
            self.wordlist_lines = 0;
            self.update_estimate();
            return;
        }
        let lines = match io.count_lines(value) {
            Ok(lines) => lines,
            Err(err) => {
                self.set_status(format!("{}: {err}", basename(value)), true);
                return;
            }
        };
        if lines as f64 * seconds_per_ssid(&self.methods()) > TRUNCATE_SECONDS[2] as f64 {
            self.truncate_seconds = Some(TRUNCATE_SECONDS[0]);
        }
        self.wordlist_lines = lines;
        self.update_estimate();
    }

    pub fn edit_candidates(&mut self, text: &str) {
        self.candidates_text = text.to_string();
        self.update_estimate();
    }

    pub fn set_directed_probe(&mut self, value: bool) {
        self.use_directed_probe = value;
        self.update_estimate();
    }

    pub fn set_broadcast_probe(&mut self, value: bool) {
        self.use_broadcast_probe = value;
        self.update_estimate();
    }

    pub fn set_authassoc_probe(&mut self, value: bool) {
        self.use_authassoc_probe = value;
        self.update_estimate();
    }

    /// Truncate button click: toggle that bucket on, or off when re-clicked.
    pub fn click_truncate(&mut self, seconds: u64) {
        if !TRUNCATE_SECONDS.contains(&seconds) {
            return;
        }
        self.truncate_seconds =
            if self.truncate_seconds == Some(seconds) { None } else { Some(seconds) };
        self.update_estimate();
    }

    fn fail(&mut self, message: &str) -> Result<DecloakInput, String> {
        self.set_status(message, true);
        Err(message.to_string())
    }

    /// `Decloak` click: validate and produce the typed input, reading the
    /// wordlist head through `io` when one was picked.
    pub fn submit(&mut self, io: &impl WordlistIo) -> Result<DecloakInput, String> {
        let mut methods = self.methods();
        let per_ssid = seconds_per_ssid(&methods);
        if per_ssid == 0.0 {
            return self.fail(PICK_METHOD_ERROR);
        }
        let limit = self.truncate_seconds.map(|seconds| (seconds as f64 / per_ssid) as usize);
        if self.wordlist_lines > 0 {
            let count = limit.filter(|&value| value != 0).unwrap_or(self.wordlist_lines);
            let head = match io.head(&self.wordlist_path, count) {
                Ok(head) => head,
                Err(err) => {
                    return self.fail(&format!("{}: {err}", basename(&self.wordlist_path)));
                }
            };
            methods.candidate_ssids = sendable_ssids(&head);
        } else {
            let lines: Vec<String> = self
                .candidates_text
                .split('\n')
                .map(|line| line.strip_suffix('\r').unwrap_or(line))
                .map(str::to_string)
                .collect();
            let sendable = sendable_ssids(&lines);
            methods.candidate_ssids = match limit {
                Some(limit) => sendable.into_iter().take(limit).collect(),
                None => sendable,
            };
        }
        if methods.candidate_ssids.is_empty() {
            return self.fail(NO_CANDIDATE_ERROR);
        }
        self.set_status("", false);
        Ok(methods)
    }

    /// `Cancel` / Esc dismisses with no input.
    pub fn cancel(self) -> Option<DecloakInput> {
        None
    }
}

#[cfg(test)]
mod tests;
