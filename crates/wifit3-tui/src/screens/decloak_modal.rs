//! Decloak hidden-network launch modal: candidate SSIDs and probe methods.
//!
//! Mirrors `focus_v2/decloak_modal.py`. File system access for the optional
//! wordlist (`is_file`, `line_count`, `wordlist_head`) is injected through
//! [`WordlistIo`] so the modal works headless with deterministic test doubles;
//! [`RealFs`] uses `std::fs`.

use super::campaign_inputs::DecloakInput;
use super::decloak::{
    TRUNCATE_SECONDS, basename, candidates_from_base, eta_text, line_count_bytes, seconds_per_ssid,
    sendable_ssids, wordlist_head_bytes,
};

pub const PICK_METHOD_ERROR: &str = "Pick at least one method";
pub const NO_CANDIDATE_ERROR: &str = "No candidate SSIDs to send";

pub trait WordlistIo {
    fn is_file(&self, path: &str) -> bool;
    fn count_lines(&self, path: &str) -> Result<usize, String>;
    fn head(&self, path: &str, limit: usize) -> Result<Vec<String>, String>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RealFs;

impl WordlistIo for RealFs {
    fn is_file(&self, path: &str) -> bool {
        std::fs::metadata(path).map(|meta| meta.is_file()).unwrap_or(false)
    }

    fn count_lines(&self, path: &str) -> Result<usize, String> {
        let bytes = std::fs::read(path).map_err(|err| err.to_string())?;
        Ok(line_count_bytes(&bytes))
    }

    fn head(&self, path: &str, limit: usize) -> Result<Vec<String>, String> {
        let bytes = std::fs::read(path).map_err(|err| err.to_string())?;
        Ok(wordlist_head_bytes(&bytes, limit))
    }
}

fn comma(value: usize) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (index, ch) in digits.chars().rev().enumerate() {
        if index > 0 && index % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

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

    /// Recompute the visible truncate buttons and the estimate/error status.
    pub fn update_estimate(&mut self) {
        let methods = self.methods();
        let per_ssid = seconds_per_ssid(&methods);
        let written: Vec<String> = self
            .candidates_text
            .split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line))
            .filter(|line| !line.trim().is_empty())
            .map(str::to_string)
            .collect();
        let sendable = sendable_ssids(&written);
        let mut ssid_count =
            if self.wordlist_lines > 0 { self.wordlist_lines } else { sendable.len() };
        let untruncated_eta = ssid_count as f64 * per_ssid;
        let would_shorten: Vec<u64> = TRUNCATE_SECONDS
            .iter()
            .copied()
            .filter(|&seconds| untruncated_eta > seconds as f64)
            .collect();
        let truncate = self.truncate_seconds.filter(|seconds| would_shorten.contains(seconds));
        self.visible_truncates = would_shorten;

        if per_ssid == 0.0 {
            self.set_status(PICK_METHOD_ERROR, true);
            return;
        }
        if let Some(seconds) = truncate {
            ssid_count = ssid_count.min((seconds as f64 / per_ssid) as usize);
        }
        if ssid_count == 0 {
            self.set_status(NO_CANDIDATE_ERROR, true);
            return;
        }
        let methods_on = usize::from(self.use_directed_probe)
            + usize::from(self.use_broadcast_probe)
            + usize::from(self.use_authassoc_probe);
        let requests = ssid_count * methods_on;
        let mut status = format!(
            "{} SSIDs, {} requests, ETA {}",
            comma(ssid_count),
            comma(requests),
            eta_text(ssid_count as f64 * per_ssid)
        );
        if let Some(seconds) = truncate {
            status.push_str(&format!(" (truncated to {} min)", seconds / 60));
        }
        if self.wordlist_lines == 0 && written.len() > sendable.len() {
            status.push_str(&format!(" ({} dropped)", comma(written.len() - sendable.len())));
        }
        self.set_status(status, false);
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
mod tests {
    use super::*;

    struct FakeIo {
        files: Vec<(&'static str, Vec<u8>)>,
        fail: bool,
        fail_head: bool,
    }

    impl WordlistIo for FakeIo {
        fn is_file(&self, path: &str) -> bool {
            self.files.iter().any(|(name, _)| *name == path)
        }

        fn count_lines(&self, path: &str) -> Result<usize, String> {
            if self.fail {
                return Err("Permission denied".into());
            }
            let (_, bytes) = self.files.iter().find(|(name, _)| *name == path).ok_or("missing")?;
            Ok(line_count_bytes(bytes))
        }

        fn head(&self, path: &str, limit: usize) -> Result<Vec<String>, String> {
            if self.fail || self.fail_head {
                return Err("Permission denied".into());
            }
            let (_, bytes) = self.files.iter().find(|(name, _)| *name == path).ok_or("missing")?;
            Ok(wordlist_head_bytes(bytes, limit))
        }
    }

    #[test]
    fn defaults_prefill_guesses_and_estimate() {
        let mut modal = DecloakInputModal::new("00:00:00:00:00:01", "Alpha", "");
        assert_eq!(modal.title_text(), "Decloak Hidden Network (00:00:00:00:00:01)");
        assert!(modal.candidates_text().contains("Alpha"));
        assert!(modal.methods().use_directed_probe);
        assert!(!modal.methods().use_broadcast_probe);
        assert!(!modal.methods().use_authassoc_probe);
        assert!(!modal.status_error());
        assert!(modal.status().contains("ETA "));
        // 76ish candidates * 0.15s is under 300s so no truncate buttons.
        assert!(modal.visible_truncates().is_empty());

        let input =
            modal.submit(&FakeIo { files: vec![], fail: false, fail_head: false }).expect("submit");
        assert!(input.candidate_ssids.contains(&"Alpha".to_string()));
        assert!(input.use_directed_probe);
    }

    #[test]
    fn method_and_candidate_errors_match_baseline() {
        let mut modal = DecloakInputModal::new("00:00:00:00:00:01", "Alpha", "");
        modal.set_directed_probe(false);
        assert_eq!(modal.status(), "Pick at least one method");
        assert!(modal.status_error());
        assert_eq!(
            modal.submit(&FakeIo { files: vec![], fail: false, fail_head: false }).unwrap_err(),
            PICK_METHOD_ERROR
        );

        modal.set_directed_probe(true);
        modal.edit_candidates("  \n\n");
        assert_eq!(modal.status(), "No candidate SSIDs to send");
        assert!(modal.status_error());
        assert_eq!(
            modal.submit(&FakeIo { files: vec![], fail: false, fail_head: false }).unwrap_err(),
            NO_CANDIDATE_ERROR
        );
    }

    #[test]
    fn dropped_candidates_count_and_base_edit_clears_wordlist() {
        let io = FakeIo {
            files: vec![("words.txt", b"a\nb\n".to_vec())],
            fail: false,
            fail_head: false,
        };
        let mut modal = DecloakInputModal::new("00:00:00:00:00:01", "Alpha", "Saved");
        modal.edit_candidates("one\ntwo\none\n\n");
        assert!(modal.status().ends_with("(1 dropped)"));
        // Base edit clears the wordlist input and resets candidates.
        modal.edit_wordlist("words.txt", &io);
        assert!(!modal.candidates_visible());
        assert_eq!(modal.wordlist_lines(), 2);
        modal.edit_base_ssid("Beta");
        assert_eq!(modal.wordlist_path(), "");
        assert!(modal.candidates_visible());
        assert!(modal.candidates_text().contains("Beta"));
        assert!(!modal.candidates_text().contains("Alpha"));
        assert!(modal.candidates_text().lines().next() == Some("Saved"));
        assert!(modal.candidates_text().lines().nth(1) == Some("Beta"));
    }

    #[test]
    fn wordlist_io_errors_and_wordlist_submit() {
        let missing = FakeIo { files: vec![], fail: false, fail_head: false };
        let mut modal = DecloakInputModal::new("00:00:00:00:00:01", "Alpha", "");
        modal.edit_wordlist("/tmp/nope.txt", &missing);
        // Not a file yet: ignored while typing.
        assert_eq!(modal.wordlist_path(), "/tmp/nope.txt");
        assert_eq!(modal.wordlist_lines(), 0);

        let fail_io =
            FakeIo { files: vec![("w.txt", b"a\n".to_vec())], fail: true, fail_head: false };
        modal.edit_wordlist("w.txt", &fail_io);
        assert_eq!(modal.status(), "w.txt: Permission denied");
        assert!(modal.status_error());
        // Count failed, so wordlist_lines stays 0 and submit falls back to the candidates text.
        assert!(modal.submit(&fail_io).is_ok());
        modal.edit_candidates("");
        assert_eq!(modal.submit(&fail_io).unwrap_err(), NO_CANDIDATE_ERROR);

        let bad_head =
            FakeIo { files: vec![("w.txt", b"a\n".to_vec())], fail: false, fail_head: true };
        modal.edit_wordlist(
            "w.txt",
            &FakeIo { files: vec![("w.txt", b"a\n".to_vec())], fail: false, fail_head: false },
        );
        assert_eq!(modal.wordlist_lines(), 1);
        assert_eq!(modal.submit(&bad_head).unwrap_err(), "w.txt: Permission denied");
        assert_eq!(modal.status(), "w.txt: Permission denied");

        let mut lines = Vec::new();
        for index in 0..5 {
            lines.extend_from_slice(format!("ssid{index}\n").as_bytes());
        }
        let io = FakeIo { files: vec![("w.txt", lines)], fail: false, fail_head: false };
        modal.edit_wordlist("w.txt", &io);
        assert_eq!(modal.wordlist_lines(), 5);
        assert!(!modal.candidates_visible());
        let input = modal.submit(&io).expect("wordlist submit");
        assert_eq!(input.candidate_ssids.len(), 5);
        assert_eq!(input.candidate_ssids[0], "ssid0");
    }

    #[test]
    fn truncate_buttons_rounding_and_slicing() {
        let mut modal = DecloakInputModal::new("00:00:00:00:00:01", "", "");
        modal.edit_candidates("");
        assert_eq!(modal.status(), NO_CANDIDATE_ERROR);
        assert!(modal.visible_truncates().is_empty());

        modal.set_authassoc_probe(true);
        assert!((seconds_per_ssid(&modal.methods()) - 1.15).abs() < 1e-9);
        // Enough candidates to exceed 300s (261 * 1.15 = 300.15).
        let names: Vec<String> = (0..5000).map(|i| format!("n{i}")).collect();
        modal.edit_candidates(&names.join("\n"));
        assert_eq!(modal.visible_truncates(), &[300, 1200, 3600][..]);
        modal.click_truncate(300);
        assert_eq!(modal.truncate_seconds(), Some(300));
        assert!(modal.status().contains("(truncated to 5 min)"));
        assert!(modal.status().contains("ETA 5 min"));
        let input =
            modal.submit(&FakeIo { files: vec![], fail: false, fail_head: false }).expect("submit");
        // floor(300 / 1.15) = 260
        assert_eq!(input.candidate_ssids.len(), 260);
        modal.click_truncate(300);
        assert_eq!(modal.truncate_seconds(), None);
        assert!(!modal.status().contains("truncated"));
        assert_eq!(modal.cancel(), None);
    }
}
