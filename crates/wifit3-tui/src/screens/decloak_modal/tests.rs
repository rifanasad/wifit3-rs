use super::*;
use crate::screens::decloak::{line_count_bytes, wordlist_head_bytes};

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
    let io =
        FakeIo { files: vec![("words.txt", b"a\nb\n".to_vec())], fail: false, fail_head: false };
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

    let fail_io = FakeIo { files: vec![("w.txt", b"a\n".to_vec())], fail: true, fail_head: false };
    modal.edit_wordlist("w.txt", &fail_io);
    assert_eq!(modal.status(), "w.txt: Permission denied");
    assert!(modal.status_error());
    // Count failed, so wordlist_lines stays 0 and submit falls back to the candidates text.
    assert!(modal.submit(&fail_io).is_ok());
    modal.edit_candidates("");
    assert_eq!(modal.submit(&fail_io).unwrap_err(), NO_CANDIDATE_ERROR);

    let bad_head = FakeIo { files: vec![("w.txt", b"a\n".to_vec())], fail: false, fail_head: true };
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
