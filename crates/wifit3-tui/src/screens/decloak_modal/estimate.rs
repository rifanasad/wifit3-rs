use super::super::decloak::{TRUNCATE_SECONDS, eta_text, seconds_per_ssid, sendable_ssids};
use super::{DecloakInputModal, NO_CANDIDATE_ERROR, PICK_METHOD_ERROR};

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

impl DecloakInputModal {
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
}
