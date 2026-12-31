// Interim `#![allow(dead_code)]`: these items are not yet referenced by
// non-test code (batch 11.5 wires the vault models through the Vault
// workspace; tracked for the follow-up UI wiring lanes).
#![allow(dead_code)]
//! Headless credential modals: Add Credential, Import results and Confirm.
//!
//! Mirrors `screens/vault/modals/{add_credential,import_results,confirm}.py`.
//! Validation strings and button labels match the baseline; Rich markup is
//! stripped into plain text (typed difference).

use std::collections::BTreeSet;

use wifit3_types::{CaptureType, displayable_ssid};

pub const ADD_TITLE: &str = "Add Credential";
pub const ADD_NETWORK: &str = "Network";
pub const ADD_BSSID: &str = "BSSID";
pub const ADD_KIND: &str = "Credential type";
pub const ADD_CREDENTIAL: &str = "Credential";
pub const ADD_CANCEL: &str = "Cancel";
pub const ADD_CONFIRM: &str = "Add";
pub const ADD_SSID_PLACEHOLDER: &str = "SSID";
pub const ADD_BSSID_PLACEHOLDER: &str = "aa:bb:cc:dd:ee:ff";

pub const IMPORT_TITLE: &str = "Vault: Import results";
pub const IMPORT_OK: &str = "OK";
pub const CONFIRM_NO: &str = "No";
pub const CONFIRM_YES: &str = "Yes";

pub const PLACEHOLDER_WPA_PSK: &str = "8-63 character passphrase or 64 hex digits";
pub const PLACEHOLDER_WPS_PIN: &str = "4 or 8 digit PIN";
pub const PLACEHOLDER_WEP: &str = "5/13 ASCII characters or 10/26 hex digits";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualCredential {
    pub kind: CaptureType,
    pub ssid: String,
    pub bssid: String,
    pub value: String,
    pub ssid_bytes: Option<Vec<u8>>,
}

pub fn credential_kinds() -> [(CaptureType, &'static str); 3] {
    [
        (CaptureType::WpaPsk, "WPA PSK"),
        (CaptureType::WpsPin, "WPS PIN"),
        (CaptureType::Wep, "WEP key"),
    ]
}

pub fn placeholder_for(kind: CaptureType) -> &'static str {
    match kind {
        CaptureType::WpaPsk => PLACEHOLDER_WPA_PSK,
        CaptureType::WpsPin => PLACEHOLDER_WPS_PIN,
        CaptureType::Wep => PLACEHOLDER_WEP,
        _ => PLACEHOLDER_WPA_PSK,
    }
}

fn is_hex_digit(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

fn fullmatch_digits(value: &str, widths: &[usize]) -> bool {
    let chars: Vec<char> = value.chars().collect();
    widths.contains(&chars.len()) && chars.iter().all(|ch| ch.is_ascii_digit())
}

fn fullmatch_hex(value: &str, widths: &[usize]) -> bool {
    let bytes = value.as_bytes();
    widths.contains(&bytes.len()) && bytes.iter().all(|byte| is_hex_digit(*byte))
}

fn fullmatch_hex_digits(value: &str, width: usize) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == width && bytes.iter().all(|byte| is_hex_digit(*byte))
}

/// `[0-9a-f]{2}(?::[0-9a-f]{2}){5}` anchored, lowercase only (baseline).
pub fn valid_bssid(bssid: &str) -> bool {
    let parts: Vec<&str> = bssid.split(':').collect();
    parts.len() == 6
        && parts.iter().all(|part| {
            part.len() == 2
                && part.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

fn is_valid_psk(psk: &str) -> bool {
    let bytes: Vec<u8> = if psk.starts_with("$HEX[") && psk.ends_with(']') {
        let inner = &psk[5..psk.len() - 1];
        if inner.len() % 2 == 0 && inner.bytes().all(is_hex_digit) {
            inner
                .as_bytes()
                .chunks(2)
                .map(|pair| {
                    let hi = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
                    let lo = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
                    (hi << 4) | lo
                })
                .collect()
        } else {
            psk.as_bytes().to_vec()
        }
    } else {
        psk.as_bytes().to_vec()
    };
    (8..=63).contains(&bytes.len())
}

/// Why the typed credential can't be saved, or `None` when valid.
pub fn credential_error(
    ssid_bytes: &[u8],
    bssid: &str,
    kind: CaptureType,
    value: &str,
) -> Option<&'static str> {
    if ssid_bytes.is_empty() || ssid_bytes.len() > 32 {
        return Some("SSID must be 1-32 bytes");
    }
    if !valid_bssid(bssid) {
        return Some("Enter a colon-separated BSSID");
    }
    match kind {
        CaptureType::WpaPsk => {
            if !(is_valid_psk(value) || fullmatch_hex_digits(value, 64)) {
                return Some("WPA PSK must be 8-63 bytes or 64 hex digits");
            }
        }
        CaptureType::WpsPin => {
            if !fullmatch_digits(value, &[4, 8]) {
                return Some("WPS PIN must contain 4 or 8 digits");
            }
        }
        CaptureType::Wep => {
            let ascii_len = value.chars().count();
            let ascii = (ascii_len == 5 || ascii_len == 13) && value.is_ascii();
            if !(ascii || fullmatch_hex(value, &[10, 26])) {
                return Some("WEP key must be 5/13 ASCII characters or 10/26 hex digits");
            }
        }
        _ => {}
    }
    None
}

#[derive(Debug, Clone)]
pub struct AddCredentialModal {
    ssid: String,
    bssid: String,
    locked_ssid: Option<Vec<u8>>,
    kind: CaptureType,
    value: String,
    status: String,
    dismissed: Option<ManualCredential>,
}

impl AddCredentialModal {
    pub fn new(ssid: &str, bssid: &str, ssid_bytes: Option<&[u8]>) -> Self {
        let locked =
            ssid_bytes.filter(|bytes| bytes != &ssid.as_bytes()).map(|bytes| bytes.to_vec());
        Self {
            ssid: ssid.to_string(),
            bssid: bssid.to_string(),
            locked_ssid: locked,
            kind: CaptureType::WpaPsk,
            value: String::new(),
            status: String::new(),
            dismissed: None,
        }
    }

    pub fn title(&self) -> &'static str {
        ADD_TITLE
    }

    pub fn ssid_input(&self) -> String {
        match &self.locked_ssid {
            Some(bytes) => displayable_ssid(bytes),
            None => self.ssid.clone(),
        }
    }

    pub fn ssid_locked(&self) -> bool {
        self.locked_ssid.is_some()
    }

    pub fn set_ssid(&mut self, ssid: &str) {
        if self.locked_ssid.is_none() {
            self.ssid = ssid.to_string();
        }
    }

    pub fn bssid_input(&mut self, bssid: &str) {
        self.bssid = bssid.to_string();
    }

    pub fn bssid(&self) -> &str {
        &self.bssid
    }

    pub fn kind(&self) -> CaptureType {
        self.kind
    }

    pub fn set_kind(&mut self, kind: CaptureType) {
        self.kind = kind;
    }

    pub fn placeholder(&self) -> &'static str {
        placeholder_for(self.kind)
    }

    pub fn set_value(&mut self, value: &str) {
        self.value = value.to_string();
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn dismissed(&self) -> Option<&ManualCredential> {
        self.dismissed.as_ref()
    }

    /// Submit the dialog; on error the status line is set and `None` returned.
    pub fn submit(&mut self) -> Option<ManualCredential> {
        let (ssid, ssid_bytes) = match &self.locked_ssid {
            Some(bytes) => (self.ssid.clone(), bytes.clone()),
            None => {
                let ssid = self.ssid.trim().to_string();
                let bytes = ssid.as_bytes().to_vec();
                (ssid, bytes)
            }
        };
        let bssid = self.bssid.trim().to_lowercase();
        if let Some(error) = credential_error(&ssid_bytes, &bssid, self.kind, &self.value) {
            self.status = error.to_string();
            return None;
        }
        let credential = ManualCredential {
            kind: self.kind,
            ssid,
            bssid,
            value: self.value.clone(),
            ssid_bytes: Some(ssid_bytes),
        };
        self.dismissed = Some(credential.clone());
        Some(credential)
    }

    pub fn cancel(&mut self) {
        self.dismissed = None;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportResult {
    pub files: usize,
    pub handshakes: usize,
    pub pmkids: usize,
    pub keys: usize,
    pub bssids: BTreeSet<String>,
    pub duplicates: usize,
    pub problems: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryLine {
    pub count: usize,
    pub label: String,
    pub color: &'static str,
    pub text: String,
}

/// `Imported N files:`, then one right-aligned line per non-zero count.
pub fn import_summary_lines(result: &ImportResult) -> (String, Vec<SummaryLine>) {
    let rows: Vec<(usize, &str, &str, &'static str)> = vec![
        (result.bssids.len(), "Access Point", "Access Points", "$text-success"),
        (result.handshakes, "Handshake", "Handshakes", "$text-success"),
        (result.pmkids, "PMKID", "PMKIDs", "$text-success"),
        (result.keys, "Key", "Keys", "$text-success"),
        (result.duplicates, "Already in Vault", "Already in Vault", ""),
        (result.problems.len(), "Error", "Errors", "$text-error"),
    ];
    let width = rows.iter().map(|(count, ..)| count.to_string().len()).max().unwrap_or(1);
    let header =
        format!("Imported {} {}:", result.files, if result.files == 1 { "file" } else { "files" });
    let lines = rows
        .into_iter()
        .filter(|(count, ..)| *count > 0)
        .map(|(count, singular, plural, color)| {
            let label = if count == 1 { singular } else { plural };
            SummaryLine {
                count,
                label: label.to_string(),
                color,
                text: format!("  {:>width$} {label}", count),
            }
        })
        .collect();
    (header, lines)
}

pub fn import_summary(result: &ImportResult) -> String {
    let (header, lines) = import_summary_lines(result);
    let mut all = vec![header];
    all.extend(lines.into_iter().map(|line| line.text));
    all.join("\n")
}

#[derive(Debug, Clone)]
pub struct ImportResultsModal {
    result: ImportResult,
    dismissed: bool,
}

impl ImportResultsModal {
    pub fn new(result: ImportResult) -> Self {
        Self { result, dismissed: false }
    }

    pub fn title(&self) -> &'static str {
        IMPORT_TITLE
    }

    pub fn summary(&self) -> String {
        import_summary(&self.result)
    }

    pub fn problem_lines(&self) -> Vec<String> {
        self.result.problems.iter().map(|(name, problem)| format!("{name} - {problem}")).collect()
    }

    pub fn press_ok(&mut self) {
        self.dismissed = true;
    }

    pub fn dismissed(&self) -> bool {
        self.dismissed
    }
}

/// Strip Rich-style `[...]` markup tags (plain-text typed difference).
pub fn strip_markup(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'[') {
            out.push(chars.next().unwrap_or('['));
            continue;
        }
        if ch == '[' {
            let mut consumed = String::new();
            let mut closed = false;
            for next in chars.by_ref() {
                consumed.push(next);
                if next == ']' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                out.push('[');
                out.push_str(&consumed);
            }
            continue;
        }
        out.push(ch);
    }
    out
}

#[derive(Debug, Clone)]
pub struct ConfirmModal {
    prompt: String,
    focus: &'static str,
    dismissed: Option<bool>,
}

impl ConfirmModal {
    pub fn new(prompt: &str) -> Self {
        Self { prompt: strip_markup(prompt), focus: CONFIRM_NO, dismissed: None }
    }

    pub fn prompt(&self) -> &str {
        &self.prompt
    }

    pub fn focus(&self) -> &'static str {
        self.focus
    }

    pub fn press_yes(&mut self) {
        self.dismissed = Some(true);
    }

    pub fn press_no(&mut self) {
        self.dismissed = Some(false);
    }

    pub fn cancel(&mut self) {
        self.dismissed = Some(false);
    }

    pub fn dismissed(&self) -> Option<bool> {
        self.dismissed
    }
}

#[cfg(test)]
#[path = "credential_modals_tests.rs"]
mod tests;
