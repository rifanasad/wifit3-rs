//! Shared wordlist queue and cracking-tool state machine (`vault/tools/cracker.py`).
//!
//! The baseline's `CrackerTool[QueueT]` is generic over its queue type; here the
//! state machine lives on the `Cracker<Q: CrackerQueue>` trait and the queue
//! surface it needs on `CrackerQueue`. `CrackQueue` is the in-memory queue the
//! built-in CPU/SAE crackers drive; `HashcatQueue` (in `hashcat.rs`) adds the
//! log/potfile/keypress fields an external process needs.

use std::path::Path;

use wifit3_crypto::hc22000_format::{Hc22000Line, hex_to_bytes, read_hc22000};
use wifit3_crypto::passwords::all_ssid_variants;
use wifit3_storage::exhaustion::{SSID_VARIANTS_NAME, record_exhausted, ssid_variants_identity};
use wifit3_types::models::{JobAction, JobRecord, JobValue, ToolResult, ToolStatus};

/// Virtual queue entry for the embedded default-passphrase list. The Python
/// baseline inserts the resolved `default_passwords.txt` path; the Rust build
/// embeds the list, so the queue carries a sentinel with the same display name
/// and a stable exhaustion identity instead of a real file path.
pub const DEFAULT_PASSWORDS_ENTRY: &str = "builtin/default_passwords.txt";
pub const DEFAULT_PASSWORDS_IDENTITY: &str = "default-passwords:v1";

/// `all_ssid_variants` of every ESSID and BSSID in the capture's hashlines.
pub fn capture_ssid_variants(capture_path: &str) -> Vec<String> {
    let lines = read_hc22000(Path::new(capture_path));
    let networks: Vec<(Vec<u8>, String)> = lines
        .iter()
        .map(|(_, line)| (hex_to_bytes(&line.essid).unwrap_or_default(), line.bssid()))
        .collect();
    all_ssid_variants(&networks)
}

/// The queue of wordlists a cracker job walks, persisted in `job.tool_state`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CrackQueue {
    pub wordlists: Vec<String>,
    pub index: i64,
    pub stopped: bool,
    pub skipping_wordlist: bool,
    pub ssid: String,
    pub bssid: String,
    pub capture_ids: Vec<String>,
    pub identities: Vec<String>,
    pub ssid_passwords_index: Option<i64>,
    pub keys: Vec<String>,
    pub passwords_tried: i64,
    pub passwords_total: i64,
}

fn state_strings(state: &std::collections::BTreeMap<String, JobValue>, key: &str) -> Vec<String> {
    match state.get(key) {
        Some(JobValue::Array(items)) => {
            items.iter().filter_map(JobValue::as_str).map(str::to_string).collect()
        }
        _ => Vec::new(),
    }
}

fn state_i64(state: &std::collections::BTreeMap<String, JobValue>, key: &str) -> i64 {
    state.get(key).and_then(JobValue::as_i64).unwrap_or(0)
}

impl CrackQueue {
    pub fn from_job(job: &JobRecord) -> Self {
        let state = &job.tool_state;
        let ssid_passwords_index = match state.get("ssid_passwords_index") {
            Some(JobValue::Null) | None => None,
            Some(value) => value.as_i64(),
        };
        Self {
            wordlists: state_strings(state, "wordlists"),
            index: state_i64(state, "index"),
            stopped: state.get("stopped").and_then(JobValue::as_bool).unwrap_or(false),
            skipping_wordlist: state
                .get("skipping_wordlist")
                .and_then(JobValue::as_bool)
                .unwrap_or(false),
            ssid: state.get("ssid").and_then(JobValue::as_str).unwrap_or("").to_string(),
            bssid: state.get("bssid").and_then(JobValue::as_str).unwrap_or("").to_string(),
            capture_ids: state_strings(state, "capture_ids"),
            identities: state_strings(state, "identities"),
            ssid_passwords_index,
            keys: state_strings(state, "keys"),
            passwords_tried: state_i64(state, "passwords_tried"),
            passwords_total: state_i64(state, "passwords_total"),
        }
    }

    pub fn write_to(&self, job: &mut JobRecord) {
        let state = &mut job.tool_state;
        let strings = |values: &[String]| {
            JobValue::Array(values.iter().map(|value| JobValue::String(value.clone())).collect())
        };
        state.insert("wordlists".into(), strings(&self.wordlists));
        state.insert("index".into(), JobValue::Int(self.index));
        state.insert("stopped".into(), JobValue::Bool(self.stopped));
        state.insert("skipping_wordlist".into(), JobValue::Bool(self.skipping_wordlist));
        state.insert("ssid".into(), JobValue::String(self.ssid.clone()));
        state.insert("bssid".into(), JobValue::String(self.bssid.clone()));
        state.insert("capture_ids".into(), strings(&self.capture_ids));
        state.insert("identities".into(), strings(&self.identities));
        state.insert(
            "ssid_passwords_index".into(),
            self.ssid_passwords_index.map(JobValue::Int).unwrap_or(JobValue::Null),
        );
        state.insert("keys".into(), strings(&self.keys));
        state.insert("passwords_tried".into(), JobValue::Int(self.passwords_tried));
        state.insert("passwords_total".into(), JobValue::Int(self.passwords_total));
    }

    pub fn on_ssid_passwords(&self) -> bool {
        self.ssid_passwords_index == Some(self.index)
    }

    pub fn current(&self) -> Option<&str> {
        if self.on_ssid_passwords() {
            return None;
        }
        let mut wordlist_index = self.index;
        if let Some(slot) = self.ssid_passwords_index {
            if self.index > slot {
                wordlist_index -= 1;
            }
        }
        if wordlist_index < 0 {
            return None;
        }
        self.wordlists.get(wordlist_index as usize).map(String::as_str)
    }

    pub fn entry_count(&self) -> i64 {
        self.wordlists.len() as i64 + i64::from(self.ssid_passwords_index.is_some())
    }

    pub fn has_next(&self) -> bool {
        self.index + 1 < self.entry_count()
    }

    pub fn current_name(&self) -> String {
        if self.on_ssid_passwords() {
            return "SSID passwords".to_string();
        }
        match self.current() {
            Some(current) => Path::new(current)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
            None => String::new(),
        }
    }

    pub fn label(&self) -> String {
        if self.entry_count() > 1 {
            return format!("{} ({}/{})", self.current_name(), self.index + 1, self.entry_count());
        }
        self.current_name()
    }
}

/// The queue surface the [`Cracker`] state machine needs, so an external-process
/// queue ([`HashcatQueue`](crate::tools::hashcat::HashcatQueue)) can reuse it.
pub(crate) trait CrackerQueue {
    fn from_job(job: &JobRecord) -> Self;
    fn write_to(&self, job: &mut JobRecord);
    fn advance(&mut self);
    fn is_stopped(&self) -> bool;
    fn set_stopped(&mut self, stopped: bool);
    fn is_skipping(&self) -> bool;
    fn set_skipping(&mut self, skipping: bool);
    fn has_next(&self) -> bool;
    fn current_name(&self) -> String;
    fn label(&self) -> String;
    /// The exhaustion identity of the current queue entry, when one is recorded.
    fn identity_at_index(&self) -> Option<String>;
    fn ssid(&self) -> &str;
    fn bssid(&self) -> &str;
    fn capture_ids(&self) -> &[String];
    /// The wordlists the job was given, without any file wifit3 wrote for it.
    fn chosen_wordlists(&self) -> Vec<String>;
}

impl CrackerQueue for CrackQueue {
    fn from_job(job: &JobRecord) -> Self {
        CrackQueue::from_job(job)
    }
    fn write_to(&self, job: &mut JobRecord) {
        CrackQueue::write_to(self, job)
    }
    fn advance(&mut self) {
        self.index += 1;
    }
    fn is_stopped(&self) -> bool {
        self.stopped
    }
    fn set_stopped(&mut self, stopped: bool) {
        self.stopped = stopped;
    }
    fn is_skipping(&self) -> bool {
        self.skipping_wordlist
    }
    fn set_skipping(&mut self, skipping: bool) {
        self.skipping_wordlist = skipping;
    }
    fn has_next(&self) -> bool {
        CrackQueue::has_next(self)
    }
    fn current_name(&self) -> String {
        CrackQueue::current_name(self)
    }
    fn label(&self) -> String {
        CrackQueue::label(self)
    }
    fn identity_at_index(&self) -> Option<String> {
        if self.index < 0 {
            return None;
        }
        self.identities.get(self.index as usize).cloned()
    }
    fn ssid(&self) -> &str {
        &self.ssid
    }
    fn bssid(&self) -> &str {
        &self.bssid
    }
    fn capture_ids(&self) -> &[String] {
        &self.capture_ids
    }
    fn chosen_wordlists(&self) -> Vec<String> {
        self.wordlists.clone()
    }
}

/// The queue's exhaustion identity for a wordlist entry; the embedded default
/// list has a stable virtual identity instead of size:mtime.
pub fn wordlist_entry_identity(entry: &str) -> std::io::Result<String> {
    if entry == DEFAULT_PASSWORDS_ENTRY {
        return Ok(DEFAULT_PASSWORDS_IDENTITY.to_string());
    }
    wifit3_storage::exhaustion::wordlist_identity(Path::new(entry))
}

pub fn progress_msg(state: &str, percent: f64) -> String {
    format!("{state} ({percent:.2}%)")
}

pub fn running_msg(progress_msg: &str, label: &str) -> String {
    if label.is_empty() { progress_msg.to_string() } else { format!("{progress_msg} · {label}") }
}

pub fn running_result(
    progress_msg: &str,
    percent: Option<f64>,
    label: &str,
    actions: JobAction,
) -> ToolResult {
    ToolResult {
        status: ToolStatus::Running,
        value: Some(running_msg(progress_msg, label)),
        percent,
        detail: label.to_string(),
        keys: Vec::new(),
        actions,
    }
}

pub fn cracked_result(keys: &[String]) -> ToolResult {
    ToolResult {
        status: ToolStatus::Success,
        value: Some(format!("Cracked! Keys: {}", keys.join(", "))),
        percent: Some(100.0),
        detail: String::new(),
        keys: keys.to_vec(),
        actions: JobAction::NONE,
    }
}

pub fn exhausted_result(chosen_wordlists: &[String]) -> ToolResult {
    ToolResult {
        status: ToolStatus::Failure,
        value: Some(exhausted_msg(chosen_wordlists)),
        percent: Some(100.0),
        detail: String::new(),
        keys: Vec::new(),
        actions: JobAction::NONE,
    }
}

/// What the NOT FOUND badge reports: the one wordlist by name, or how many were tried.
pub fn exhausted_msg(chosen_wordlists: &[String]) -> String {
    if chosen_wordlists.is_empty() {
        return "SSID passwords".to_string();
    }
    if chosen_wordlists.len() == 1 {
        return Path::new(&chosen_wordlists[0])
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
    }
    format!("{} wordlists", chosen_wordlists.len())
}

pub fn queue_actions(has_next: bool) -> JobAction {
    if has_next { JobAction::STOP | JobAction::SKIP } else { JobAction::STOP }
}

pub fn pause_action(progress_msg: &str) -> JobAction {
    if progress_msg.starts_with("Paused") { JobAction::RESUME } else { JobAction::PAUSE }
}

pub fn error_result(value: impl Into<String>) -> ToolResult {
    ToolResult {
        status: ToolStatus::Error,
        value: Some(value.into()),
        percent: None,
        detail: String::new(),
        keys: Vec::new(),
        actions: JobAction::NONE,
    }
}

/// Dedupe while keeping first-seen order (Python `dict.fromkeys`).
pub fn dedup_preserve(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        if !out.contains(&value) {
            out.push(value);
        }
    }
    out
}

/// Draw an item from `job.config` with Python truthiness, falling back to
/// `default` when the key is missing.
pub fn config_bool(job: &JobRecord, key: &str, default: bool) -> bool {
    match job.config.get(key) {
        None => default,
        Some(JobValue::Null) => false,
        Some(JobValue::Bool(value)) => *value,
        Some(JobValue::Int(value)) => *value != 0,
        Some(JobValue::Float(value)) => *value != 0.0,
        Some(JobValue::String(value)) => !value.is_empty(),
        Some(JobValue::Array(value)) => !value.is_empty(),
        Some(JobValue::Object(value)) => !value.is_empty(),
    }
}

/// A string list from `job.config`; missing or non-array values are empty.
pub fn config_strings(job: &JobRecord, key: &str) -> Vec<String> {
    match job.config.get(key) {
        Some(JobValue::Array(items)) => {
            items.iter().filter_map(JobValue::as_str).map(str::to_string).collect()
        }
        _ => Vec::new(),
    }
}

/// The shared cracking state machine: every cracker differs only in how it
/// starts, stops, pauses and reports a running job (mirrors `CrackerTool[QueueT]`).
pub(crate) trait Cracker<Q: CrackerQueue> {
    fn start_wordlist(
        &mut self,
        job: &mut JobRecord,
        queue: &mut Q,
        paused: bool,
    ) -> Result<(), String>;
    fn request_stop(&mut self, job: &mut JobRecord, queue: &mut Q) -> bool;
    fn request_pause(&mut self, job: &JobRecord, queue: &Q) -> bool;
    fn request_resume(&mut self, job: &JobRecord, queue: &Q) -> bool;
    fn kill(&mut self, job: &JobRecord);
    fn running_actions(&self, queue: &Q, progress_msg: &str) -> JobAction;
    fn captures_dir(&self) -> &Path;

    /// Move to the next queue entry and start it. The built-in crackers reset
    /// their per-entry counters first by overriding [`Cracker::start_next_wordlist`].
    fn advance_and_start(&mut self, job: &mut JobRecord, queue: &mut Q) -> Result<(), String> {
        queue.advance();
        self.start_wordlist(job, queue, false)
    }

    fn start_next_wordlist(&mut self, job: &mut JobRecord, queue: &mut Q) -> Result<(), String> {
        self.advance_and_start(job, queue)
    }

    fn apply_action(&mut self, action: JobAction, job: &mut JobRecord) -> bool {
        let mut queue = Q::from_job(job);
        if action == JobAction::PAUSE {
            return self.request_pause(job, &queue);
        }
        if action == JobAction::RESUME {
            return self.request_resume(job, &queue);
        }
        if action == JobAction::SKIP {
            if !queue.has_next() {
                return false;
            }
            if self.request_stop(job, &mut queue) {
                queue.set_skipping(true);
                queue.write_to(job);
                return true;
            }
            self.kill(job);
            if let Err(error) = self.start_next_wordlist(job, &mut queue) {
                tracing::error!("Could not start the next wordlist: {error}");
                return false;
            }
            return true;
        }
        if action == JobAction::STOP {
            if queue.is_stopped() {
                return true;
            }
            queue.set_stopped(true);
            queue.write_to(job);
            if !self.request_stop(job, &mut queue) {
                self.kill(job);
            }
            return true;
        }
        false
    }

    /// The result once the running wordlist has exited, starting the next one
    /// when due; None when it ended without a stop, a skip or exhausting it.
    fn wordlist_ended(
        &mut self,
        job: &mut JobRecord,
        queue: &mut Q,
        exhausted: bool,
    ) -> Option<ToolResult> {
        if queue.is_stopped() {
            return Some(ToolResult {
                status: ToolStatus::Stopped,
                value: Some("Stopped by user".to_string()),
                percent: None,
                detail: String::new(),
                keys: Vec::new(),
                actions: JobAction::NONE,
            });
        }
        if exhausted && !queue.is_skipping() {
            self.record_exhausted(queue);
        }
        if queue.is_skipping() && queue.has_next() {
            queue.set_skipping(false);
            if let Err(error) = self.start_next_wordlist(job, queue) {
                return Some(error_result(error));
            }
            let label = queue.label();
            let actions = self.running_actions(queue, "Starting...");
            return Some(running_result("Starting...", None, &label, actions));
        }
        if exhausted && queue.has_next() {
            if let Err(error) = self.start_next_wordlist(job, queue) {
                return Some(error_result(error));
            }
            let label = queue.label();
            let actions = self.running_actions(queue, "Starting...");
            return Some(running_result("Starting...", None, &label, actions));
        }
        if exhausted {
            return Some(exhausted_result(&queue.chosen_wordlists()));
        }
        None
    }

    fn record_exhausted(&self, queue: &Q) {
        let Some(identity) = queue.identity_at_index() else {
            return;
        };
        if identity.is_empty() {
            return;
        }
        let name = if identity == ssid_variants_identity() {
            SSID_VARIANTS_NAME.to_string()
        } else {
            queue.current_name()
        };
        let ssid = if queue.ssid().is_empty() { None } else { Some(queue.ssid()) };
        if let Err(error) = record_exhausted(
            self.captures_dir(),
            ssid,
            queue.bssid(),
            &identity,
            &name,
            queue.capture_ids(),
        ) {
            tracing::warn!("Could not record {identity} as exhausted: {error}");
        }
    }
}

/// Read a wordlist (or the SSID-passwords list) for a worker, mirroring the
/// baseline's file errors.
pub fn load_passwords(
    wordlist: Option<&Path>,
    ssid_passwords: &[String],
    default_passwords: &(dyn Fn() -> Vec<String> + Send + Sync),
) -> Result<Vec<String>, String> {
    match wordlist {
        None => Ok(ssid_passwords.to_vec()),
        Some(path) if path == Path::new(DEFAULT_PASSWORDS_ENTRY) => Ok(default_passwords()),
        Some(path) => match std::fs::read(path) {
            Ok(bytes) => Ok(wifit3_crypto::passwords::read_passwords_bytes(&bytes)),
            Err(error) => Err(error.to_string()),
        },
    }
}

/// One distinct ESSID's still-uncracked hashlines, in first-seen order.
pub struct LinesByEssid {
    entries: Vec<(Vec<u8>, Vec<Hc22000Line>)>,
}

impl LinesByEssid {
    pub fn from_hashlines(path: &str) -> Result<Self, String> {
        let lines = crate::tools::base::require_hashlines(path)?;
        let mut entries: Vec<(Vec<u8>, Vec<Hc22000Line>)> = Vec::new();
        for (_, line) in lines {
            let essid = hex_to_bytes(&line.essid).unwrap_or_default();
            if let Some((_, group)) = entries.iter_mut().find(|(key, _)| *key == essid) {
                group.push(line);
            } else {
                entries.push((essid, vec![line]));
            }
        }
        Ok(Self { entries })
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drop the lines `psk` cracks (and any ESSID left with none); whether it
    /// cracked one.
    pub fn remove_cracked(
        &mut self,
        psk: &str,
        derive_pmk: &dyn Fn(&str, &[u8]) -> Vec<u8>,
    ) -> bool {
        let mut cracked_any = false;
        let snapshot: Vec<(Vec<u8>, Vec<Hc22000Line>)> =
            self.entries.iter().map(|(essid, lines)| (essid.clone(), lines.clone())).collect();
        for (essid, lines) in snapshot {
            let pmk = derive_pmk(psk, &essid);
            let before = lines.len();
            let uncracked: Vec<Hc22000Line> = lines
                .into_iter()
                .filter(|line| !wifit3_protocol::wpa_psk::pmk_matches(&pmk, line))
                .collect();
            if uncracked.len() < before {
                cracked_any = true;
                if uncracked.is_empty() {
                    self.entries.retain(|(key, _)| *key != essid);
                } else if let Some((_, group)) =
                    self.entries.iter_mut().find(|(key, _)| *key == essid)
                {
                    *group = uncracked;
                }
            }
        }
        cracked_any
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_label_is_empty_without_wordlists() {
        assert_eq!(CrackQueue::default().label(), "");
    }

    #[test]
    fn queue_label_names_the_current_entry_and_position() {
        let queue = CrackQueue {
            wordlists: vec!["/tmp/a.txt".to_string(), "/tmp/b.txt".to_string()],
            index: 1,
            ..CrackQueue::default()
        };
        assert_eq!(queue.label(), "b.txt (2/2)");
        let queue =
            CrackQueue { wordlists: vec!["/tmp/a.txt".to_string()], ..CrackQueue::default() };
        assert_eq!(queue.label(), "a.txt");
    }
}
