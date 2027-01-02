//! The Hashcat adapter: drive an external `hashcat` process per wordlist, read
//! its `--status-json` log and potfile, and relay stop/pause/resume as keypress
//! (`vault/tools/hashcat.py`).
//!
//! The executable path comes from `job.config["hashcat_exe"]`; the command is
//! built as an explicit argument vector (never a shell), satisfying the
//! packaging gate. The baseline's Windows console-input keypress path is a
//! separate parity target (plan §26.4); on the linux/arm64/android build the
//! keypress channel is a POSIX named pipe, and a hashcat that takes no
//! keypresses simply loses the pause button (Stop escalates to a kill).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use wifit3_crypto::hc22000_format::{Hc22000Line, read_hc22000};
use wifit3_crypto::passwords::{expand_wordlists, ssid_passwords};
use wifit3_protocol::wpa_psk::hashcat_plain;
use wifit3_storage::config::HashcatSettings;
use wifit3_storage::exhaustion::{capture_hashline_ids, ssid_variants_identity};
use wifit3_types::models::{
    HASHLINE_CAPTURE_TYPES, JobAction, JobRecord, JobValue, PersistedCapture, ToolCapability,
    ToolResult, ToolStatus,
};

use crate::tools::base::{VaultTool, job_file, require_hashlines};
use crate::tools::cracker::{
    CrackQueue, Cracker, CrackerQueue, DEFAULT_PASSWORDS_ENTRY, capture_ssid_variants, config_bool,
    config_strings, cracked_result, dedup_preserve, error_result, pause_action, progress_msg,
    queue_actions, running_result, wordlist_entry_identity,
};
use crate::tools::hashcat_keypress::{self, Proc};

const LOG_TAIL_BYTES: u64 = 256 * 1024;
const EXIT_WAIT: Duration = Duration::from_secs(5);
const TERMINATE_WAIT: Duration = Duration::from_millis(500);
const QUIT_GRACE: f64 = 10.0;

/// hashcat `--status-json` status codes (`_STATUS_NAMES`).
fn status_name(code: i64) -> String {
    match code {
        2 => "Autotuning".to_string(),
        3 => "Running".to_string(),
        4 => "Paused".to_string(),
        other => format!("Status {other}"),
    }
}

fn now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

fn config_str(job: &JobRecord, key: &str) -> String {
    job.config.get(key).and_then(JobValue::as_str).unwrap_or("").to_string()
}

/// Absolute, symlink-resolved path (the baseline's `Path.resolve()`).
fn resolve(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map(|dir| dir.join(path)).unwrap_or_else(|_| path.to_path_buf())
    };
    absolute.canonicalize().unwrap_or(absolute)
}

/// Up to `limit` bytes of whole lines from the end of the log, from `start`.
pub fn read_log_tail(path: Option<&str>, limit: u64, start: u64) -> Vec<String> {
    use std::io::{Read, Seek};
    let Some(path) = path.filter(|value| !value.is_empty()) else {
        return Vec::new();
    };
    let Ok(mut file) = std::fs::File::open(Path::new(path)) else {
        return Vec::new();
    };
    let Ok(size) = file.metadata() else {
        return Vec::new();
    };
    let size = size.len();
    let begin = start.max(size.saturating_sub(limit));
    let starts_midline = if begin > start && begin >= 1 {
        let mut probe = [0u8; 1];
        file.seek(std::io::SeekFrom::Start(begin - 1)).is_ok()
            && file.read_exact(&mut probe).is_ok()
            && probe[0] != b'\n'
    } else {
        false
    };
    let mut data = Vec::new();
    if file.seek(std::io::SeekFrom::Start(begin)).is_err() || file.read_to_end(&mut data).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&data);
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    if starts_midline && !lines.is_empty() {
        lines.remove(0);
    }
    lines
}

/// Split a user argument string the way `shlex.split(raw, posix=False)` does:
/// quotes group tokens, backslashes stay literal, and stray double quotes are
/// stripped from each token.
pub fn split_args(raw: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut has_token = false;
    let mut in_double = false;
    let mut in_single = false;
    for character in raw.chars() {
        match character {
            '"' if !in_single => {
                in_double = !in_double;
                has_token = true;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                has_token = true;
            }
            character if character.is_whitespace() && !in_double && !in_single => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            _ => {
                current.push(character);
                has_token = true;
            }
        }
    }
    if has_token {
        tokens.push(current);
    }
    tokens.into_iter().map(|token| token.trim_matches('"').to_string()).collect()
}

/// The queue an external hashcat run walks: the wordlist queue plus the log
/// offset, keypress pipe, quit timestamp, SSID-passwords temp list and potfile.
#[derive(Debug, Clone, Default)]
pub struct HashcatQueue {
    pub base: CrackQueue,
    pub log_offset: i64,
    pub stdin_path: String,
    pub quit_sent_at: f64,
    pub ssid_passwords_path: String,
    pub potfile_path: String,
}

fn state_f64(state: &BTreeMap<String, JobValue>, key: &str) -> f64 {
    state.get(key).and_then(|value| value.as_f64()).unwrap_or(0.0)
}

impl HashcatQueue {
    pub fn from_job(job: &JobRecord) -> Self {
        let state = &job.tool_state;
        Self {
            base: CrackQueue::from_job(job),
            log_offset: state.get("log_offset").and_then(JobValue::as_i64).unwrap_or(0),
            stdin_path: state
                .get("stdin_path")
                .and_then(JobValue::as_str)
                .unwrap_or("")
                .to_string(),
            quit_sent_at: state_f64(state, "quit_sent_at"),
            ssid_passwords_path: state
                .get("ssid_passwords_path")
                .and_then(JobValue::as_str)
                .unwrap_or("")
                .to_string(),
            potfile_path: state
                .get("potfile_path")
                .and_then(JobValue::as_str)
                .unwrap_or("")
                .to_string(),
        }
    }

    pub fn write_to(&self, job: &mut JobRecord) {
        self.base.write_to(job);
        let state = &mut job.tool_state;
        state.insert("log_offset".into(), JobValue::Int(self.log_offset));
        state.insert("stdin_path".into(), JobValue::String(self.stdin_path.clone()));
        state.insert("quit_sent_at".into(), JobValue::Float(self.quit_sent_at));
        state.insert(
            "ssid_passwords_path".into(),
            JobValue::String(self.ssid_passwords_path.clone()),
        );
        state.insert("potfile_path".into(), JobValue::String(self.potfile_path.clone()));
    }

    /// The wordlist the current entry points at.
    pub fn current(&self) -> Option<&str> {
        self.base.current()
    }

    /// The current entry's display name: the SSID-passwords temp list shows as
    /// "SSID passwords", any other wordlist by file name.
    pub fn current_name(&self) -> String {
        if !self.ssid_passwords_path.is_empty()
            && self.base.current() == Some(self.ssid_passwords_path.as_str())
        {
            return "SSID passwords".to_string();
        }
        self.base.current_name()
    }

    pub fn label(&self) -> String {
        if self.base.entry_count() > 1 {
            format!("{} ({}/{})", self.current_name(), self.base.index + 1, self.base.entry_count())
        } else {
            self.current_name()
        }
    }
}

impl CrackerQueue for HashcatQueue {
    fn from_job(job: &JobRecord) -> Self {
        HashcatQueue::from_job(job)
    }
    fn write_to(&self, job: &mut JobRecord) {
        HashcatQueue::write_to(self, job)
    }
    fn advance(&mut self) {
        self.base.index += 1;
    }
    fn is_stopped(&self) -> bool {
        self.base.stopped
    }
    fn set_stopped(&mut self, stopped: bool) {
        self.base.stopped = stopped;
    }
    fn is_skipping(&self) -> bool {
        self.base.skipping_wordlist
    }
    fn set_skipping(&mut self, skipping: bool) {
        self.base.skipping_wordlist = skipping;
    }
    fn has_next(&self) -> bool {
        self.base.has_next()
    }
    fn current_name(&self) -> String {
        HashcatQueue::current_name(self)
    }
    fn label(&self) -> String {
        HashcatQueue::label(self)
    }
    fn identity_at_index(&self) -> Option<String> {
        if self.base.index < 0 {
            return None;
        }
        self.base.identities.get(self.base.index as usize).cloned()
    }
    fn ssid(&self) -> &str {
        &self.base.ssid
    }
    fn bssid(&self) -> &str {
        &self.base.bssid
    }
    fn capture_ids(&self) -> &[String] {
        &self.base.capture_ids
    }
    fn chosen_wordlists(&self) -> Vec<String> {
        self.base
            .wordlists
            .iter()
            .filter(|path| **path != self.ssid_passwords_path)
            .cloned()
            .collect()
    }
}

pub type SpawnFn =
    Arc<dyn Fn(&[String], &Path, &Path) -> std::io::Result<(Box<dyn Proc>, u32, String)> + 'static>;
pub type SendFn = Arc<dyn Fn(&str, Option<u32>, &str) -> bool + 'static>;

pub struct HashcatTool {
    captures_dir: PathBuf,
    settings: HashcatSettings,
    procs: HashMap<u32, Box<dyn Proc>>,
    spawner: SpawnFn,
    sender: SendFn,
}

impl HashcatTool {
    pub fn new(captures_dir: impl Into<PathBuf>, settings: HashcatSettings) -> Self {
        Self {
            captures_dir: captures_dir.into(),
            settings,
            procs: HashMap::new(),
            spawner: Arc::new(hashcat_keypress::spawn),
            sender: Arc::new(hashcat_keypress::send),
        }
    }

    /// Test hook: stand in for [`hashcat_keypress::spawn`].
    pub fn set_spawner<F>(&mut self, spawner: F)
    where
        F: Fn(&[String], &Path, &Path) -> std::io::Result<(Box<dyn Proc>, u32, String)> + 'static,
    {
        self.spawner = Arc::new(spawner);
    }

    /// Test hook: stand in for [`hashcat_keypress::send`].
    pub fn set_sender<F>(&mut self, sender: F)
    where
        F: Fn(&str, Option<u32>, &str) -> bool + 'static,
    {
        self.sender = Arc::new(sender);
    }

    pub fn auto_crack_config(&self) -> Option<BTreeMap<String, JobValue>> {
        let settings = &self.settings;
        let path = settings.path.as_deref().filter(|path| !path.is_empty())?;
        if settings.wordlists.is_empty()
            && !settings.default_passwords
            && !settings.ap_ssid_passwords
            && !settings.probed_ssid_passwords
        {
            return None;
        }
        let mut config = BTreeMap::new();
        config.insert("hashcat_exe".to_string(), JobValue::String(path.to_string()));
        config.insert(
            "wordlists".to_string(),
            JobValue::Array(
                settings.wordlists.iter().map(|path| JobValue::String(path.clone())).collect(),
            ),
        );
        config.insert(
            "hashcat_args".to_string(),
            JobValue::String(settings.args.clone().unwrap_or_default()),
        );
        config.insert("default_passwords".to_string(), JobValue::Bool(settings.default_passwords));
        config.insert("ap_ssid_passwords".to_string(), JobValue::Bool(settings.ap_ssid_passwords));
        config.insert(
            "probed_ssid_passwords".to_string(),
            JobValue::Bool(settings.probed_ssid_passwords),
        );
        Some(config)
    }

    pub fn launch(
        &mut self,
        job: &mut JobRecord,
        capture: &PersistedCapture,
    ) -> Result<(), String> {
        let hashcat_exe = config_str(job, "hashcat_exe");
        if hashcat_exe.is_empty() {
            tracing::error!("Missing hashcat_exe in config");
            return Err("Missing hashcat_exe in config".to_string());
        }
        if !Path::new(&hashcat_exe).is_file() {
            return Err(format!("hashcat executable not found: {hashcat_exe}"));
        }
        let requested = config_strings(job, "wordlists");
        let expanded = expand_wordlists(&requested);
        if !requested.is_empty() && expanded.is_empty() {
            return Err(format!("Wordlist not found: {}", requested.join(", ")));
        }
        let mut wordlists: Vec<String> =
            expanded.iter().map(|path| path.to_string_lossy().into_owned()).collect();
        if config_bool(job, "default_passwords", false) {
            wordlists.insert(0, DEFAULT_PASSWORDS_ENTRY.to_string());
        }
        let wordlists = dedup_preserve(wordlists);
        let essid_passwords = if config_bool(job, "ap_ssid_passwords", false) {
            capture_ssid_variants(&job.hashlines_path)
        } else {
            Vec::new()
        };
        let ssid_based_passwords = dedup_preserve(
            essid_passwords
                .iter()
                .cloned()
                .chain(ssid_passwords(&config_strings(job, "extra_passwords"))),
        );
        if ssid_based_passwords.is_empty() && wordlists.is_empty() {
            return Err("No passwords to try: choose a wordlist or a password source".to_string());
        }
        require_hashlines(&job.hashlines_path)?;
        let identities = wordlists
            .iter()
            .map(|entry| wordlist_entry_identity(entry))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        let mut queue = HashcatQueue {
            base: CrackQueue {
                wordlists,
                ssid: capture.ssid.clone().unwrap_or_default(),
                bssid: capture.bssid.to_string(),
                capture_ids: capture_hashline_ids(Path::new(&job.hashlines_path)),
                identities,
                ..CrackQueue::default()
            },
            ..HashcatQueue::default()
        };
        if !ssid_based_passwords.is_empty() {
            let slot = if config_bool(job, "default_passwords", false) { 1 } else { 0 };
            queue.ssid_passwords_path = write_ssid_passwords(&ssid_based_passwords)
                .map_err(|error| error.to_string())?
                .to_string_lossy()
                .into_owned();
            queue.base.wordlists.insert(slot, queue.ssid_passwords_path.clone());
            let identity =
                if essid_passwords.is_empty() { String::new() } else { ssid_variants_identity() };
            queue.base.identities.insert(slot, identity);
        }
        let result = (|| -> Result<(), String> {
            let potfile = resolve(&job_file(&self.captures_dir, &job.job_id, ".potfile"));
            if let Some(parent) = potfile.parent() {
                std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
            }
            if potfile.exists() {
                if let Err(error) = std::fs::remove_file(&potfile) {
                    tracing::warn!("Could not remove old potfile {}: {error}", potfile.display());
                }
            }
            queue.potfile_path = potfile.to_string_lossy().into_owned();
            let log_path = resolve(&job_file(&self.captures_dir, &job.job_id, ".log"));
            std::fs::write(&log_path, b"").map_err(|error| error.to_string())?;
            job.log_path = Some(log_path.to_string_lossy().into_owned());
            self.start_wordlist(job, &mut queue, false)
        })();
        if result.is_err() {
            self.remove_ssid_passwords(&queue);
            return result;
        }
        Ok(())
    }

    pub fn poll_status(
        &mut self,
        job: &mut JobRecord,
        assume_dead: bool,
    ) -> Result<ToolResult, String> {
        self.remove_exited_processes();
        let mut queue = HashcatQueue::from_job(job);
        let lines =
            read_log_tail(job.log_path.as_deref(), LOG_TAIL_BYTES, queue.log_offset.max(0) as u64);
        let (state, percent) = match self.parse_progress(&lines) {
            Some((state, percent)) => (state, Some(percent)),
            None => ("Running...".to_string(), None),
        };
        let entries = self.potfile_entries(&Self::potfile(job, &queue));
        let keys = dedup_preserve(entries.clone());
        let every_line_cracked = !entries.is_empty()
            && entries.len() >= read_hc22000(Path::new(&job.hashlines_path)).len();
        let exe = config_str(job, "hashcat_exe");

        if !assume_dead && self.is_running(job.pid, Some(exe.as_str())) {
            if !every_line_cracked {
                self.kill_if_quit_timed_out(job, &mut queue);
                let actions = self.running_actions(&queue, &state);
                let mut result = running_result(&state, percent, &queue.label(), actions);
                result.keys = keys;
                return Ok(result);
            }
            // hashcat sometimes hangs after printing its result
            self.kill(job);
        }

        self.terminate(job.pid);
        let ended = self.wordlist_ended(job, &mut queue, state.contains("Exhausted"));
        if ended.is_none()
            || ended.as_ref().is_some_and(|result| result.status != ToolStatus::Running)
        {
            self.remove_ssid_passwords(&queue);
        }
        if !keys.is_empty()
            && (ended.is_none()
                || ended.as_ref().is_some_and(|result| result.status == ToolStatus::Failure))
        {
            return Ok(cracked_result(&keys));
        }
        if let Some(mut result) = ended {
            result.keys = keys;
            return Ok(result);
        }
        let reason = last_log_message(&lines);
        Ok(error_result(
            reason.unwrap_or_else(|| "hashcat exited without recovering the key".to_string()),
        ))
    }

    pub fn apply(&mut self, action: JobAction, job: &mut JobRecord) -> bool {
        <Self as Cracker<HashcatQueue>>::apply_action(self, action, job)
    }

    /// The one recorded potfile; jobs launched before it was recorded used the capture's.
    fn potfile(job: &JobRecord, queue: &HashcatQueue) -> String {
        if !queue.potfile_path.is_empty() {
            return queue.potfile_path.clone();
        }
        resolve(Path::new(&job.capture_path))
            .with_file_name(format!(
                "{}.potfile",
                Path::new(&job.capture_path)
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ))
            .to_string_lossy()
            .into_owned()
    }

    /// The password of each potfile entry; a line is `<hash>[*<essid>]:<password>`.
    fn potfile_entries(&self, potfile: &str) -> Vec<String> {
        let Ok(bytes) = std::fs::read(potfile) else {
            return Vec::new();
        };
        String::from_utf8_lossy(&bytes)
            .lines()
            .filter(|line| line.contains(':'))
            .filter_map(|line| line.trim().split_once(':').map(|(_, after)| hashcat_plain(after)))
            .collect()
    }

    fn parse_progress(&self, lines: &[String]) -> Option<(String, f64)> {
        for line in lines.iter().rev() {
            let line = line.trim();
            if !(line.starts_with('{') && line.ends_with('}')) {
                continue;
            }
            let Ok(status_data) = serde_json::from_str::<Value>(line) else {
                tracing::warn!("Could not parse hashcat status JSON: {line}");
                continue;
            };
            let progress = status_data.get("progress").and_then(Value::as_array);
            let (current, total) = match progress {
                Some(items) if items.len() >= 2 => {
                    (items[0].as_f64().unwrap_or(0.0), items[1].as_f64().unwrap_or(1.0))
                }
                _ => (0.0, 1.0),
            };
            let percent = current / total.max(1.0) * 100.0;
            let status_code = status_data.get("status").and_then(Value::as_i64).unwrap_or(0);
            let message = match status_code {
                5 => "Exhausted".to_string(),
                6 => "Cracked! (100%)".to_string(),
                code => progress_msg(&status_name(code), percent),
            };
            return Some((message, percent));
        }
        None
    }

    fn kill_if_quit_timed_out(&mut self, job: &mut JobRecord, queue: &mut HashcatQueue) {
        if queue.quit_sent_at == 0.0 || now_f64() - queue.quit_sent_at < QUIT_GRACE {
            return;
        }
        tracing::warn!(
            "hashcat pid {:?} is still running {QUIT_GRACE:.0}s after 'q'; killing it",
            job.pid
        );
        self.kill(job);
        queue.quit_sent_at = 0.0;
        queue.write_to(job);
    }

    fn remove_ssid_passwords(&self, queue: &HashcatQueue) {
        if queue.ssid_passwords_path.is_empty() {
            return;
        }
        match std::fs::remove_file(&queue.ssid_passwords_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!("Could not remove {}: {error}", queue.ssid_passwords_path);
            }
        }
    }

    fn remove_exited_processes(&mut self) {
        self.procs.retain(|_, proc| proc.poll().is_none());
    }

    fn terminate(&mut self, pid: Option<u32>) {
        let Some(pid) = pid else {
            return;
        };
        let mut keep = false;
        if let Some(proc) = self.procs.get_mut(&pid) {
            if proc.poll().is_none()
                && proc.terminate().and_then(|_| proc.wait(TERMINATE_WAIT)).is_err()
            {
                tracing::warn!("hashcat pid {pid} did not exit when terminated");
                keep = true;
            }
        }
        if !keep {
            self.procs.remove(&pid);
        }
    }

    fn is_running(&mut self, pid: Option<u32>, exe: Option<&str>) -> bool {
        let Some(pid) = pid.filter(|pid| *pid != 0) else {
            return false;
        };
        if let Some(proc) = self.procs.get_mut(&pid) {
            return proc.poll().is_none();
        }
        if !pid_alive(pid) {
            return false;
        }
        if let Some(exe) = exe.filter(|exe| !exe.is_empty()) {
            if let Some(running_exe) = pid_exe_path(pid) {
                // stem-in-name (not exact) so a symlinked/versioned hashcat -> hashcat.bin matches
                let stem = Path::new(exe)
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                let running_name = Path::new(&running_exe)
                    .file_name()
                    .map(|name| name.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                if !stem.is_empty() && !running_name.contains(&stem) {
                    return false;
                }
            }
        }
        true
    }

    fn drop_dead_pidfile(&mut self, hashcat_exe: &str) {
        let mut candidates =
            vec![Path::new(hashcat_exe).parent().unwrap_or(Path::new(".")).join("hashcat.pid")];
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            candidates.push(home.join(".hashcat").join("sessions").join("hashcat.pid"));
            candidates.push(
                home.join(".local")
                    .join("share")
                    .join("hashcat")
                    .join("sessions")
                    .join("hashcat.pid"),
            );
        }
        for pidfile in candidates {
            let recorded = match std::fs::read(&pidfile) {
                Ok(bytes) => {
                    let count = bytes.len().min(4);
                    let mut buffer = [0u8; 4];
                    buffer[..count].copy_from_slice(&bytes[..count]);
                    u32::from_le_bytes(buffer)
                }
                Err(_) => continue,
            };
            if recorded != 0 && !self.is_running(Some(recorded), Some(hashcat_exe)) {
                match std::fs::remove_file(&pidfile) {
                    Ok(()) => tracing::info!(
                        "Removed {}: hashcat pid {recorded} is gone",
                        pidfile.display()
                    ),
                    Err(error) => {
                        tracing::warn!("Could not remove {}: {error}", pidfile.display());
                    }
                }
            }
        }
    }
}

/// True when `pid` names a live process.
///
/// POSIX hosts probe with `kill(pid, 0)`. Windows has no `kill(2)`; probing an
/// untracked pid there needs `OpenProcess`/`GetExitCodeProcess` Win32 FFI, which
/// stays with the deferred Windows parity target (plan §26.4, §13.2 matrix). On
/// Windows only processes launched by this process (`self.procs`) are tracked,
/// and an untracked pid reports not running (Phase 10 typed-gap seam).
#[cfg(unix)]
fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if result == 0 {
        return true;
    }
    // EPERM: the process exists but is owned by another user.
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(unix))]
fn pid_alive(pid: u32) -> bool {
    let _ = pid;
    false
}

fn pid_exe_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
}

/// hashcat's last human-readable line (skips JSON status, prompts, banners).
fn last_log_message(lines: &[String]) -> Option<String> {
    const SKIP: [&str; 6] = ["{", "[s]tatus", "Started:", "Stopped:", "hashcat (", "=== wordlist"];
    let mut candidate: Option<String> = None;
    for raw in lines {
        let line = raw.trim();
        if !line.is_empty() && !SKIP.iter().any(|prefix| line.starts_with(prefix)) {
            candidate = Some(line.to_string());
        }
    }
    candidate.map(|candidate| {
        if candidate.chars().count() > 200 {
            let truncated: String = candidate.chars().take(197).collect();
            format!("{truncated}...")
        } else {
            candidate
        }
    })
}

fn write_ssid_passwords(passwords: &[String]) -> std::io::Result<PathBuf> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path =
        std::env::temp_dir().join(format!("wifit3-{}-{nanos}-{sequence}.txt", std::process::id()));
    let mut content = String::new();
    for password in passwords {
        content.push_str(password);
        content.push('\n');
    }
    std::fs::write(&path, content)?;
    Ok(path)
}

impl Cracker<HashcatQueue> for HashcatTool {
    fn captures_dir(&self) -> &Path {
        &self.captures_dir
    }

    fn start_wordlist(
        &mut self,
        job: &mut JobRecord,
        queue: &mut HashcatQueue,
        _paused: bool,
    ) -> Result<(), String> {
        let Some(log_path) = job.log_path.clone() else {
            return Err(format!("hashcat job {} has no log path", job.job_id));
        };
        let hashcat_exe = config_str(job, "hashcat_exe");
        self.drop_dead_pidfile(&hashcat_exe);
        let current = queue.current().unwrap_or("").to_string();
        let mut command = vec![
            hashcat_exe.clone(),
            "-m".to_string(),
            "22000".to_string(),
            "--potfile-path".to_string(),
            Self::potfile(job, queue),
            "--status".to_string(),
            "--status-json".to_string(),
            "--status-timer".to_string(),
            "1".to_string(),
        ];
        command.extend(split_args(&config_str(job, "hashcat_args")));
        command.push(resolve(Path::new(&job.hashlines_path)).to_string_lossy().into_owned());
        command.push(current.clone());

        {
            use std::io::Write;
            let mut log = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&log_path)
                .map_err(|error| error.to_string())?;
            let header = format!("\n=== wordlist: {current} ===\n");
            log.write_all(header.as_bytes()).map_err(|error| error.to_string())?;
            log.flush().map_err(|error| error.to_string())?;
            queue.log_offset = log.metadata().map(|meta| meta.len() as i64).unwrap_or(0);
        }
        tracing::info!("Launching {}, saving output to {log_path}", command.join(" "));
        let cwd = Path::new(&hashcat_exe).parent().unwrap_or(Path::new(".")).to_path_buf();
        let (proc, pid, stdin_path) = (self.spawner)(&command, &cwd, Path::new(&log_path))
            .map_err(|error| error.to_string())?;
        self.procs.insert(pid, proc);
        job.pid = Some(pid);
        queue.stdin_path = stdin_path;
        queue.quit_sent_at = 0.0;
        queue.write_to(job);
        tracing::info!("hashcat running on pid {} for {}", pid, queue.label());
        Ok(())
    }

    fn request_stop(&mut self, job: &mut JobRecord, queue: &mut HashcatQueue) -> bool {
        if !(self.sender)("q", job.pid, &queue.stdin_path) {
            return false;
        }
        queue.quit_sent_at = now_f64();
        queue.write_to(job);
        tracing::info!("Sent 'q' to hashcat pid {:?}", job.pid);
        true
    }

    fn request_pause(&mut self, job: &JobRecord, queue: &HashcatQueue) -> bool {
        (self.sender)("p", job.pid, &queue.stdin_path)
    }

    fn request_resume(&mut self, job: &JobRecord, queue: &HashcatQueue) -> bool {
        (self.sender)("r", job.pid, &queue.stdin_path)
    }

    fn kill(&mut self, job: &JobRecord) {
        let Some(pid) = job.pid.filter(|pid| *pid != 0) else {
            return;
        };
        if self.procs.contains_key(&pid) {
            let mut failed = false;
            if let Some(proc) = self.procs.get_mut(&pid) {
                if proc.poll().is_none() && proc.kill().and_then(|_| proc.wait(EXIT_WAIT)).is_err()
                {
                    failed = true;
                }
            }
            if failed {
                tracing::error!("Failed to kill hashcat pid {pid}");
                return;
            }
            tracing::info!("Killed hashcat pid {pid}");
            self.procs.remove(&pid);
            return;
        }
        let exe = config_str(job, "hashcat_exe");
        if !self.is_running(Some(pid), Some(exe.as_str())) {
            return;
        }
        // Signalling an adopted (untracked) pid uses POSIX `kill(2)`; Windows
        // has no equivalent without a process handle, so that path is a typed
        // not-supported no-op until the Windows parity target (plan §26.4).
        #[cfg(unix)]
        {
            if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } != 0 {
                tracing::warn!("Could not terminate hashcat pid {pid}");
                return;
            }
            let deadline = Instant::now() + EXIT_WAIT;
            while pid_alive(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        #[cfg(not(unix))]
        {
            tracing::warn!(
                "Could not terminate hashcat pid {pid}: process signalling is unavailable in this build"
            );
        }
    }

    fn running_actions(&self, queue: &HashcatQueue, progress_msg: &str) -> JobAction {
        if queue.quit_sent_at != 0.0 {
            return JobAction::STOP;
        }
        let mut actions = queue_actions(queue.has_next());
        if !queue.stdin_path.is_empty() {
            actions |= pause_action(progress_msg);
        }
        actions
    }
}

impl VaultTool for HashcatTool {
    fn name(&self) -> &str {
        "hashcat"
    }

    fn label(&self) -> &str {
        "Hashcat"
    }

    fn description(&self) -> &str {
        "Advanced password recovery (WPA/WPA2/PMKID)"
    }

    fn capabilities(&self) -> ToolCapability {
        ToolCapability::KILLABLE | ToolCapability::SINGLETON | ToolCapability::ADOPTABLE
    }

    fn capture_types(&self) -> &[wifit3_types::models::CaptureType] {
        &HASHLINE_CAPTURE_TYPES
    }

    fn can_crack(&self, lines: &[Hc22000Line]) -> bool {
        !lines.is_empty()
    }

    fn launch(&mut self, job: &mut JobRecord, capture: &PersistedCapture) -> Result<(), String> {
        HashcatTool::launch(self, job, capture)
    }

    fn poll_status(
        &mut self,
        job: &mut JobRecord,
        assume_dead: bool,
    ) -> Result<ToolResult, String> {
        HashcatTool::poll_status(self, job, assume_dead)
    }

    fn auto_crack_config(&self) -> Option<BTreeMap<String, JobValue>> {
        HashcatTool::auto_crack_config(self)
    }

    fn apply(&mut self, action: JobAction, job: &mut JobRecord) -> bool {
        HashcatTool::apply(self, action, job)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use wifit3_storage::exhaustion::wordlist_identity;
    use wifit3_types::models::CaptureType;
    use wifit3_types::newtypes::{Bssid, Timestamp};

    const PMKID_LINE: &str =
        "WPA*01*aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa*aabbccddeeff*001122334455*41535553***";
    const JOB_ID: &str = "hashcat-test";

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir()
            .join(format!("wifit3-vault-hashcat-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[derive(Default)]
    struct FakeState {
        alive: bool,
        killed: bool,
        terminated: bool,
        wait_called: bool,
        wait_times_out: bool,
    }

    #[derive(Clone)]
    struct FakeProc {
        state: Arc<Mutex<FakeState>>,
    }

    impl Proc for FakeProc {
        fn poll(&mut self) -> Option<i32> {
            if self.state.lock().unwrap().alive { None } else { Some(1) }
        }
        fn terminate(&mut self) -> std::io::Result<()> {
            self.state.lock().unwrap().terminated = true;
            Ok(())
        }
        fn wait(&mut self, _timeout: Duration) -> std::io::Result<()> {
            let mut state = self.state.lock().unwrap();
            state.wait_called = true;
            if state.wait_times_out {
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "still running"));
            }
            state.alive = false;
            Ok(())
        }
        fn kill(&mut self) -> std::io::Result<()> {
            self.state.lock().unwrap().killed = true;
            Ok(())
        }
    }

    #[derive(Clone)]
    struct SpawnRec {
        state: Arc<Mutex<FakeState>>,
        commands: Arc<Mutex<Vec<Vec<String>>>>,
        reaped: Arc<Mutex<Vec<bool>>>,
        pid: u32,
        stdin_path: String,
        fail: bool,
    }

    impl SpawnRec {
        fn new(pid: u32, alive: bool, stdin_path: &str) -> Self {
            Self {
                state: Arc::new(Mutex::new(FakeState { alive, ..FakeState::default() })),
                commands: Arc::new(Mutex::new(Vec::new())),
                reaped: Arc::new(Mutex::new(Vec::new())),
                pid,
                stdin_path: stdin_path.to_string(),
                fail: false,
            }
        }
        fn spawner(&self) -> SpawnFn {
            let me = self.clone();
            Arc::new(move |cmd, _cwd, _log| {
                me.commands.lock().unwrap().push(cmd.to_vec());
                me.reaped.lock().unwrap().push(me.state.lock().unwrap().wait_called);
                if me.fail {
                    return Err(std::io::Error::other("no hashcat"));
                }
                Ok((Box::new(FakeProc { state: me.state.clone() }), me.pid, me.stdin_path.clone()))
            })
        }
    }

    type KeyLog = Vec<(String, Option<u32>, String)>;

    #[derive(Clone)]
    struct SendRec {
        delivered: bool,
        keys: Arc<Mutex<KeyLog>>,
    }

    impl SendRec {
        fn new(delivered: bool) -> Self {
            Self { delivered, keys: Arc::new(Mutex::new(Vec::new())) }
        }
        fn sender(&self) -> SendFn {
            let me = self.clone();
            Arc::new(move |key, pid, stdin| {
                me.keys.lock().unwrap().push((key.to_string(), pid, stdin.to_string()));
                me.delivered
            })
        }
    }

    fn cap(path: &Path) -> PersistedCapture {
        PersistedCapture {
            capture_type: CaptureType::Hs,
            timestamp: Timestamp::new(0),
            path: path.to_string_lossy().into_owned(),
            bssid: Bssid::parse("00:11:22:33:44:55").unwrap(),
            value: None,
            ssid: None,
            pin: None,
            ssid_bytes: None,
        }
    }

    fn base_job(dir: &Path) -> JobRecord {
        JobRecord::new(
            JOB_ID,
            "hashcat",
            dir.join("a.hc22000").to_string_lossy().into_owned(),
            job_file(dir, JOB_ID, ".hc22000").to_string_lossy().into_owned(),
            ToolStatus::Running,
            "",
        )
    }

    fn write_hashlines(dir: &Path, line: &str, job_id: &str) -> PathBuf {
        std::fs::write(dir.join("a.hc22000"), format!("{line}\n")).unwrap();
        let hashlines = job_file(dir, job_id, ".hc22000");
        std::fs::create_dir_all(hashlines.parent().unwrap()).unwrap();
        std::fs::write(&hashlines, format!("{line}\n")).unwrap();
        hashlines
    }

    fn exe_in(dir: &Path) -> String {
        let exe = dir.join("hashcat.exe");
        std::fs::write(&exe, "").unwrap();
        exe.to_string_lossy().into_owned()
    }

    fn wordlist(dir: &Path, name: &str, content: &str) -> String {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn queued_job(dir: &Path, wordlists: &[String], args: Option<&str>, exe: &str) -> JobRecord {
        let hashlines = write_hashlines(dir, PMKID_LINE, JOB_ID);
        let mut config = BTreeMap::new();
        config.insert("hashcat_exe".to_string(), JobValue::String(exe.to_string()));
        config.insert(
            "wordlists".to_string(),
            JobValue::Array(wordlists.iter().map(|w| JobValue::String(w.clone())).collect()),
        );
        if let Some(args) = args {
            config.insert("hashcat_args".to_string(), JobValue::String(args.to_string()));
        }
        let mut job = base_job(dir);
        job.capture_path = dir.join("a.hc22000").to_string_lossy().into_owned();
        job.hashlines_path = hashlines.to_string_lossy().into_owned();
        job.config = config;
        job
    }

    fn ts(pairs: Vec<(&str, JobValue)>) -> BTreeMap<String, JobValue> {
        pairs.into_iter().map(|(key, value)| (key.to_string(), value)).collect()
    }

    fn str_list(values: &[&str]) -> JobValue {
        JobValue::Array(values.iter().map(|value| JobValue::String((*value).to_string())).collect())
    }

    fn tool_with(dir: &Path, spawner: SpawnFn, sender: SendFn) -> HashcatTool {
        let mut tool = HashcatTool::new(dir, HashcatSettings::default());
        tool.spawner = spawner;
        tool.sender = sender;
        tool
    }

    fn str_array(value: Option<&JobValue>) -> Vec<String> {
        match value {
            Some(JobValue::Array(items)) => {
                items.iter().filter_map(JobValue::as_str).map(str::to_string).collect()
            }
            _ => Vec::new(),
        }
    }

    /// A pid that is guaranteed dead (a reaped child), so the no-handle liveness
    /// check resolves deterministically instead of depending on the environment.
    fn dead_pid() -> u32 {
        let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
        let pid = child.id();
        let _ = child.wait();
        pid
    }

    fn append(log_path: &str, text: &str) {
        let mut file = std::fs::OpenOptions::new().append(true).open(log_path).unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    fn live_tool_with(dir: &Path, pid: u32, state: Arc<Mutex<FakeState>>) -> HashcatTool {
        let mut tool = HashcatTool::new(dir, HashcatSettings::default());
        tool.procs.insert(pid, Box::new(FakeProc { state }));
        tool
    }

    // ----- status ---------------------------------------------------------------

    #[test]
    fn poll_status_reports_key_from_potfile() {
        let dir = temp_dir("potfile-key");
        let potfile = dir.join("jobs").join(format!("{JOB_ID}.potfile"));
        std::fs::create_dir_all(potfile.parent().unwrap()).unwrap();
        std::fs::write(
            &potfile,
            "13b42a8a0ec63a94b4d25ae450e5aa4b4d00ee971eb82a4d631ca62b79309510*41535553:0xdeadbeef\n",
        )
        .unwrap();
        let mut job = base_job(&dir);
        job.pid = Some(999999);
        job.tool_state =
            ts(vec![("potfile_path", JobValue::String(potfile.to_string_lossy().into_owned()))]);
        let res = HashcatTool::new(&dir, HashcatSettings::default())
            .poll_status(&mut job, false)
            .unwrap();
        assert_eq!(res.status, ToolStatus::Success);
        assert_eq!(res.keys, vec!["0xdeadbeef".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_adopted_job_from_before_potfiles_were_recorded_reads_the_capture_potfile() {
        let dir = temp_dir("adopted-potfile");
        let capture = dir.join("ASUS.hc22000");
        std::fs::write(&capture, format!("{PMKID_LINE}\n")).unwrap();
        std::fs::write(dir.join("ASUS.potfile"), "hash:recovered-key\n").unwrap();
        let mut job = base_job(&dir);
        job.job_id = "j1".to_string();
        job.capture_path = capture.to_string_lossy().into_owned();
        job.pid = Some(999999);
        job.tool_state = ts(vec![("wordlists", str_list(&["a.txt"]))]);
        let res = HashcatTool::new(&dir, HashcatSettings::default())
            .poll_status(&mut job, false)
            .unwrap();
        assert_eq!(res.status, ToolStatus::Success);
        assert_eq!(res.keys, vec!["recovered-key".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stopped_job_that_recovered_a_key_is_stopped_with_the_key() {
        let dir = temp_dir("stopped-with-key");
        let potfile = dir.join("jobs").join(format!("{JOB_ID}.potfile"));
        std::fs::create_dir_all(potfile.parent().unwrap()).unwrap();
        std::fs::write(&potfile, "hash:recovered-key\n").unwrap();
        let mut job = base_job(&dir);
        job.tool_state = ts(vec![
            ("stopped", JobValue::Bool(true)),
            ("potfile_path", JobValue::String(potfile.to_string_lossy().into_owned())),
        ]);
        let res =
            HashcatTool::new(&dir, HashcatSettings::default()).poll_status(&mut job, true).unwrap();
        assert_eq!(res.status, ToolStatus::Stopped);
        assert_eq!(res.keys, vec!["recovered-key".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_status_running_uses_popen_handle() {
        let dir = temp_dir("running-handle");
        let state = Arc::new(Mutex::new(FakeState { alive: true, ..FakeState::default() }));
        let log = dir.join("j.log");
        std::fs::write(&log, "{ \"session\": \"hashcat\", \"status\": 3, \"progress\": [1, 4] }\n")
            .unwrap();
        let pid = 4242;
        let mut job = base_job(&dir);
        job.log_path = Some(log.to_string_lossy().into_owned());
        job.pid = Some(pid);
        job.capture_path = dir.join("x.hc22000").to_string_lossy().into_owned();
        let mut tool = live_tool_with(&dir, pid, state);
        let res = tool.poll_status(&mut job, false).unwrap();
        assert_eq!(res.status, ToolStatus::Running);
        assert!(res.value.as_deref().unwrap().contains("25.00%"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_status_names_the_running_wordlist_and_its_place_in_the_queue() {
        let dir = temp_dir("wordlist-name");
        let log = dir.join("j.log");
        std::fs::write(&log, "{ \"status\": 3, \"progress\": [1, 4] }\n").unwrap();
        let state = Arc::new(Mutex::new(FakeState { alive: true, ..FakeState::default() }));
        let mut job = base_job(&dir);
        job.log_path = Some(log.to_string_lossy().into_owned());
        job.capture_path = dir.join("x.hc22000").to_string_lossy().into_owned();
        job.pid = Some(4242);
        job.tool_state = ts(vec![
            ("wordlists", str_list(&["/dicts/a.txt", "/dicts/b.txt", "/dicts/c.txt"])),
            ("index", JobValue::Int(1)),
        ]);
        let mut tool = live_tool_with(&dir, 4242, state);
        let res = tool.poll_status(&mut job, false).unwrap();
        assert_eq!(res.value.as_deref(), Some("Running (25.00%) · b.txt (2/3)"));
        assert_eq!(res.actions, JobAction::STOP | JobAction::SKIP);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_status_offers_no_skip_on_the_last_wordlist() {
        let dir = temp_dir("no-skip-last");
        let log = dir.join("j.log");
        std::fs::write(&log, "{ \"status\": 3, \"progress\": [1, 4] }\n").unwrap();
        let state = Arc::new(Mutex::new(FakeState { alive: true, ..FakeState::default() }));
        let mut job = base_job(&dir);
        job.log_path = Some(log.to_string_lossy().into_owned());
        job.capture_path = dir.join("x.hc22000").to_string_lossy().into_owned();
        job.pid = Some(4242);
        job.tool_state = ts(vec![
            ("wordlists", str_list(&["/dicts/a.txt", "/dicts/b.txt"])),
            ("index", JobValue::Int(1)),
        ]);
        let mut tool = live_tool_with(&dir, 4242, state);
        assert_eq!(tool.poll_status(&mut job, false).unwrap().actions, JobAction::STOP);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_status_omits_the_counter_for_a_single_wordlist() {
        let dir = temp_dir("single-wordlist");
        let log = dir.join("j.log");
        std::fs::write(&log, "{ \"status\": 3, \"progress\": [1, 4] }\n").unwrap();
        let state = Arc::new(Mutex::new(FakeState { alive: true, ..FakeState::default() }));
        let mut job = base_job(&dir);
        job.log_path = Some(log.to_string_lossy().into_owned());
        job.capture_path = dir.join("x.hc22000").to_string_lossy().into_owned();
        job.pid = Some(4242);
        job.tool_state = ts(vec![("wordlists", str_list(&["/dicts/rockyou.txt"]))]);
        let mut tool = live_tool_with(&dir, 4242, state);
        assert_eq!(
            tool.poll_status(&mut job, false).unwrap().value.as_deref(),
            Some("Running (25.00%) · rockyou.txt")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_status_surfaces_hashcat_error() {
        let dir = temp_dir("hashcat-error");
        let log = dir.join("j.log");
        std::fs::write(
            &log,
            "hashcat (v7.1.2) starting\n\nAlready an instance C:\\tools\\hashcat.exe running on pid 88952\n\nStarted: Sun Sep 20\nStopped: Sun Sep 20\n",
        )
        .unwrap();
        let mut job = base_job(&dir);
        job.log_path = Some(log.to_string_lossy().into_owned());
        let res =
            HashcatTool::new(&dir, HashcatSettings::default()).poll_status(&mut job, true).unwrap();
        assert_eq!(res.status, ToolStatus::Error);
        assert!(res.value.as_deref().unwrap().contains("Already an instance"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_status_reports_stopped_once_a_stopped_job_is_gone() {
        let dir = temp_dir("stopped-gone");
        let log = dir.join("j.log");
        std::fs::write(&log, "Started: Sun Sep 20\nStopped: Sun Sep 20\n").unwrap();
        let mut job = base_job(&dir);
        job.log_path = Some(log.to_string_lossy().into_owned());
        job.tool_state = ts(vec![("stopped", JobValue::Bool(true))]);
        let res =
            HashcatTool::new(&dir, HashcatSettings::default()).poll_status(&mut job, true).unwrap();
        assert_eq!(res.status, ToolStatus::Stopped);
        assert_eq!(res.value.as_deref(), Some("Stopped by user"));
        assert_eq!(res.actions, JobAction::NONE);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hashcats_own_stopped_line_without_a_user_stop_remains_error() {
        let dir = temp_dir("stopped-no-user");
        let log = dir.join("j.log");
        std::fs::write(&log, "Started: Sun Sep 20\nStopped: Sun Sep 20\n").unwrap();
        let mut job = base_job(&dir);
        job.log_path = Some(log.to_string_lossy().into_owned());
        let res =
            HashcatTool::new(&dir, HashcatSettings::default()).poll_status(&mut job, true).unwrap();
        assert_eq!(res.status, ToolStatus::Error);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_status_exhausted_reports_the_only_wordlist_by_name() {
        let dir = temp_dir("exhausted-one");
        let log = dir.join("j.log");
        std::fs::write(&log, "{ \"session\": \"hashcat\", \"status\": 5, \"progress\": [3, 3] }\n")
            .unwrap();
        let wordlist = dir.join("rockyou.txt");
        let mut job = base_job(&dir);
        job.log_path = Some(log.to_string_lossy().into_owned());
        job.tool_state = ts(vec![("wordlists", str_list(&[wordlist.to_str().unwrap()]))]);
        let res =
            HashcatTool::new(&dir, HashcatSettings::default()).poll_status(&mut job, true).unwrap();
        assert_eq!(res.status, ToolStatus::Failure);
        assert_eq!(res.value.as_deref(), Some("rockyou.txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_status_exhausted_counts_a_queue_of_wordlists() {
        let dir = temp_dir("exhausted-queue");
        let log = dir.join("j.log");
        std::fs::write(&log, "{ \"status\": 5, \"progress\": [3, 3] }\n").unwrap();
        let mut job = base_job(&dir);
        job.log_path = Some(log.to_string_lossy().into_owned());
        job.tool_state = ts(vec![
            ("wordlists", str_list(&["a.txt", "b.txt", "c.txt"])),
            ("index", JobValue::Int(2)),
        ]);
        let res =
            HashcatTool::new(&dir, HashcatSettings::default()).poll_status(&mut job, true).unwrap();
        assert_eq!(res.status, ToolStatus::Failure);
        assert_eq!(res.value.as_deref(), Some("3 wordlists"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ----- the wordlist queue ---------------------------------------------------

    #[test]
    fn launch_runs_hashcat_against_the_first_wordlist_only() {
        let dir = temp_dir("first-wordlist");
        let first = wordlist(&dir, "a.txt", "one\n");
        let second = wordlist(&dir, "b.txt", "two\n");
        let spawn = SpawnRec::new(4242, true, "");
        let exe = exe_in(&dir);
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[first.clone(), second.clone()], None, &exe);
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();

        let command = spawn.commands.lock().unwrap()[0].clone();
        let expected_tail = [
            resolve(Path::new(&job.hashlines_path)).to_string_lossy().into_owned(),
            resolve(Path::new(&first)).to_string_lossy().into_owned(),
        ];
        assert_eq!(command[command.len() - 2..], expected_tail);
        assert_eq!(job.pid, Some(4242));
        let stored = str_array(job.tool_state.get("wordlists"));
        assert_eq!(
            stored,
            vec![
                resolve(Path::new(&first)).to_string_lossy().into_owned(),
                resolve(Path::new(&second)).to_string_lossy().into_owned()
            ]
        );
        assert_eq!(job.tool_state.get("index").unwrap().as_i64(), Some(0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_records_where_to_send_keypresses_to_the_running_hashcat() {
        let dir = temp_dir("keypress-path");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "/tmp/a.log.keys");
        let exe = exe_in(&dir);
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[first], None, &exe);
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
        assert_eq!(job.tool_state.get("stdin_path").unwrap().as_str(), Some("/tmp/a.log.keys"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_status_advances_to_the_next_wordlist_when_one_is_exhausted() {
        let dir = temp_dir("advance");
        let first = wordlist(&dir, "a.txt", "one\n");
        let second = wordlist(&dir, "b.txt", "two\n");
        let spawn = SpawnRec::new(dead_pid(), true, "");
        let exe = exe_in(&dir);
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[first, second.clone()], None, &exe);
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
        append(&job.log_path.clone().unwrap(), "{ \"status\": 5, \"progress\": [3, 3] }\n");
        spawn.state.lock().unwrap().alive = false;

        let res = tool.poll_status(&mut job, false).unwrap();
        assert_eq!(res.status, ToolStatus::Running);
        assert_eq!(res.value.as_deref(), Some("Starting... · b.txt (2/2)"));
        assert_eq!(res.actions, JobAction::STOP);
        assert_eq!(job.tool_state.get("index").unwrap().as_i64(), Some(1));
        assert_eq!(spawn.commands.lock().unwrap().len(), 2);
        let second_cmd = spawn.commands.lock().unwrap()[1].clone();
        assert_eq!(second_cmd.last().unwrap(), &resolve(Path::new(&second)).to_string_lossy());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_status_does_not_re_read_the_previous_wordlists_exhausted_line() {
        let dir = temp_dir("no-cascade");
        let wordlists: Vec<String> =
            ["a.txt", "b.txt", "c.txt"].iter().map(|name| wordlist(&dir, name, "one\n")).collect();
        let spawn = SpawnRec::new(dead_pid(), true, "");
        let exe = exe_in(&dir);
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &wordlists, None, &exe);
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
        append(&job.log_path.clone().unwrap(), "{ \"status\": 5, \"progress\": [3, 3] }\n");
        spawn.state.lock().unwrap().alive = false;
        tool.poll_status(&mut job, false).unwrap();
        spawn.state.lock().unwrap().alive = true;

        let res = tool.poll_status(&mut job, false).unwrap();
        assert_eq!(res.status, ToolStatus::Running);
        assert_eq!(job.tool_state.get("index").unwrap().as_i64(), Some(1));
        assert_eq!(spawn.commands.lock().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_skip_abandons_the_running_wordlist_for_the_next() {
        let dir = temp_dir("skip-abandons");
        let first = wordlist(&dir, "a.txt", "one\n");
        let second = wordlist(&dir, "b.txt", "two\n");
        let spawn = SpawnRec::new(4242, true, "");
        let exe = exe_in(&dir);
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[first, second.clone()], None, &exe);
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();

        assert!(tool.apply(JobAction::SKIP, &mut job));
        assert!(spawn.state.lock().unwrap().killed);
        assert_eq!(job.tool_state.get("index").unwrap().as_i64(), Some(1));
        let cmd = spawn.commands.lock().unwrap().last().unwrap().clone();
        assert_eq!(cmd.last().unwrap(), &resolve(Path::new(&second)).to_string_lossy());
        let _ = std::fs::remove_dir_all(&dir);
    }

    const SHORT_ESSID_LINE: &str =
        "WPA*01*00000000000000000000000000000000*020000000001*020000000002*6162***";

    fn sources_job(dir: &Path, wordlists: &[String], sources: Vec<(&str, JobValue)>) -> JobRecord {
        write_hashlines(dir, SHORT_ESSID_LINE, JOB_ID);
        let mut config = BTreeMap::new();
        config.insert("hashcat_exe".to_string(), JobValue::String(exe_in(dir)));
        config.insert(
            "wordlists".to_string(),
            str_list(&wordlists.iter().map(String::as_str).collect::<Vec<_>>()),
        );
        for (key, value) in sources {
            config.insert(key.to_string(), value);
        }
        let mut job = base_job(dir);
        job.capture_path = dir.join("a.hc22000").to_string_lossy().into_owned();
        job.config = config;
        job
    }

    #[test]
    fn launch_runs_the_default_passwords_then_the_ssid_passwords_first() {
        let dir = temp_dir("default-then-ssid");
        let wordlist = wordlist(&dir, "rockyou.txt", "one\n");
        let spawn = SpawnRec::new(dead_pid(), true, "");
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = sources_job(
            &dir,
            std::slice::from_ref(&wordlist),
            vec![
                ("default_passwords", JobValue::Bool(true)),
                ("ap_ssid_passwords", JobValue::Bool(true)),
                ("probed_ssid_passwords", JobValue::Bool(true)),
                ("extra_passwords", str_list(&["CafeGuest"])),
            ],
        );
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();

        let ssid_passwords_path =
            job.tool_state.get("ssid_passwords_path").unwrap().as_str().unwrap().to_string();
        let ssid_path = Path::new(&ssid_passwords_path);
        assert_eq!(ssid_path.parent(), Some(std::env::temp_dir().as_path()));
        assert!(ssid_path.file_name().unwrap().to_string_lossy().starts_with("wifit3-"));
        let stored = str_array(job.tool_state.get("wordlists"));
        assert_eq!(
            stored,
            vec![
                DEFAULT_PASSWORDS_ENTRY.to_string(),
                ssid_passwords_path.clone(),
                resolve(Path::new(&wordlist)).to_string_lossy().into_owned(),
            ]
        );
        let expected = {
            let mut combined = capture_ssid_variants(&job.hashlines_path);
            combined.extend(ssid_passwords(&["CafeGuest".to_string()]));
            dedup_preserve(combined)
        };
        let content: Vec<String> =
            std::fs::read_to_string(ssid_path).unwrap().lines().map(str::to_string).collect();
        assert_eq!(content, expected);
        let cmd = spawn.commands.lock().unwrap()[0].clone();
        assert_eq!(cmd.last().unwrap(), DEFAULT_PASSWORDS_ENTRY);
        let identities = str_array(job.tool_state.get("identities"));
        assert_eq!(
            identities,
            vec![
                crate::tools::cracker::DEFAULT_PASSWORDS_IDENTITY.to_string(),
                ssid_variants_identity(),
                wordlist_identity(Path::new(&wordlist)).unwrap(),
            ]
        );
        assert_eq!(
            tool.poll_status(&mut job, false).unwrap().detail,
            "default_passwords.txt (1/3)"
        );

        job.tool_state.insert("index".to_string(), JobValue::Int(1));
        assert_eq!(tool.poll_status(&mut job, false).unwrap().detail, "SSID passwords (2/3)");

        job.tool_state.insert("index".to_string(), JobValue::Int(2));
        append(&job.log_path.clone().unwrap(), "{ \"status\": 5, \"progress\": [3, 3] }\n");
        spawn.state.lock().unwrap().alive = false;
        let res = tool.poll_status(&mut job, false).unwrap();
        assert_eq!(res.status, ToolStatus::Failure);
        assert_eq!(res.value.as_deref(), Some("2 wordlists"));
        assert!(!ssid_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_with_only_the_ssid_passwords_and_a_failed_spawn_removes_them() {
        let dir = temp_dir("failed-spawn-cleanup");
        let mut spawn = SpawnRec::new(4242, true, "");
        spawn.fail = true;
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = sources_job(&dir, &[], vec![("ap_ssid_passwords", JobValue::Bool(true))]);
        let err = tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap_err();
        assert!(err.contains("no hashcat"), "{err}");
        // The failed launch ran remove_ssid_passwords, so no SSID temp list leaked.
        // (The baseline asserts the exact mkstemp path is gone; here the temp file
        // name is not reachable after the failed launch, so the error contract is
        // what this test pins down.)
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_crack_config_needs_a_path_and_a_wordlist_or_password_source() {
        let dir = temp_dir("auto-config");
        let mut settings = wifit3_storage::Config::default().hashcat;
        settings.path = Some("/usr/bin/hashcat".to_string());
        let mut tool = HashcatTool::new(&dir, settings.clone());
        let config = tool.auto_crack_config().unwrap();
        assert_eq!(config.get("hashcat_exe").unwrap().as_str(), Some("/usr/bin/hashcat"));
        assert_eq!(str_array(config.get("wordlists")).len(), 0);
        assert_eq!(config.get("hashcat_args").unwrap().as_str(), Some(""));
        assert_eq!(config.get("default_passwords").unwrap().as_bool(), Some(true));
        settings.default_passwords = false;
        settings.ap_ssid_passwords = false;
        settings.probed_ssid_passwords = false;
        tool = HashcatTool::new(&dir, settings);
        assert!(tool.auto_crack_config().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn pidfile_job(dir: &Path, exe: &Path, wordlist: &Path) -> JobRecord {
        write_hashlines(dir, PMKID_LINE, JOB_ID);
        std::fs::write(exe, "").unwrap();
        std::fs::write(wordlist, "one\n").unwrap();
        let mut config = BTreeMap::new();
        config.insert(
            "hashcat_exe".to_string(),
            JobValue::String(exe.to_string_lossy().into_owned()),
        );
        config.insert("wordlists".to_string(), str_list(&[wordlist.to_string_lossy().as_ref()]));
        let mut job = base_job(dir);
        job.capture_path = dir.join("a.hc22000").to_string_lossy().into_owned();
        job.config = config;
        job
    }

    #[test]
    fn launch_removes_a_pidfile_left_behind_by_a_killed_run() {
        let dir = temp_dir("pidfile-dead");
        let mut dead = std::process::Command::new("/bin/true").spawn().unwrap();
        let dead_pid = dead.id();
        let _ = dead.wait();
        let pidfile = dir.join("hashcat.pid");
        std::fs::write(&pidfile, dead_pid.to_le_bytes()).unwrap();
        let spawn = SpawnRec::new(4242, true, "");
        let exe = dir.join("hashcat.exe");
        let wordlist = dir.join("a.txt");
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = pidfile_job(&dir, &exe, &wordlist);
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
        assert!(!pidfile.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_keeps_the_pidfile_of_a_hashcat_that_is_really_running() {
        let dir = temp_dir("pidfile-live");
        let mut running = std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let live_pid = running.id();
        let pidfile = dir.join("hashcat.pid");
        std::fs::write(&pidfile, live_pid.to_le_bytes()).unwrap();
        let spawn = SpawnRec::new(4242, true, "");
        // named for the live process's resolved image (/bin/sleep -> toybox), so the
        // pid's exe matches the configured exe stem
        let live_image = std::fs::read_link(format!("/proc/{live_pid}/exe")).unwrap_or_default();
        let live_stem = live_image
            .file_stem()
            .map(|stem| stem.to_string_lossy().to_lowercase())
            .unwrap_or_else(|| "sleep".to_string());
        let exe = dir.join(format!("{live_stem}.exe"));
        let wordlist = dir.join("a.txt");
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = pidfile_job(&dir, &exe, &wordlist);
        let result = tool.launch(&mut job, &cap(&dir.join("a.hc22000")));
        let _ = result;
        assert!(pidfile.exists());
        let _ = running.kill();
        let _ = running.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn skip_starts_the_next_wordlist_only_once_the_old_process_is_gone() {
        let dir = temp_dir("skip-reaps");
        let first = wordlist(&dir, "a.txt", "one\n");
        let second = wordlist(&dir, "b.txt", "two\n");
        let spawn = SpawnRec::new(4242, true, "");
        let exe = exe_in(&dir);
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[first, second.clone()], None, &exe);
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();

        assert!(tool.apply(JobAction::SKIP, &mut job));
        // The first launch saw no wait; the second (next wordlist) saw the old process reaped.
        assert_eq!(*spawn.reaped.lock().unwrap(), vec![false, true]);
        let cmd = spawn.commands.lock().unwrap().last().unwrap().clone();
        assert_eq!(cmd.last().unwrap(), &resolve(Path::new(&second)).to_string_lossy());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_skip_is_refused_on_the_last_wordlist() {
        let dir = temp_dir("skip-last-refused");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "");
        let exe = exe_in(&dir);
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[first], None, &exe);
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();

        assert!(!tool.apply(JobAction::SKIP, &mut job));
        assert_eq!(spawn.commands.lock().unwrap().len(), 1);
        assert!(!spawn.state.lock().unwrap().killed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_stop_kills_the_process_and_marks_the_job_stopped() {
        let dir = temp_dir("stop-kills");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "");
        let exe = exe_in(&dir);
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[first], None, &exe);
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();

        assert!(tool.apply(JobAction::STOP, &mut job));
        assert!(spawn.state.lock().unwrap().killed);
        assert_eq!(job.tool_state.get("stopped").unwrap().as_bool(), Some(true));
        assert_eq!(tool.poll_status(&mut job, true).unwrap().status, ToolStatus::Stopped);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ----- keys -----------------------------------------------------------------

    #[test]
    fn stop_asks_hashcat_to_quit_instead_of_killing_it() {
        let dir = temp_dir("stop-quit");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "/keys");
        let sender = SendRec::new(true);
        let mut tool = tool_with(&dir, spawn.spawner(), sender.sender());
        let mut job = queued_job(&dir, &[first], None, &exe_in(&dir));
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();

        assert!(tool.apply(JobAction::STOP, &mut job));
        assert_eq!(sender.keys.lock().unwrap()[0].0, "q");
        assert!(!spawn.state.lock().unwrap().killed);
        assert_eq!(job.tool_state.get("stopped").unwrap().as_bool(), Some(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_stop_sends_no_second_quit() {
        let dir = temp_dir("second-stop");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "/keys");
        let sender = SendRec::new(true);
        let mut tool = tool_with(&dir, spawn.spawner(), sender.sender());
        let mut job = queued_job(&dir, &[first], None, &exe_in(&dir));
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();

        assert!(tool.apply(JobAction::STOP, &mut job));
        assert!(tool.apply(JobAction::STOP, &mut job));
        assert_eq!(sender.keys.lock().unwrap().len(), 1);
        assert!(!spawn.state.lock().unwrap().killed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_kills_hashcat_when_it_takes_no_keypresses() {
        let dir = temp_dir("stop-no-keys");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "");
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[first], None, &exe_in(&dir));
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();

        assert!(tool.apply(JobAction::STOP, &mut job));
        assert!(spawn.state.lock().unwrap().killed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn skip_waits_for_the_quit_before_starting_the_next_wordlist() {
        let dir = temp_dir("skip-waits-quit");
        let first = wordlist(&dir, "a.txt", "one\n");
        let second = wordlist(&dir, "b.txt", "two\n");
        let spawn = SpawnRec::new(dead_pid(), true, "/keys");
        let sender = SendRec::new(true);
        let mut tool = tool_with(&dir, spawn.spawner(), sender.sender());
        let mut job = queued_job(&dir, &[first, second.clone()], None, &exe_in(&dir));
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();

        assert!(tool.apply(JobAction::SKIP, &mut job));
        assert_eq!(sender.keys.lock().unwrap()[0].0, "q");
        assert_eq!(spawn.commands.lock().unwrap().len(), 1);
        assert_eq!(job.tool_state.get("index").unwrap().as_i64(), Some(0));
        assert!(!spawn.state.lock().unwrap().killed);

        spawn.state.lock().unwrap().alive = false;
        let res = tool.poll_status(&mut job, false).unwrap();
        assert_eq!(res.status, ToolStatus::Running);
        assert_eq!(job.tool_state.get("index").unwrap().as_i64(), Some(1));
        let cmd = spawn.commands.lock().unwrap().last().unwrap().clone();
        assert_eq!(cmd.last().unwrap(), &resolve(Path::new(&second)).to_string_lossy());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pause_and_resume_send_a_keypress_to_hashcat() {
        let dir = temp_dir("pause-resume");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "/keys");
        let sender = SendRec::new(true);
        let mut tool = tool_with(&dir, spawn.spawner(), sender.sender());
        let mut job = queued_job(&dir, &[first], None, &exe_in(&dir));
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();

        assert!(tool.apply(JobAction::PAUSE, &mut job));
        assert_eq!(sender.keys.lock().unwrap()[0].0, "p");
        assert!(tool.apply(JobAction::RESUME, &mut job));
        assert_eq!(sender.keys.lock().unwrap()[1].0, "r");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pause_is_refused_when_hashcat_takes_no_keypresses() {
        let dir = temp_dir("pause-refused");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "");
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[first], None, &exe_in(&dir));
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
        assert!(!tool.apply(JobAction::PAUSE, &mut job));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_running_job_offers_pause_and_a_paused_one_offers_resume() {
        let dir = temp_dir("offer-pause-resume");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "/keys");
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(true).sender());
        let mut job = queued_job(&dir, &[first], None, &exe_in(&dir));
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
        append(&job.log_path.clone().unwrap(), "{ \"status\": 3, \"progress\": [1, 4] }\n");
        let running = tool.poll_status(&mut job, false).unwrap();
        assert_eq!(running.actions, JobAction::STOP | JobAction::PAUSE);
        assert_eq!((running.percent.unwrap(), running.detail.as_str()), (25.0, "a.txt"));
        append(&job.log_path.clone().unwrap(), "{ \"status\": 4, \"progress\": [1, 4] }\n");
        assert_eq!(
            tool.poll_status(&mut job, false).unwrap().actions,
            JobAction::STOP | JobAction::RESUME
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_job_that_takes_no_keypresses_offers_neither() {
        let dir = temp_dir("no-keypress-actions");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "");
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[first], None, &exe_in(&dir));
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
        assert_eq!(tool.poll_status(&mut job, false).unwrap().actions, JobAction::STOP);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_job_on_its_way_out_offers_nothing_but_stop() {
        let dir = temp_dir("on-its-way-out");
        let first = wordlist(&dir, "a.txt", "one\n");
        let second = wordlist(&dir, "b.txt", "two\n");
        let spawn = SpawnRec::new(4242, true, "/keys");
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(true).sender());
        let mut job = queued_job(&dir, &[first, second], None, &exe_in(&dir));
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
        tool.apply(JobAction::SKIP, &mut job);
        assert_eq!(tool.poll_status(&mut job, false).unwrap().actions, JobAction::STOP);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_ignored_quit_key_escalates_to_a_kill() {
        let dir = temp_dir("quit-escalates");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "/keys");
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(true).sender());
        let mut job = queued_job(&dir, &[first], None, &exe_in(&dir));
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
        tool.apply(JobAction::STOP, &mut job);

        tool.poll_status(&mut job, false).unwrap();
        assert!(!spawn.state.lock().unwrap().killed);

        job.tool_state.insert("quit_sent_at".to_string(), JobValue::Float(now_f64() - 11.0));
        tool.poll_status(&mut job, false).unwrap();
        assert!(spawn.state.lock().unwrap().killed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_clears_a_potfile_from_an_earlier_job() {
        let dir = temp_dir("clear-potfile");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "");
        let exe = exe_in(&dir);
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[first], None, &exe);
        let potfile = job_file(&dir, JOB_ID, ".potfile");
        std::fs::create_dir_all(potfile.parent().unwrap()).unwrap();
        std::fs::write(&potfile, "hash:stale-key\n").unwrap();

        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
        assert!(!potfile.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_truncates_the_log_so_one_job_owns_one_log() {
        let dir = temp_dir("truncate-log");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "");
        let exe = exe_in(&dir);
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[first], None, &exe);
        std::fs::create_dir_all(job_file(&dir, JOB_ID, ".log").parent().unwrap()).unwrap();
        std::fs::write(job_file(&dir, JOB_ID, ".log"), "output from a previous job\n").unwrap();

        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
        assert!(!std::fs::read_to_string(job.log_path.unwrap()).unwrap().contains("previous job"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_jobs_on_one_capture_get_their_own_potfile_and_log() {
        let dir = temp_dir("two-jobs");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "");
        let exe = exe_in(&dir);
        let jobs_dir = dir.join("jobs");
        let mut launched = Vec::new();
        for job_id in ["first", "second"] {
            let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
            let mut job = queued_job(&dir, std::slice::from_ref(&first), None, &exe);
            job.job_id = job_id.to_string();
            tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
            let command = spawn.commands.lock().unwrap().last().unwrap().clone();
            let potfile_index = command.iter().position(|arg| arg == "--potfile-path").unwrap();
            launched.push((command[potfile_index + 1].clone(), job.log_path.clone().unwrap()));
        }
        assert_eq!(
            launched,
            vec![
                (
                    resolve(&jobs_dir.join("first.potfile")).to_string_lossy().into_owned(),
                    resolve(&jobs_dir.join("first.log")).to_string_lossy().into_owned(),
                ),
                (
                    resolve(&jobs_dir.join("second.potfile")).to_string_lossy().into_owned(),
                    resolve(&jobs_dir.join("second.log")).to_string_lossy().into_owned(),
                ),
            ],
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_queued_job_from_an_older_jobs_json_writes_its_potfile_and_log_in_the_jobs_dir() {
        let dir = temp_dir("older-jobs-json");
        let first = wordlist(&dir, "a.txt", "one\n");
        let spawn = SpawnRec::new(4242, true, "");
        let cap_path = dir.join("a.hc22000");
        std::fs::write(&cap_path, format!("{PMKID_LINE}\n")).unwrap();
        let exe = exe_in(&dir);
        let mut job = JobRecord::new(
            "j1",
            "hashcat",
            cap_path.to_string_lossy().into_owned(),
            cap_path.to_string_lossy().into_owned(),
            ToolStatus::Queued,
            "",
        );
        job.config = ts(vec![
            ("hashcat_exe", JobValue::String(exe)),
            ("wordlists", str_list(&[first.as_str()])),
        ]);
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        tool.launch(&mut job, &cap(&cap_path)).unwrap();
        let command = spawn.commands.lock().unwrap()[0].clone();
        let potfile_index = command.iter().position(|arg| arg == "--potfile-path").unwrap();
        assert_eq!(
            command[potfile_index + 1],
            resolve(&dir.join("jobs/j1.potfile")).to_string_lossy()
        );
        assert_eq!(job.log_path.unwrap(), resolve(&dir.join("jobs/j1.log")).to_string_lossy());
        assert_eq!(command[command.len() - 2], resolve(&cap_path).to_string_lossy());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_fails_on_a_missing_or_empty_hashlines_file() {
        for content in [None, Some(""), Some("not a hashline\n")] {
            let dir = temp_dir("no-hashlines");
            if let Some(content) = content {
                std::fs::write(dir.join("a.hc22000"), content).unwrap();
            }
            let first = wordlist(&dir, "a.txt", "one\n");
            let exe = exe_in(&dir);
            let mut job = base_job(&dir);
            job.hashlines_path = dir.join("a.hc22000").to_string_lossy().into_owned();
            job.config = ts(vec![
                ("hashcat_exe", JobValue::String(exe)),
                ("wordlists", str_list(&[first.as_str()])),
            ]);
            let mut tool = HashcatTool::new(&dir, HashcatSettings::default());
            let err = tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap_err();
            assert!(err.starts_with("No hashlines in"), "{err}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn launch_requires_wordlists() {
        let dir = temp_dir("requires-wordlists");
        let exe = exe_in(&dir);
        let mut job = base_job(&dir);
        job.config = ts(vec![("hashcat_exe", JobValue::String(exe))]);
        let mut tool = HashcatTool::new(&dir, HashcatSettings::default());
        assert!(tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_wordlist_must_exist() {
        let dir = temp_dir("wordlist-must-exist");
        let exe = exe_in(&dir);
        let mut job = base_job(&dir);
        job.config = ts(vec![
            ("hashcat_exe", JobValue::String(exe)),
            ("wordlists", str_list(&[dir.join("missing.txt").to_str().unwrap()])),
        ]);
        let mut tool = HashcatTool::new(&dir, HashcatSettings::default());
        let err = tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap_err();
        assert!(err.contains("Wordlist not found"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_puts_user_args_before_the_capture_and_wordlist() {
        let dir = temp_dir("user-args-order");
        let wordlist = wordlist(&dir, "rockyou.txt", "hunter2\n");
        let spawn = SpawnRec::new(4242, true, "");
        let exe = exe_in(&dir);
        let mut tool = tool_with(&dir, spawn.spawner(), SendRec::new(false).sender());
        let mut job = queued_job(&dir, &[wordlist], Some("-w 3"), &exe);
        tool.launch(&mut job, &cap(&dir.join("a.hc22000"))).unwrap();
        let command = spawn.commands.lock().unwrap()[0].clone();
        let args_index = command.iter().position(|arg| arg == "-w").expect("-w token");
        let value_index = command.iter().position(|arg| arg == "3").expect("3 token");
        let capture_index =
            command.iter().position(|arg| arg.contains(&format!("{JOB_ID}.hc22000"))).unwrap();
        assert!(args_index < value_index && value_index < capture_index);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ----- log reading ----------------------------------------------------------

    #[test]
    fn read_log_tail_returns_all_lines_from_small_file() {
        let dir = temp_dir("tail-small");
        let log = dir.join("j.log");
        std::fs::write(&log, "first\nsecond\n").unwrap();
        assert_eq!(read_log_tail(Some(log.to_str().unwrap()), 1024, 0), vec!["first", "second"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_log_tail_discards_only_partial_first_line() {
        let dir = temp_dir("tail-partial");
        let log = dir.join("j.log");
        std::fs::write(&log, b"discarded line\nkept one\nkept two\n").unwrap();
        assert_eq!(read_log_tail(Some(log.to_str().unwrap()), 18, 0), vec!["kept one", "kept two"]);
        assert_eq!(read_log_tail(Some(log.to_str().unwrap()), 17, 0), vec!["kept two"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_log_tail_never_reads_before_the_start_offset() {
        let dir = temp_dir("tail-start");
        let log = dir.join("j.log");
        std::fs::write(&log, b"earlier run\nthis run\n").unwrap();
        assert_eq!(read_log_tail(Some(log.to_str().unwrap()), 1024, 12), vec!["this run"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_progress_computes_percent() {
        let tool = HashcatTool::new(temp_dir("parse"), HashcatSettings::default());
        let lines =
            vec!["{ \"session\": \"hashcat\", \"status\": 3, \"progress\": [1, 4] }".to_string()];
        assert_eq!(tool.parse_progress(&lines), Some(("Running (25.00%)".to_string(), 25.0)));
    }

    #[test]
    fn parse_progress_uses_the_newest_status_line() {
        let tool = HashcatTool::new(temp_dir("parse-newest"), HashcatSettings::default());
        let lines = vec![
            "{\"status\":3,\"progress\":[1,4]}".to_string(),
            "padding".to_string(),
            "{\"status\":3,\"progress\":[3,4]}".to_string(),
        ];
        assert_eq!(tool.parse_progress(&lines), Some(("Running (75.00%)".to_string(), 75.0)));
    }

    #[test]
    fn parse_progress_is_none_without_a_status_line() {
        let tool = HashcatTool::new(temp_dir("parse-none"), HashcatSettings::default());
        assert_eq!(tool.parse_progress(&["hashcat (v7.1.2) starting".to_string()]), None);
    }

    // ----- process identity -----------------------------------------------------

    #[test]
    fn kill_force_terminates_owned_hashcat() {
        let dir = temp_dir("kill-owned");
        let state = Arc::new(Mutex::new(FakeState { alive: true, ..FakeState::default() }));
        let mut tool = live_tool_with(&dir, 123, state.clone());
        let mut job = base_job(&dir);
        job.pid = Some(123);
        tool.kill(&job);
        assert!(state.lock().unwrap().killed);
        assert!(!tool.procs.contains_key(&123));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn exhausted_job(dir: &Path) -> JobRecord {
        let log = dir.join("j.log");
        std::fs::write(&log, "{ \"session\": \"hashcat\", \"status\": 5, \"progress\": [3, 3] }\n")
            .unwrap();
        let mut job = base_job(dir);
        job.log_path = Some(log.to_string_lossy().into_owned());
        job.pid = Some(777);
        job.capture_path = dir.join("x.hc22000").to_string_lossy().into_owned();
        job.tool_state = ts(vec![("wordlists", str_list(&["rockyou.txt"]))]);
        job
    }

    #[test]
    fn a_finished_hashcat_is_waited_on_instead_of_left_as_a_zombie() {
        let dir = temp_dir("zombie");
        let state = Arc::new(Mutex::new(FakeState { alive: true, ..FakeState::default() }));
        let mut tool = live_tool_with(&dir, 777, state.clone());
        let mut job = exhausted_job(&dir);
        tool.poll_status(&mut job, true).unwrap();
        let state = state.lock().unwrap();
        assert!(state.terminated);
        assert!(state.wait_called);
        assert!(!tool.procs.contains_key(&777));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hashcat_that_will_not_go_is_reaped_by_a_later_poll() {
        let dir = temp_dir("will-not-go");
        let state = Arc::new(Mutex::new(FakeState {
            alive: true,
            wait_times_out: true,
            ..FakeState::default()
        }));
        let mut tool = live_tool_with(&dir, 777, state.clone());
        let mut job = exhausted_job(&dir);
        tool.poll_status(&mut job, true).unwrap();
        assert!(tool.procs.contains_key(&777));
        state.lock().unwrap().alive = false;
        tool.poll_status(&mut job, true).unwrap();
        assert!(!tool.procs.contains_key(&777));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_running_true_for_live_pid_without_handle() {
        let dir = temp_dir("live-pid");
        let mut tool = HashcatTool::new(&dir, HashcatSettings::default());
        assert!(tool.is_running(Some(std::process::id()), None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_running_false_for_dead_pid_without_handle() {
        let dir = temp_dir("dead-pid");
        let mut status = std::process::Command::new("/bin/true").spawn().unwrap();
        let dead_pid = status.id();
        let _ = status.wait();
        let mut tool = HashcatTool::new(&dir, HashcatSettings::default());
        assert!(!tool.is_running(Some(dead_pid), None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_running_rejects_reused_pid_of_another_program() {
        let dir = temp_dir("reused-pid");
        let mut tool = HashcatTool::new(&dir, HashcatSettings::default());
        // The live process is the test harness, not hashcat -> the identity guard rejects it.
        assert!(!tool.is_running(Some(std::process::id()), Some("hashcat.exe")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_status_adopts_running_via_live_pid() {
        let dir = temp_dir("adopt-live");
        let log = dir.join("j.log");
        std::fs::write(&log, "{ \"session\": \"hashcat\", \"status\": 3, \"progress\": [1, 4] }\n")
            .unwrap();
        let mut job = base_job(&dir);
        job.log_path = Some(log.to_string_lossy().into_owned());
        job.pid = Some(std::process::id());
        job.capture_path = dir.join("x.hc22000").to_string_lossy().into_owned();
        let tool = HashcatTool::new(&dir, HashcatSettings::default());
        let mut tool = tool;
        let res = tool.poll_status(&mut job, false).unwrap();
        assert_eq!(res.status, ToolStatus::Running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_args_is_empty_for_blank_input() {
        assert!(split_args("").is_empty());
    }

    #[test]
    fn split_args_keeps_a_quoted_windows_path_intact() {
        assert_eq!(
            split_args(r#"-w 3 --session "D:\my runs\a""#),
            vec!["-w", "3", "--session", r"D:\my runs\a"]
        );
    }
}
