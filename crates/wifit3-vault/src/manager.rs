//! Persisted job queue, tool registry and Vault result propagation
//! (`vault/manager.py`).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use wifit3_crypto::hc22000_format::{Hc22000Line, parse_hc22000, read_hc22000};
use wifit3_protocol::wpa_psk::psk_matches;
use wifit3_storage::config::Config;
use wifit3_storage::{AutoCrackRequest, PasswordStatus, VaultAccess, with_probed_ssids};
use wifit3_types::models::{
    CaptureType, JobAction, JobRecord, JobValue, PersistedCapture, ToolCapability, ToolResult,
    ToolStatus,
};
use wifit3_types::newtypes::{Bssid, Timestamp};

use crate::tools::base::{VaultTool, job_file, jobs_dir};
use crate::tools::cpu_crack::CpuCrackTool;
use crate::tools::hashcat::HashcatTool;
use crate::tools::hashtopolis::HashtopolisTool;
use crate::tools::sae_crack::SaeCpuCrackTool;

/// Insertion-ordered job map (Python `dict` semantics for `jobs.json` order).
#[derive(Default)]
struct OrderedJobs {
    entries: Vec<(String, JobRecord)>,
}

impl OrderedJobs {
    fn new() -> Self {
        Self::default()
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn get(&self, job_id: &str) -> Option<&JobRecord> {
        self.entries.iter().find(|(key, _)| key == job_id).map(|(_, job)| job)
    }

    fn get_mut(&mut self, job_id: &str) -> Option<&mut JobRecord> {
        self.entries.iter_mut().find(|(key, _)| key == job_id).map(|(_, job)| job)
    }

    fn get_at(&self, index: usize) -> &JobRecord {
        &self.entries[index].1
    }

    fn set_at(&mut self, index: usize, job: JobRecord) {
        self.entries[index].1 = job;
    }

    fn insert(&mut self, job_id: String, job: JobRecord) {
        if let Some((_, existing)) = self.entries.iter_mut().find(|(key, _)| *key == job_id) {
            *existing = job;
        } else {
            self.entries.push((job_id, job));
        }
    }

    fn remove(&mut self, job_id: &str) -> Option<JobRecord> {
        let position = self.entries.iter().position(|(key, _)| key == job_id)?;
        Some(self.entries.remove(position).1)
    }

    fn contains_key(&self, job_id: &str) -> bool {
        self.entries.iter().any(|(key, _)| key == job_id)
    }

    fn iter(&self) -> impl Iterator<Item = (&String, &JobRecord)> {
        self.entries.iter().map(|(key, job)| (key, job))
    }
}

pub struct JobManager {
    vault: Box<dyn VaultAccess>,
    config: Config,
    jobs: OrderedJobs,
    tools: HashMap<String, Box<dyn VaultTool>>,
    /// The Vault's end of the auto-crack channel; `None` until wired. Pending
    /// requests are drained at the top of `poll_jobs`, so a submission lands
    /// within one poll tick of the save that triggered it.
    auto_crack_rx: Option<Receiver<AutoCrackRequest>>,
}

impl JobManager {
    pub fn new<V: VaultAccess + 'static>(vault: V, config: Config) -> Self {
        let captures_dir = PathBuf::from(&config.captures_dir);
        let cpu_settings = config.cpu_crack.clone();
        let hashcat_settings = config.hashcat.clone();
        let hashtopolis_settings = config.hashtopolis.clone();
        let mut manager = Self {
            vault: Box::new(vault),
            config,
            jobs: OrderedJobs::new(),
            tools: HashMap::new(),
            auto_crack_rx: None,
        };
        manager.register_tool(Box::new(HashcatTool::new(&captures_dir, hashcat_settings)));
        manager.register_tool(Box::new(HashtopolisTool::new(hashtopolis_settings)));
        manager.register_tool(Box::new(CpuCrackTool::new(&captures_dir, cpu_settings.clone())));
        manager.register_tool(Box::new(SaeCpuCrackTool::new(&captures_dir, cpu_settings)));
        manager.load();
        manager
    }

    pub fn register_tool(&mut self, tool: Box<dyn VaultTool>) {
        self.tools.insert(tool.name().to_string(), tool);
    }

    /// The registered tool by name, for tests and the UI's tool list.
    pub fn tool(&self, name: &str) -> Option<&dyn VaultTool> {
        self.tools.get(name).map(|tool| tool.as_ref())
    }

    /// The registered tool names, in registration order is not guaranteed
    /// (baseline keeps a dict); sorted for stable output.
    pub fn tool_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.tools.keys().cloned().collect();
        names.sort();
        names
    }

    /// Take the Vault's end of the auto-crack channel (the app layer wires the
    /// pair: `vault.set_auto_crack_sink(sender)` before the Vault moves into the
    /// manager, this afterwards).
    pub fn set_auto_crack_receiver(&mut self, receiver: Receiver<AutoCrackRequest>) {
        self.auto_crack_rx = Some(receiver);
    }

    /// Submit every pending auto-crack request the Vault's save paths left.
    fn drain_auto_crack(&mut self) {
        let Some(receiver) = self.auto_crack_rx.take() else {
            return;
        };
        while let Ok(request) = receiver.try_recv() {
            self.submit_auto_crack(request);
        }
        self.auto_crack_rx = Some(receiver);
    }

    /// The baseline's `_auto_crack`/`_auto_crack_sae` tool-side gates: the named
    /// tool must exist with an auto-crack config, and a hashlines request must
    /// pass `can_crack` (a Commit never does — the SAE path skips the gate).
    fn submit_auto_crack(&mut self, request: AutoCrackRequest) {
        let AutoCrackRequest { tool_name, capture, hashlines, extra_passwords, sae } = request;
        let config = self.tools.get(tool_name.as_str()).and_then(|tool| {
            let config = tool.auto_crack_config()?;
            let config = with_probed_ssids(&config, &extra_passwords);
            if sae {
                return Some(config);
            }
            let lines: Vec<Hc22000Line> =
                hashlines.iter().filter_map(|raw| parse_hc22000(raw)).collect();
            tool.can_crack(&lines).then_some(config)
        });
        let Some(config) = config else {
            return;
        };
        if let Err(error) = self.submit_job(&tool_name, &capture, config, &hashlines, true) {
            tracing::error!("Auto-crack submission failed for {tool_name}: {error}");
        }
    }

    pub fn get_jobs_file(&self) -> PathBuf {
        Path::new(&self.config.captures_dir).join(wifit3_storage::JOBS_FILE_NAME)
    }

    pub fn job(&self, job_id: &str) -> Option<&JobRecord> {
        self.jobs.get(job_id)
    }

    fn load(&mut self) {
        let jobs_file = self.get_jobs_file();
        if !jobs_file.exists() {
            return;
        }
        let text = match fs::read_to_string(&jobs_file) {
            Ok(text) => text,
            Err(error) => {
                tracing::error!("Error while loading {}: {error}", jobs_file.display());
                self.jobs = OrderedJobs::new();
                return;
            }
        };
        let value: Value = match serde_json::from_str(&text) {
            Ok(value) => value,
            Err(error) => {
                tracing::error!("Error while loading {}: {error}", jobs_file.display());
                self.jobs = OrderedJobs::new();
                return;
            }
        };
        let Value::Object(entries) = value else {
            tracing::error!("Error while loading {}: expected a JSON object", jobs_file.display());
            self.jobs = OrderedJobs::new();
            return;
        };
        for (key, entry) in entries {
            let parsed = match entry {
                Value::Object(fields) => {
                    let record: BTreeMap<String, JobValue> = fields
                        .iter()
                        .map(|(name, value)| (name.clone(), json_to_job_value(value)))
                        .collect();
                    JobRecord::from_record(&record).map_err(|error| error.to_string())
                }
                _ => Err("job entry is not an object".to_string()),
            };
            match parsed {
                Ok(mut job) => {
                    set_actions(&mut job, JobAction::NONE);
                    self.jobs.insert(key, job);
                }
                Err(error) => {
                    tracing::error!(
                        "Skipping unreadable job entry {key:?} in {}: {error}",
                        jobs_file.display()
                    );
                }
            }
        }
    }

    fn save(&self) {
        let jobs_file = self.get_jobs_file();
        if self.jobs.is_empty() {
            if let Err(error) = fs::remove_file(&jobs_file) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::error!("Error while saving {}: {error}", jobs_file.display());
                }
            }
            return;
        }
        let mut data = serde_json::Map::new();
        for (key, job) in self.jobs.iter() {
            data.insert(key.clone(), record_to_json(job));
        }
        let text = match serde_json::to_string_pretty(&Value::Object(data)) {
            Ok(text) => text,
            Err(error) => {
                tracing::error!("Error while saving {}: {error}", jobs_file.display());
                return;
            }
        };
        tracing::debug!("Saving {} jobs to {}", self.jobs.len(), jobs_file.display());
        let mut name = jobs_file.file_name().map(|name| name.to_os_string()).unwrap_or_default();
        name.push(".tmp");
        let temporary = jobs_file.with_file_name(name);
        let result = (|| -> std::io::Result<()> {
            fs::write(&temporary, text.as_bytes())?;
            fs::rename(&temporary, &jobs_file)
        })();
        if let Err(error) = result {
            tracing::error!("Error while saving {}: {error}", jobs_file.display());
            let _ = fs::remove_file(&temporary);
        }
    }

    pub fn reconcile_on_startup(&mut self) {
        let mut changed = false;
        for index in 0..self.jobs.len() {
            let mut job = self.jobs.get_at(index).clone();
            if job.status != ToolStatus::Running {
                continue;
            }
            let job_id = job.job_id.clone();
            let mut failed: Option<String> = None;
            'work: {
                let Some(tool) = self.tools.get_mut(&job.tool_name) else {
                    job.status = ToolStatus::Error;
                    job.progress_msg = "Interrupted: wifit3 closed before the job started".into();
                    changed = true;
                    break 'work;
                };
                if !tool.capabilities().contains(ToolCapability::ADOPTABLE) {
                    job.status = ToolStatus::Stopped;
                    job.progress_msg = "Stopped when wifit3 closed.".into();
                    changed = true;
                    break 'work;
                }
                let has_state =
                    job.log_path.is_some() || job.api_id.is_some() || !job.tool_state.is_empty();
                if !has_state {
                    job.status = ToolStatus::Error;
                    job.progress_msg = "Interrupted: wifit3 closed before the job started".into();
                    changed = true;
                    break 'work;
                }
                let detail_and_status = (job.detail.clone(), job.status);
                let res = match tool.poll_status(&mut job, false) {
                    Ok(res) => res,
                    Err(error) => {
                        failed = Some(error);
                        break 'work;
                    }
                };
                if res.status == ToolStatus::Running {
                    tracing::info!("Adopted still-running {} job {}", job.tool_name, job_id);
                } else {
                    tracing::info!(
                        "Reconciled {} job {}: {}",
                        job.tool_name,
                        job_id,
                        res.status.as_str()
                    );
                }
                let value_changed = res
                    .value
                    .as_deref()
                    .is_some_and(|value| !value.is_empty() && value != job.progress_msg);
                if res.status != job.status || value_changed {
                    job.status = res.status;
                    if res.status == ToolStatus::Running {
                        if let Some(value) = res.value.as_deref().filter(|v| !v.is_empty()) {
                            job.progress_msg = value.to_string();
                        }
                    } else {
                        job.progress_msg = res
                            .value
                            .as_deref()
                            .filter(|v| !v.is_empty())
                            .map(str::to_string)
                            .unwrap_or_else(|| {
                                "Process ended while wifit3 was closed.".to_string()
                            });
                    }
                    copy_progress(&mut job, &res);
                    if !res.keys.is_empty() {
                        let cap = job_capture_direct(&*self.vault, &job);
                        persist_cracked_key(&mut *self.vault, &mut job, &res, cap.as_ref());
                    }
                    changed = true;
                }
                set_actions(&mut job, res.actions);
                notify_moved_on_direct(&mut *self.vault, &job, detail_and_status);
            }
            if let Some(error) = failed {
                tracing::error!("Failed to reconcile job {job_id}: {error}");
                job.status = ToolStatus::Error;
                job.progress_msg = format!("Reconcile failed: {error}");
                changed = true;
            }
            self.jobs.set_at(index, job);
        }
        if changed {
            self.save();
        }
    }

    pub fn submit_job(
        &mut self,
        tool_name: &str,
        capture: &PersistedCapture,
        config: BTreeMap<String, JobValue>,
        hashlines: &[String],
        auto_crack: bool,
    ) -> Result<String, String> {
        let label = self
            .tools
            .get(tool_name)
            .map(|tool| tool.label().to_string())
            .ok_or_else(|| format!("Unknown tool: {tool_name}"))?;
        let suffix = capture
            .ssid
            .as_deref()
            .filter(|ssid| !ssid.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                Path::new(&capture.path)
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
                    .unwrap_or_default()
            });
        let display_name = format!("{label} ({suffix})");
        let job_id = self.new_job_id(tool_name, capture);
        let hashlines_path = job_file(Path::new(&self.config.captures_dir), &job_id, ".hc22000");
        if !hashlines.is_empty() {
            if let Some(parent) = hashlines_path.parent() {
                fs::create_dir_all(parent).map_err(|error| error.to_string())?;
            }
            let mut text = String::new();
            for line in hashlines {
                text.push_str(line);
                text.push('\n');
            }
            fs::write(&hashlines_path, text.as_bytes()).map_err(|error| error.to_string())?;
        }
        let mut job = JobRecord::new(
            job_id.clone(),
            tool_name,
            capture.path.clone(),
            hashlines_path.to_string_lossy().into_owned(),
            ToolStatus::Queued,
            "Waiting in queue...",
        );
        job.display_name = display_name;
        job.config = config;
        job.auto_crack = auto_crack;
        tracing::info!("Submitted job {job_id}");
        self.jobs.insert(job_id.clone(), job);
        self.save();
        Ok(job_id)
    }

    fn new_job_id(&self, tool_name: &str, capture: &PersistedCapture) -> String {
        let stem = Path::new(&capture.path)
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default();
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let base = format!("{tool_name}_{stem}_{epoch}");
        let mut job_id = base.clone();
        let mut number = 1;
        while self.jobs.contains_key(&job_id) {
            number += 1;
            job_id = format!("{base}_{number}");
        }
        job_id
    }

    pub fn poll_jobs(&mut self) {
        // Auto-crack requests first: a job submitted this tick launches this tick.
        self.drain_auto_crack();
        let mut changed = false;
        let mut capture_cache: Option<BTreeMap<String, PersistedCapture>> = None;
        let mut running_by_tool: HashMap<String, usize> = HashMap::new();
        for (_, job) in self.jobs.iter() {
            if job.status == ToolStatus::Running {
                *running_by_tool.entry(job.tool_name.clone()).or_insert(0) += 1;
            }
        }
        let count = self.jobs.len();
        for index in 0..count {
            let mut job = self.jobs.get_at(index).clone();
            'job: {
                set_actions(&mut job, JobAction::NONE);
                let Some(tool) = self.tools.get_mut(&job.tool_name) else {
                    tracing::warn!(
                        "Unable to find tool for job ID {}: '{}' not found",
                        job.job_id,
                        job.tool_name
                    );
                    break 'job;
                };
                if job.status == ToolStatus::Queued {
                    let running: usize = running_by_tool.get(&job.tool_name).copied().unwrap_or(0);
                    if tool.capabilities().contains(ToolCapability::SINGLETON) && running >= 1 {
                        tracing::warn!(
                            "{} is already running; job ID {} remains queued",
                            job.tool_name,
                            job.job_id
                        );
                        break 'job;
                    }
                    let cap = job_capture_with(&*self.vault, &mut capture_cache, &job);
                    let Some(cap) = cap else {
                        tracing::error!(
                            "No capture or hashlines for job ID {}: {}",
                            job.job_id,
                            job.hashlines_path
                        );
                        job.status = ToolStatus::Error;
                        job.progress_msg = "Capture file deleted or missing.".into();
                        changed = true;
                        break 'job;
                    };
                    match tool.launch(&mut job, &cap) {
                        Ok(()) => {
                            job.status = ToolStatus::Running;
                            job.progress_msg = "Starting...".into();
                            set_actions(&mut job, JobAction::STOP);
                            changed = true;
                            *running_by_tool.entry(job.tool_name.clone()).or_insert(0) += 1;
                        }
                        Err(error) => {
                            tracing::error!(
                                "Failed to launch '{}' for job ID {}: {error}",
                                job.tool_name,
                                job.job_id
                            );
                            job.status = ToolStatus::Error;
                            job.progress_msg = format!("Failed to launch: {error}");
                            changed = true;
                        }
                    }
                } else if job.status == ToolStatus::Running {
                    let tracked = job.to_record();
                    let detail_and_status = (job.detail.clone(), job.status);
                    let mut res = match tool.poll_status(&mut job, false) {
                        Ok(res) => res,
                        Err(error) => {
                            tracing::error!(
                                "Error while polling status for job ID {}: {error}",
                                job.job_id
                            );
                            job.status = ToolStatus::Error;
                            job.progress_msg = format!("Error polling status: {error}");
                            changed = true;
                            break 'job;
                        }
                    };
                    if !res.keys.is_empty() {
                        let cap = job_capture_with(&*self.vault, &mut capture_cache, &job);
                        persist_cracked_key(&mut *self.vault, &mut job, &res, cap.as_ref());
                    }
                    if key_status_with(&mut *self.vault, &job, &mut capture_cache)
                        == Some(PasswordStatus::Current)
                    {
                        if res.status == ToolStatus::Running {
                            tool.apply(JobAction::STOP, &mut job);
                        } else if res.status == ToolStatus::Stopped {
                            let key_text = job.key.clone().unwrap_or_else(|| "None".to_string());
                            res.status = ToolStatus::Success;
                            res.value = Some(format!("Cracked! Key: {key_text}"));
                            res.percent = Some(100.0);
                        }
                    }
                    let differs = res.status != job.status
                        || res.value.as_deref() != Some(job.progress_msg.as_str());
                    if differs {
                        tracing::info!("Changed status for job ID {}: {res}", job.job_id);
                        job.status = res.status;
                        if let Some(value) = &res.value {
                            job.progress_msg = value.clone();
                        }
                        copy_progress(&mut job, &res);
                        changed = true;
                    } else if job.to_record() != tracked {
                        changed = true;
                    }
                    set_actions(&mut job, res.actions);
                    notify_moved_on_cached(
                        &mut *self.vault,
                        &job,
                        detail_and_status,
                        &mut capture_cache,
                    );
                }
            }
            self.jobs.set_at(index, job);
        }
        if changed {
            self.save();
        }
    }

    pub fn job_bssid(&mut self, job: &JobRecord) -> Option<String> {
        let mut cache = None;
        job_capture_with(&*self.vault, &mut cache, job).map(|cap| cap.bssid.to_string())
    }

    pub fn key_status(&mut self, job: &JobRecord) -> Option<PasswordStatus> {
        let mut cache = None;
        key_status_with(&mut *self.vault, job, &mut cache)
    }

    fn run_action(&mut self, job_id: &str, action: JobAction) -> bool {
        let Some(job) = self.jobs.get_mut(job_id) else {
            return false;
        };
        if !job.actions.contains(action) {
            return false;
        }
        let tool_name = job.tool_name.clone();
        let Some(tool) = self.tools.get_mut(&tool_name) else {
            return false;
        };
        if !tool.apply(action, job) {
            return false;
        }
        self.save();
        true
    }

    pub fn stop_job(&mut self, job_id: &str) -> bool {
        self.run_action(job_id, JobAction::STOP)
    }

    pub fn skip_wordlist(&mut self, job_id: &str) -> bool {
        self.run_action(job_id, JobAction::SKIP)
    }

    pub fn pause_job(&mut self, job_id: &str) -> bool {
        self.run_action(job_id, JobAction::PAUSE)
    }

    pub fn resume_job(&mut self, job_id: &str) -> bool {
        self.run_action(job_id, JobAction::RESUME)
    }

    pub fn clear_job(&mut self, job_id: &str) {
        if self.jobs.remove(job_id).is_none() {
            return;
        }
        let directory = jobs_dir(Path::new(&self.config.captures_dir));
        if directory.is_dir() {
            if let Ok(entries) = fs::read_dir(&directory) {
                let prefix = format!("{job_id}.");
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if !name.to_string_lossy().starts_with(&prefix) {
                        continue;
                    }
                    let path = entry.path();
                    if let Err(error) = fs::remove_file(&path) {
                        if error.kind() != std::io::ErrorKind::NotFound {
                            tracing::warn!("Could not remove {}: {error}", path.display());
                        }
                    }
                }
            }
        }
        self.save();
    }

    pub fn kill_all_running(&mut self) {
        let mut killed = false;
        let count = self.jobs.len();
        for index in 0..count {
            let mut job = self.jobs.get_at(index).clone();
            if job.status != ToolStatus::Running {
                continue;
            }
            let Some(tool) = self.tools.get_mut(&job.tool_name) else {
                continue;
            };
            let capabilities = tool.capabilities();
            if capabilities.contains(ToolCapability::ADOPTABLE)
                || !capabilities.contains(ToolCapability::KILLABLE)
            {
                continue;
            }
            if tool.apply(JobAction::STOP, &mut job) {
                killed = true;
            }
            self.jobs.set_at(index, job);
        }
        if killed {
            self.save();
        }
    }

    pub fn get_active_jobs(&self) -> Vec<JobRecord> {
        self.jobs.entries.iter().rev().map(|(_, job)| job.clone()).collect()
    }
}

fn set_actions(job: &mut JobRecord, offered: JobAction) {
    let clearable =
        if job.status == ToolStatus::Running { JobAction::NONE } else { JobAction::CLEAR };
    job.actions = offered | clearable;
}

fn copy_progress(job: &mut JobRecord, res: &ToolResult) {
    job.percent = res.percent;
    job.detail = res.detail.clone();
}

fn json_to_job_value(value: &Value) -> JobValue {
    match value {
        Value::Null => JobValue::Null,
        Value::Bool(value) => JobValue::Bool(*value),
        Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                JobValue::Int(value)
            } else if let Some(value) = number.as_f64() {
                JobValue::Float(value)
            } else {
                JobValue::Null
            }
        }
        Value::String(value) => JobValue::String(value.clone()),
        Value::Array(items) => JobValue::Array(items.iter().map(json_to_job_value).collect()),
        Value::Object(map) => JobValue::Object(
            map.iter().map(|(key, value)| (key.clone(), json_to_job_value(value))).collect(),
        ),
    }
}

fn job_value_to_json(value: &JobValue) -> Value {
    match value {
        JobValue::Null => Value::Null,
        JobValue::Bool(value) => Value::Bool(*value),
        JobValue::Int(value) => Value::from(*value),
        JobValue::Float(value) => {
            serde_json::Number::from_f64(*value).map(Value::Number).unwrap_or(Value::Null)
        }
        JobValue::String(value) => Value::String(value.clone()),
        JobValue::Array(items) => Value::Array(items.iter().map(job_value_to_json).collect()),
        JobValue::Object(map) => Value::Object(
            map.iter().map(|(key, value)| (key.clone(), job_value_to_json(value))).collect(),
        ),
    }
}

fn record_to_json(job: &JobRecord) -> Value {
    let record = job.to_record();
    let map = record.iter().map(|(key, value)| (key.clone(), job_value_to_json(value))).collect();
    Value::Object(map)
}

fn capture_for_path(
    vault: &dyn VaultAccess,
    cache: &mut Option<BTreeMap<String, PersistedCapture>>,
    path: &str,
) -> Option<PersistedCapture> {
    if cache.is_none() {
        let mut map = BTreeMap::new();
        for capture in vault.all_captures() {
            map.insert(capture.path.clone(), capture);
        }
        *cache = Some(map);
    }
    cache.as_ref().and_then(|map| map.get(path)).cloned()
}

fn synthetic_capture(job: &JobRecord) -> Option<PersistedCapture> {
    let lines = read_hc22000(Path::new(&job.hashlines_path));
    let (_, line) = lines.first()?;
    let bssid = Bssid::parse(&line.bssid()).ok()?;
    Some(PersistedCapture {
        capture_type: if line.is_pmkid() { CaptureType::Pmkid } else { CaptureType::Hs },
        timestamp: Timestamp::new(0),
        path: job.hashlines_path.clone(),
        bssid,
        value: None,
        ssid: Some(line.ssid()),
        pin: None,
        ssid_bytes: None,
    })
}

fn job_capture_with(
    vault: &dyn VaultAccess,
    cache: &mut Option<BTreeMap<String, PersistedCapture>>,
    job: &JobRecord,
) -> Option<PersistedCapture> {
    if let Some(capture) = capture_for_path(vault, cache, &job.capture_path) {
        return Some(capture);
    }
    synthetic_capture(job)
}

fn job_capture_direct(vault: &dyn VaultAccess, job: &JobRecord) -> Option<PersistedCapture> {
    let found = vault.all_captures().into_iter().find(|capture| capture.path == job.capture_path);
    found.or_else(|| synthetic_capture(job))
}

fn cracked_ssids(hashlines_path: &str, key: &str, cap: &PersistedCapture) -> Vec<Option<String>> {
    let lines = read_hc22000(Path::new(hashlines_path));
    let mut cracked: Vec<String> = Vec::new();
    for (_, line) in &lines {
        if psk_matches(key, line) {
            let ssid = line.ssid();
            if !cracked.contains(&ssid) {
                cracked.push(ssid);
            }
        }
    }
    if !cracked.is_empty() {
        return cracked.into_iter().map(Some).collect();
    }
    match lines.iter().map(|(_, line)| line.ssid()).find(|ssid| !ssid.is_empty()) {
        Some(ssid) => vec![Some(ssid)],
        None => vec![cap.ssid.clone()],
    }
}

fn persist_cracked_key(
    vault: &mut dyn VaultAccess,
    job: &mut JobRecord,
    res: &ToolResult,
    cap: Option<&PersistedCapture>,
) {
    if res.keys.is_empty() {
        return;
    }
    let Some(cap) = cap else {
        tracing::warn!("Recovered key for job {} not saved: no capture or hashlines", job.job_id);
        return;
    };
    let bssid = cap.bssid.to_string();
    let held: Vec<String> =
        vault.ap_state(&bssid).keys.iter().map(|key| key.value.clone()).collect();
    let mut save_failed = false;
    for key in res.keys.iter().filter(|key| !held.contains(key)) {
        for ssid in cracked_ssids(&job.hashlines_path, key, cap) {
            if vault.save_wpa_psk(ssid.as_deref(), &bssid, key, false, None).is_err() {
                tracing::error!("Failed to save the recovered key for {}", job.capture_path);
                save_failed = true;
                break;
            }
            match vault.propagate_verified_psk(&bssid, ssid.as_deref(), key) {
                Ok(matched) => {
                    if !matched.is_empty() {
                        tracing::info!(
                            "Recovered key also verified for {} related APs: {}",
                            matched.len(),
                            matched.join(", ")
                        );
                    }
                }
                Err(_) => {
                    tracing::error!("Failed to pass a recovered key on to related APs");
                }
            }
        }
        if save_failed {
            break;
        }
    }
    let status_key = vault.ap_state(&bssid).status_key;
    if let Some(status_key) = status_key {
        if res.keys.contains(&status_key.value) {
            job.key = Some(status_key.value);
            return;
        }
    }
    job.key = res.keys.last().cloned();
}

fn key_status_with(
    vault: &mut dyn VaultAccess,
    job: &JobRecord,
    cache: &mut Option<BTreeMap<String, PersistedCapture>>,
) -> Option<PasswordStatus> {
    let bssid = job_capture_with(&*vault, cache, job).map(|cap| cap.bssid.to_string())?;
    let key = job.key.clone()?;
    let state = vault.ap_state(&bssid);
    state.key_statuses.get(&(CaptureType::WpaPsk, key)).copied()
}

fn notify_moved_on_cached(
    vault: &mut dyn VaultAccess,
    job: &JobRecord,
    detail_and_status: (String, ToolStatus),
    cache: &mut Option<BTreeMap<String, PersistedCapture>>,
) {
    if (job.detail.clone(), job.status) == detail_and_status {
        return;
    }
    if let Some(capture) = job_capture_with(&*vault, cache, job) {
        let bssid = capture.bssid.to_string();
        vault.notify_changed(Some(&bssid));
    }
}

fn notify_moved_on_direct(
    vault: &mut dyn VaultAccess,
    job: &JobRecord,
    detail_and_status: (String, ToolStatus),
) {
    if (job.detail.clone(), job.status) == detail_and_status {
        return;
    }
    if let Some(capture) = job_capture_direct(&*vault, job) {
        let bssid = capture.bssid.to_string();
        vault.notify_changed(Some(&bssid));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, HashMap, VecDeque};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use wifit3_protocol::wpa::derive_pmk;
    use wifit3_protocol::wpa_psk::pmkid;
    use wifit3_storage::ap_state::Key;
    use wifit3_storage::{ApState, PasswordStatus, SaveResult};
    use wifit3_types::error::Wifit3Error;
    use wifit3_types::newtypes::{Bssid, Timestamp};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir()
            .join(format!("wifit3-vault-mgr-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config_for(dir: &Path) -> Config {
        let mut config = Config::default();
        config.captures_dir = dir.to_string_lossy().into_owned();
        config
    }

    fn cap(path: &str, bssid: &str, ssid: Option<&str>) -> PersistedCapture {
        PersistedCapture {
            capture_type: CaptureType::Hs,
            timestamp: Timestamp::new(0),
            path: path.to_string(),
            bssid: Bssid::parse(bssid).unwrap(),
            value: None,
            ssid: ssid.map(str::to_string),
            pin: None,
            ssid_bytes: None,
        }
    }

    fn empty_ap_state(bssid: &str) -> ApState {
        ApState {
            bssid: bssid.to_string(),
            ssids: Vec::new(),
            ssid_bytes: None,
            hashlines: Vec::new(),
            keys: Vec::new(),
            status: PasswordStatus::NotCracked,
            status_key: None,
            key_statuses: BTreeMap::new(),
            hashline_capture: None,
            uncracked: Vec::new(),
            exhausted_wordlists: BTreeMap::new(),
            handshake_and_pmkid_files: Vec::new(),
            sae_commits: Vec::new(),
            uncracked_sae_commits: Vec::new(),
        }
    }

    #[derive(Clone)]
    struct MockVault {
        inner: Arc<Mutex<MockInner>>,
    }

    struct MockInner {
        captures: Vec<PersistedCapture>,
        all_captures_calls: usize,
        saves: Vec<(Option<String>, String, String, bool)>,
        propagations: Vec<(String, Option<String>, String)>,
        propagate_error: Option<String>,
        states: HashMap<String, ApState>,
        notifies: Vec<Option<String>>,
    }

    impl MockVault {
        fn new(captures: Vec<PersistedCapture>) -> Self {
            Self {
                inner: Arc::new(Mutex::new(MockInner {
                    captures,
                    all_captures_calls: 0,
                    saves: Vec::new(),
                    propagations: Vec::new(),
                    propagate_error: None,
                    states: HashMap::new(),
                    notifies: Vec::new(),
                })),
            }
        }
        fn lock(&self) -> std::sync::MutexGuard<'_, MockInner> {
            self.inner.lock().unwrap()
        }
    }

    impl VaultAccess for MockVault {
        fn all_captures(&self) -> Vec<PersistedCapture> {
            let mut inner = self.lock();
            inner.all_captures_calls += 1;
            inner.captures.clone()
        }
        fn ap_state(&mut self, bssid: &str) -> ApState {
            self.lock().states.get(bssid).cloned().unwrap_or_else(|| empty_ap_state(bssid))
        }
        fn save_wpa_psk(
            &mut self,
            ssid: Option<&str>,
            bssid: &str,
            psk: &str,
            manual: bool,
            _ssid_bytes: Option<&[u8]>,
        ) -> wifit3_types::Result<Option<SaveResult>> {
            self.lock().saves.push((
                ssid.map(str::to_string),
                bssid.to_string(),
                psk.to_string(),
                manual,
            ));
            Ok(None)
        }
        fn propagate_verified_psk(
            &mut self,
            source_bssid: &str,
            source_ssid: Option<&str>,
            psk: &str,
        ) -> wifit3_types::Result<Vec<String>> {
            let mut inner = self.lock();
            inner.propagations.push((
                source_bssid.to_string(),
                source_ssid.map(str::to_string),
                psk.to_string(),
            ));
            match inner.propagate_error.clone() {
                Some(message) => Err(Wifit3Error::Message(message)),
                None => Ok(Vec::new()),
            }
        }
        fn notify_changed(&mut self, bssid: Option<&str>) {
            self.lock().notifies.push(bssid.map(str::to_string));
        }
    }

    #[derive(Clone)]
    struct DummyTool {
        name: String,
        capabilities: ToolCapability,
        state: Arc<Mutex<DummyState>>,
    }

    struct DummyState {
        applied: Vec<(JobAction, Option<u32>)>,
        poll: ToolResult,
        poll_error: Option<String>,
        poll_sequence: VecDeque<ToolResult>,
        poll_calls: usize,
        move_on: bool,
        auto_crack_config: Option<BTreeMap<String, JobValue>>,
        can_crack: bool,
    }

    impl DummyTool {
        fn new(name: &str, capabilities: ToolCapability) -> (Self, Arc<Mutex<DummyState>>) {
            let state = Arc::new(Mutex::new(DummyState {
                applied: Vec::new(),
                poll: ToolResult {
                    status: ToolStatus::Running,
                    value: Some("Running...".to_string()),
                    percent: None,
                    detail: String::new(),
                    keys: Vec::new(),
                    actions: JobAction::NONE,
                },
                poll_error: None,
                poll_sequence: VecDeque::new(),
                poll_calls: 0,
                move_on: false,
                auto_crack_config: None,
                can_crack: true,
            }));
            (Self { name: name.to_string(), capabilities, state: state.clone() }, state)
        }
    }

    fn title(name: &str) -> String {
        let mut chars = name.chars();
        match chars.next() {
            Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
            None => String::new(),
        }
    }

    const NO_CAPTURE_TYPES: [CaptureType; 0] = [];

    impl VaultTool for DummyTool {
        fn name(&self) -> &str {
            &self.name
        }
        fn label(&self) -> &str {
            // The baseline uses `name.title()`; names here are single words.
            Box::leak(title(&self.name).into_boxed_str())
        }
        fn capabilities(&self) -> ToolCapability {
            self.capabilities
        }
        fn capture_types(&self) -> &[CaptureType] {
            &NO_CAPTURE_TYPES
        }
        fn can_crack(&self, _lines: &[wifit3_crypto::hc22000_format::Hc22000Line]) -> bool {
            self.state.lock().unwrap().can_crack
        }
        fn auto_crack_config(&self) -> Option<BTreeMap<String, JobValue>> {
            self.state.lock().unwrap().auto_crack_config.clone()
        }
        fn launch(
            &mut self,
            job: &mut JobRecord,
            _capture: &PersistedCapture,
        ) -> Result<(), String> {
            job.pid = Some(1234);
            job.log_path = Some("dummy.log".to_string());
            Ok(())
        }
        fn poll_status(
            &mut self,
            job: &mut JobRecord,
            _assume_dead: bool,
        ) -> Result<ToolResult, String> {
            let mut state = self.state.lock().unwrap();
            state.poll_calls += 1;
            if let Some(error) = state.poll_error.clone() {
                return Err(error);
            }
            if state.move_on {
                job.pid = Some(5678);
                job.tool_state.insert("index".to_string(), JobValue::Int(1));
            }
            if let Some(result) = state.poll_sequence.pop_front() {
                return Ok(result);
            }
            Ok(state.poll.clone())
        }
        fn apply(&mut self, action: JobAction, job: &mut JobRecord) -> bool {
            self.state.lock().unwrap().applied.push((action, job.pid));
            true
        }
    }

    fn pmkid_line(psk: &str, ssid: &str) -> String {
        let ap: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sta: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let pmkid_value = pmkid(&derive_pmk(psk, ssid.as_bytes()), &ap, &sta);
        let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        format!(
            "WPA*01*{}*{}*{}*{}***",
            hex(&pmkid_value),
            hex(&ap),
            hex(&sta),
            hex(ssid.as_bytes()),
        )
    }

    fn running_job(manager: &mut JobManager, actions: JobAction) -> String {
        let cap = cap("test.pcap", "00:11:22:33:44:55", None);
        let job_id = manager.submit_job("dummy", &cap, BTreeMap::new(), &[], false).unwrap();
        let job = manager.job(&job_id).unwrap();
        let mut job = job.clone();
        job.status = ToolStatus::Running;
        job.pid = Some(1234);
        job.actions = actions;
        manager.jobs.insert(job_id.clone(), job);
        job_id
    }

    fn result(status: ToolStatus, value: &str, keys: &[&str]) -> ToolResult {
        ToolResult {
            status,
            value: Some(value.to_string()),
            percent: None,
            detail: String::new(),
            keys: keys.iter().map(|key| key.to_string()).collect(),
            actions: JobAction::NONE,
        }
    }

    #[test]
    fn queued_jobs_share_one_capture_lookup_per_poll() {
        let dir = temp_dir("lookup");
        let captures: Vec<PersistedCapture> = (0..3)
            .map(|index| {
                cap(&format!("capture-{index}.pcap"), &format!("00:11:22:33:44:{index:02x}"), None)
            })
            .collect();
        let vault = MockVault::new(captures.clone());
        let mut manager = JobManager::new(vault.clone(), config_for(&dir));
        manager.register_tool(Box::new(DummyTool::new("dummy", ToolCapability::NONE).0));
        for capture in &captures {
            manager.submit_job("dummy", capture, BTreeMap::new(), &[], false).unwrap();
        }
        vault.lock().all_captures_calls = 0;

        manager.poll_jobs();

        assert_eq!(vault.lock().all_captures_calls, 1);
        assert!(manager.jobs.iter().all(|(_, job)| job.status == ToolStatus::Running));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn job_lifecycle() {
        let dir = temp_dir("lifecycle");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let vault = MockVault::new(vec![cap("test.pcap", "00:11:22:33:44:55", None)]);
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        let mut config = BTreeMap::new();
        config.insert("some".to_string(), JobValue::String("config".to_string()));
        let job_id = manager
            .submit_job("dummy", &cap("test.pcap", "00:11:22:33:44:55", None), config, &[], false)
            .unwrap();
        assert!(manager.job(&job_id).is_some());
        assert_eq!(manager.job(&job_id).unwrap().status, ToolStatus::Queued);
        assert_eq!(manager.job(&job_id).unwrap().display_name, "Dummy (test)");

        manager.poll_jobs();
        assert_eq!(manager.job(&job_id).unwrap().status, ToolStatus::Running);
        assert_eq!(manager.job(&job_id).unwrap().pid, Some(1234));

        {
            let mut guard = state.lock().unwrap();
            guard.poll = result(ToolStatus::Success, "Cracked! Key: 1234", &["1234"]);
            guard.poll.percent = Some(100.0);
        }
        manager.poll_jobs();
        let job = manager.job(&job_id).unwrap();
        assert_eq!(job.status, ToolStatus::Success);
        assert_eq!(job.progress_msg, "Cracked! Key: 1234");
        assert_eq!(job.percent, Some(100.0));
        assert_eq!(job.key.as_deref(), Some("1234"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_job_hands_the_stop_to_the_tool() {
        let dir = temp_dir("stop");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let vault = MockVault::new(vec![]);
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        let job_id = running_job(&mut manager, JobAction::STOP);

        assert!(manager.stop_job(&job_id));
        assert_eq!(state.lock().unwrap().applied, vec![(JobAction::STOP, Some(1234))]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn skip_wordlist_hands_the_skip_to_the_tool() {
        let dir = temp_dir("skip");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let job_id = running_job(&mut manager, JobAction::STOP | JobAction::SKIP);

        assert!(manager.skip_wordlist(&job_id));
        assert_eq!(state.lock().unwrap().applied, vec![(JobAction::SKIP, Some(1234))]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_action_the_job_does_not_offer_is_refused() {
        let dir = temp_dir("refused");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let job_id = running_job(&mut manager, JobAction::STOP);

        assert!(!manager.skip_wordlist(&job_id));
        assert!(state.lock().unwrap().applied.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn actions_of_a_queued_job_are_clear_only() {
        let dir = temp_dir("queued-actions");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        manager.register_tool(Box::new(tool));
        manager
            .submit_job(
                "dummy",
                &cap("test.pcap", "00:11:22:33:44:55", None),
                BTreeMap::new(),
                &[],
                false,
            )
            .unwrap();

        let job_id = manager.jobs.iter().next().unwrap().0.clone();
        assert!(!manager.stop_job(&job_id));
        assert!(state.lock().unwrap().applied.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_offers_the_tools_actions_while_running_and_clear_once_finished() {
        let dir = temp_dir("poll-actions");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let vault = MockVault::new(vec![cap("test.pcap", "00:11:22:33:44:55", None)]);
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        manager
            .submit_job(
                "dummy",
                &cap("test.pcap", "00:11:22:33:44:55", None),
                BTreeMap::new(),
                &[],
                false,
            )
            .unwrap();

        {
            let mut state = state.lock().unwrap();
            state.poll_sequence.push_back(ToolResult {
                status: ToolStatus::Running,
                value: Some("Running (1%)".to_string()),
                percent: None,
                detail: String::new(),
                keys: Vec::new(),
                actions: JobAction::STOP | JobAction::SKIP,
            });
            state.poll_sequence.push_back(result(ToolStatus::Failure, "rockyou.txt", &[]));
        }
        manager.poll_jobs(); // launches
        manager.poll_jobs(); // polls
        let job = manager.jobs.iter().next().unwrap().1.clone();
        assert_eq!(job.actions, JobAction::STOP | JobAction::SKIP);
        manager.poll_jobs();
        let job = manager.jobs.iter().next().unwrap().1.clone();
        assert_eq!(job.status, ToolStatus::Failure);
        assert_eq!(job.actions, JobAction::CLEAR);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_persists_a_tool_that_moved_the_job_on_without_changing_status() {
        let dir = temp_dir("moved-on");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let vault = MockVault::new(vec![cap("test.pcap", "00:11:22:33:44:55", None)]);
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        let job_id = manager
            .submit_job(
                "dummy",
                &cap("test.pcap", "00:11:22:33:44:55", None),
                BTreeMap::new(),
                &[],
                false,
            )
            .unwrap();
        manager.poll_jobs();
        manager.job(&job_id).unwrap();
        {
            let job = manager.jobs.get_mut(&job_id).unwrap();
            job.progress_msg = "Running...".to_string();
        }
        state.lock().unwrap().move_on = true;
        manager.poll_jobs();

        assert_eq!(manager.job(&job_id).unwrap().pid, Some(5678));
        let saved = std::fs::read_to_string(manager.get_jobs_file()).unwrap();
        assert!(saved.contains("5678"), "{saved}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_notifies_the_ap_only_when_the_job_moves_to_another_wordlist_or_ends() {
        let dir = temp_dir("notify");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let cap_entry = cap("test.pcap", "00:11:22:33:44:55", None);
        let vault = MockVault::new(vec![cap_entry.clone()]);
        let mut manager = JobManager::new(vault.clone(), config_for(&dir));
        manager.register_tool(Box::new(tool));
        manager.submit_job("dummy", &cap_entry, BTreeMap::new(), &[], false).unwrap();
        manager.poll_jobs();
        {
            let mut state = state.lock().unwrap();
            for (value, detail) in [
                ("1%", "a.txt (1/2)"),
                ("2%", "a.txt (1/2)"),
                ("Starting...", "b.txt (2/2)"),
                ("2 wordlists", "b.txt (2/2)"),
            ] {
                state.poll_sequence.push_back(ToolResult {
                    status: if value == "2 wordlists" {
                        ToolStatus::Failure
                    } else {
                        ToolStatus::Running
                    },
                    value: Some(value.to_string()),
                    percent: None,
                    detail: detail.to_string(),
                    keys: Vec::new(),
                    actions: JobAction::NONE,
                });
            }
        }
        for _ in 0..4 {
            manager.poll_jobs();
        }

        assert_eq!(vault.lock().notifies, vec![Some("00:11:22:33:44:55".to_string()); 3]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crack_success_persists_key() {
        let dir = temp_dir("persist-key");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let cap_entry = cap("test.pcap", "00:11:22:33:44:55", Some("TestNet"));
        let vault = MockVault::new(vec![cap_entry.clone()]);
        let mut manager = JobManager::new(vault.clone(), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let job_id = manager.submit_job("dummy", &cap_entry, BTreeMap::new(), &[], false).unwrap();
        manager.poll_jobs();
        state.lock().unwrap().poll = result(ToolStatus::Success, "Cracked!", &["hunter2"]);
        manager.poll_jobs();

        assert_eq!(manager.job(&job_id).unwrap().status, ToolStatus::Success);
        assert_eq!(
            vault.lock().saves,
            vec![(
                Some("TestNet".to_string()),
                "00:11:22:33:44:55".to_string(),
                "hunter2".to_string(),
                false
            )]
        );
        assert_eq!(
            vault.lock().propagations,
            vec![(
                "00:11:22:33:44:55".to_string(),
                Some("TestNet".to_string()),
                "hunter2".to_string()
            )]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_propagation_to_related_aps_is_logged_and_the_job_still_succeeds() {
        let dir = temp_dir("propagate-failed");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let cap_entry = cap("test.pcap", "00:11:22:33:44:55", Some("TestNet"));
        let vault = MockVault::new(vec![cap_entry.clone()]);
        vault.lock().propagate_error = Some("disk full".to_string());
        let mut manager = JobManager::new(vault.clone(), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let job_id = manager.submit_job("dummy", &cap_entry, BTreeMap::new(), &[], false).unwrap();
        manager.poll_jobs();
        state.lock().unwrap().poll = result(ToolStatus::Success, "Cracked!", &["hunter2"]);
        manager.poll_jobs();

        assert_eq!(manager.job(&job_id).unwrap().status, ToolStatus::Success);
        assert_eq!(vault.lock().propagations.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn crack_with(
        manager: &mut JobManager,
        state: &Arc<Mutex<DummyState>>,
        cap_entry: &PersistedCapture,
        hashlines: &[String],
        key: &str,
        status: ToolStatus,
    ) -> String {
        let job_id =
            manager.submit_job("dummy", cap_entry, BTreeMap::new(), hashlines, false).unwrap();
        manager.poll_jobs();
        state.lock().unwrap().poll = result(status, "Cracked!", &[key]);
        manager.poll_jobs();
        job_id
    }

    #[test]
    fn crack_success_saves_the_key_under_the_ssid_of_the_line_it_cracks() {
        let dir = temp_dir("ssid-of-line");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let cap_entry = PersistedCapture {
            capture_type: CaptureType::Pmkid,
            ..cap("Cafe_WiFi_00-11-22-33-44-55.hc22000", "00:11:22:33:44:55", Some("Cafe_WiFi"))
        };
        let vault = MockVault::new(vec![cap_entry.clone()]);
        let mut manager = JobManager::new(vault.clone(), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let hashlines =
            vec![pmkid_line("newpass1", "Cafe WiFi"), pmkid_line("oldpass1", "Old Cafe")];

        let job_id = crack_with(
            &mut manager,
            &state,
            &cap_entry,
            &hashlines,
            "oldpass1",
            ToolStatus::Success,
        );

        assert_eq!(manager.job(&job_id).unwrap().status, ToolStatus::Success);
        assert_eq!(
            vault.lock().saves,
            vec![(
                Some("Old Cafe".to_string()),
                "00:11:22:33:44:55".to_string(),
                "oldpass1".to_string(),
                false
            )]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_that_cracks_lines_of_two_ssids_is_saved_under_both() {
        let dir = temp_dir("two-ssids");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let cap_entry = PersistedCapture {
            capture_type: CaptureType::Pmkid,
            ..cap("Cafe_WiFi_00-11-22-33-44-55.hc22000", "00:11:22:33:44:55", Some("Cafe_WiFi"))
        };
        let vault = MockVault::new(vec![cap_entry.clone()]);
        let mut manager = JobManager::new(vault.clone(), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let hashlines =
            vec![pmkid_line("samepass", "Cafe WiFi"), pmkid_line("samepass", "Old Cafe")];

        crack_with(&mut manager, &state, &cap_entry, &hashlines, "samepass", ToolStatus::Success);

        assert_eq!(
            vault.lock().saves,
            vec![
                (
                    Some("Cafe WiFi".to_string()),
                    "00:11:22:33:44:55".to_string(),
                    "samepass".to_string(),
                    false
                ),
                (
                    Some("Old Cafe".to_string()),
                    "00:11:22:33:44:55".to_string(),
                    "samepass".to_string(),
                    false
                ),
            ]
        );
        assert_eq!(
            vault.lock().propagations,
            vec![
                (
                    "00:11:22:33:44:55".to_string(),
                    Some("Cafe WiFi".to_string()),
                    "samepass".to_string()
                ),
                (
                    "00:11:22:33:44:55".to_string(),
                    Some("Old Cafe".to_string()),
                    "samepass".to_string()
                ),
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_no_line_verifies_is_saved_under_the_first_lines_ssid_not_the_filename_one() {
        let dir = temp_dir("no-line-verifies");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let cap_entry = PersistedCapture {
            capture_type: CaptureType::Pmkid,
            ..cap("Cafe_WiFi_00-11-22-33-44-55.hc22000", "00:11:22:33:44:55", Some("Cafe_WiFi"))
        };
        let vault = MockVault::new(vec![cap_entry.clone()]);
        let mut manager = JobManager::new(vault.clone(), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let hashlines = vec![pmkid_line("newpass1", "Cafe WiFi")];

        crack_with(
            &mut manager,
            &state,
            &cap_entry,
            &hashlines,
            "not-the-psk",
            ToolStatus::Success,
        );

        assert_eq!(
            vault.lock().saves,
            vec![(
                Some("Cafe WiFi".to_string()),
                "00:11:22:33:44:55".to_string(),
                "not-the-psk".to_string(),
                false
            )]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ap_state_with(status: PasswordStatus, key: &str) -> ApState {
        let status_key = Key {
            key_type: CaptureType::WpaPsk,
            value: key.to_string(),
            captures: Vec::new(),
            hashline_ids: BTreeSet::new(),
            live_verifications: Vec::new(),
            manual_capture_names: BTreeSet::new(),
            sae_commit_ids: BTreeSet::new(),
        };
        let mut key_statuses = BTreeMap::new();
        key_statuses.insert((CaptureType::WpaPsk, key.to_string()), status);
        ApState {
            status,
            status_key: Some(status_key),
            key_statuses,
            ..empty_ap_state("00:11:22:33:44:55")
        }
    }

    #[test]
    fn a_running_job_whose_key_makes_the_ap_current_is_stopped() {
        let dir = temp_dir("current-stops");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let cap_entry = PersistedCapture {
            capture_type: CaptureType::Pmkid,
            ..cap("Cafe_WiFi_00-11-22-33-44-55.hc22000", "00:11:22:33:44:55", Some("Cafe_WiFi"))
        };
        let vault = MockVault::new(vec![cap_entry.clone()]);
        vault.lock().states.insert(
            "00:11:22:33:44:55".to_string(),
            ap_state_with(PasswordStatus::Current, "newpass1"),
        );
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        let hashlines = vec![pmkid_line("newpass1", "Cafe WiFi")];

        let job_id = crack_with(
            &mut manager,
            &state,
            &cap_entry,
            &hashlines,
            "newpass1",
            ToolStatus::Running,
        );

        assert_eq!(state.lock().unwrap().applied, vec![(JobAction::STOP, Some(1234))]);
        assert_eq!(manager.job(&job_id).unwrap().key.as_deref(), Some("newpass1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_running_job_whose_key_leaves_the_ap_not_verified_keeps_running() {
        let dir = temp_dir("not-verified");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let cap_entry = PersistedCapture {
            capture_type: CaptureType::Pmkid,
            ..cap("Cafe_WiFi_00-11-22-33-44-55.hc22000", "00:11:22:33:44:55", Some("Cafe_WiFi"))
        };
        let vault = MockVault::new(vec![cap_entry.clone()]);
        vault.lock().states.insert(
            "00:11:22:33:44:55".to_string(),
            ap_state_with(PasswordStatus::NotVerified, "newpass1"),
        );
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        let hashlines = vec![pmkid_line("newpass1", "Cafe WiFi")];

        let job_id = crack_with(
            &mut manager,
            &state,
            &cap_entry,
            &hashlines,
            "newpass1",
            ToolStatus::Running,
        );

        assert!(state.lock().unwrap().applied.is_empty());
        assert_eq!(manager.job(&job_id).unwrap().status, ToolStatus::Running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stopped_job_whose_key_makes_the_ap_current_is_a_success() {
        let dir = temp_dir("stopped-current");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let cap_entry = PersistedCapture {
            capture_type: CaptureType::Pmkid,
            ..cap("Cafe_WiFi_00-11-22-33-44-55.hc22000", "00:11:22:33:44:55", Some("Cafe_WiFi"))
        };
        let vault = MockVault::new(vec![cap_entry.clone()]);
        vault.lock().states.insert(
            "00:11:22:33:44:55".to_string(),
            ap_state_with(PasswordStatus::Current, "newpass1"),
        );
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        let hashlines = vec![pmkid_line("newpass1", "Cafe WiFi")];

        let job_id = crack_with(
            &mut manager,
            &state,
            &cap_entry,
            &hashlines,
            "newpass1",
            ToolStatus::Stopped,
        );

        let job = manager.job(&job_id).unwrap();
        assert_eq!(job.status, ToolStatus::Success);
        assert_eq!(job.progress_msg, "Cracked! Key: newpass1");
        assert_eq!(job.key.as_deref(), Some("newpass1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_job_whose_capture_is_gone_still_launches_and_saves_its_key_from_its_own_hashlines() {
        let dir = temp_dir("capture-gone");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let cap_entry = PersistedCapture {
            capture_type: CaptureType::Pmkid,
            ..cap("Cafe_WiFi_00-11-22-33-44-55.hc22000", "00:11:22:33:44:55", Some("Cafe_WiFi"))
        };
        let vault = MockVault::new(vec![]);
        let mut manager = JobManager::new(vault.clone(), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let hashlines = vec![pmkid_line("newpass1", "Cafe WiFi")];

        let job_id =
            manager.submit_job("dummy", &cap_entry, BTreeMap::new(), &hashlines, false).unwrap();
        manager.poll_jobs();
        assert_eq!(manager.job(&job_id).unwrap().status, ToolStatus::Running);
        state.lock().unwrap().poll = result(ToolStatus::Success, "Cracked!", &["newpass1"]);
        manager.poll_jobs();

        assert_eq!(
            vault.lock().saves,
            vec![(
                Some("Cafe WiFi".to_string()),
                "00:11:22:33:44:55".to_string(),
                "newpass1".to_string(),
                false
            )]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_job_with_neither_capture_nor_hashlines_errors() {
        let dir = temp_dir("nothing");
        let (tool, _) = DummyTool::new("dummy", ToolCapability::NONE);
        let cap_entry = cap("gone.hc22000", "00:11:22:33:44:55", None);
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let job_id = manager.submit_job("dummy", &cap_entry, BTreeMap::new(), &[], false).unwrap();

        manager.poll_jobs();

        assert_eq!(manager.job(&job_id).unwrap().status, ToolStatus::Error);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_resolves_dead_running_job() {
        let dir = temp_dir("reconcile-dead");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::ADOPTABLE);
        let vault = MockVault::new(vec![cap("test.pcap", "00:11:22:33:44:55", None)]);
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        let job_id = manager
            .submit_job(
                "dummy",
                &cap("test.pcap", "00:11:22:33:44:55", None),
                BTreeMap::new(),
                &[],
                false,
            )
            .unwrap();
        manager.poll_jobs();
        assert_eq!(manager.job(&job_id).unwrap().status, ToolStatus::Running);
        state.lock().unwrap().poll = result(ToolStatus::Error, "ended", &[]);

        manager.reconcile_on_startup();

        assert_eq!(manager.job(&job_id).unwrap().status, ToolStatus::Error);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_adopts_live_running_job() {
        let dir = temp_dir("reconcile-live");
        let (tool, _) = DummyTool::new("dummy", ToolCapability::ADOPTABLE);
        let vault = MockVault::new(vec![cap("test.pcap", "00:11:22:33:44:55", None)]);
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        let job_id = manager
            .submit_job(
                "dummy",
                &cap("test.pcap", "00:11:22:33:44:55", None),
                BTreeMap::new(),
                &[],
                false,
            )
            .unwrap();
        manager.poll_jobs();

        manager.reconcile_on_startup();

        assert_eq!(manager.job(&job_id).unwrap().status, ToolStatus::Running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_isolates_a_failing_job() {
        let dir = temp_dir("reconcile-failing");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::ADOPTABLE);
        let vault = MockVault::new(vec![cap("test.pcap", "00:11:22:33:44:55", None)]);
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        let job_id = manager
            .submit_job(
                "dummy",
                &cap("test.pcap", "00:11:22:33:44:55", None),
                BTreeMap::new(),
                &[],
                false,
            )
            .unwrap();
        manager.poll_jobs();
        state.lock().unwrap().poll_error = Some("boom".to_string());

        manager.reconcile_on_startup();

        let job = manager.job(&job_id).unwrap();
        assert_eq!(job.status, ToolStatus::Error);
        assert_eq!(job.progress_msg, "Reconcile failed: boom");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_stops_a_running_job_of_a_tool_that_cannot_be_adopted() {
        let dir = temp_dir("reconcile-nonadoptable");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let vault = MockVault::new(vec![cap("test.pcap", "00:11:22:33:44:55", None)]);
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        let job_id = manager
            .submit_job(
                "dummy",
                &cap("test.pcap", "00:11:22:33:44:55", None),
                BTreeMap::new(),
                &[],
                false,
            )
            .unwrap();
        manager.poll_jobs();

        manager.reconcile_on_startup();

        let job = manager.job(&job_id).unwrap();
        assert_eq!(job.status, ToolStatus::Stopped);
        assert_eq!(job.progress_msg, "Stopped when wifit3 closed.");
        assert_eq!(state.lock().unwrap().poll_calls, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_recovers_the_key_of_a_hashcat_job_from_an_older_jobs_json() {
        // Its hashcat was started on the capture, with the potfile beside it.
        let dir = temp_dir("reconcile-hashcat");
        let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
        let dead_pid = child.id();
        let _ = child.wait();

        let capture = dir.join("ASUS_00-11-22-33-44-55.hc22000");
        std::fs::write(&capture, format!("{}\n", pmkid_line("hunter22", "ASUS"))).unwrap();
        std::fs::write(dir.join("ASUS_00-11-22-33-44-55.potfile"), "hash*41535553:hunter22\n")
            .unwrap();
        let log = dir.join("ASUS_00-11-22-33-44-55.hashcat.log");
        std::fs::write(&log, "").unwrap();
        std::fs::write(
            dir.join("jobs.json"),
            format!(
                r#"{{"j1": {{"job_id": "j1", "tool_name": "hashcat", "capture_path": "{}", "status": "RUNNING", "progress_msg": "Running", "pid": {}, "log_path": "{}", "config": {{"hashcat_exe": "/usr/bin/hashcat"}}, "tool_state": {{"wordlists": ["a.txt"]}}}}}}"#,
                capture.to_string_lossy(),
                dead_pid,
                log.to_string_lossy(),
            ),
        )
        .unwrap();

        let cap = PersistedCapture {
            capture_type: CaptureType::Pmkid,
            timestamp: Timestamp::new(0),
            path: capture.to_string_lossy().into_owned(),
            bssid: Bssid::parse("00:11:22:33:44:55").unwrap(),
            value: None,
            ssid: Some("ASUS".to_string()),
            pin: None,
            ssid_bytes: None,
        };
        let vault = MockVault::new(vec![cap]);
        let mut manager = JobManager::new(vault.clone(), config_for(&dir));

        manager.reconcile_on_startup();

        assert_eq!(manager.job("j1").unwrap().status, ToolStatus::Success);
        assert_eq!(
            vault.lock().saves,
            vec![(
                Some("ASUS".to_string()),
                "00:11:22:33:44:55".to_string(),
                "hunter22".to_string(),
                false,
            )]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn singleton_tool_runs_one_at_a_time() {
        let dir = temp_dir("singleton");
        let (tool, _) = DummyTool::new("dummy", ToolCapability::SINGLETON);
        let captures = vec![
            cap("a.pcap", "00:11:22:33:44:55", None),
            cap("b.pcap", "00:11:22:33:44:66", None),
        ];
        let mut manager = JobManager::new(MockVault::new(captures.clone()), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let id1 = manager.submit_job("dummy", &captures[0], BTreeMap::new(), &[], false).unwrap();
        let id2 = manager.submit_job("dummy", &captures[1], BTreeMap::new(), &[], false).unwrap();
        manager.poll_jobs();

        assert_eq!(manager.job(&id1).unwrap().status, ToolStatus::Running);
        assert_eq!(manager.job(&id2).unwrap().status, ToolStatus::Queued);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_singleton_tool_allows_concurrent_jobs() {
        let dir = temp_dir("concurrent");
        let (tool, _) = DummyTool::new("dummy", ToolCapability::NONE);
        let captures = vec![
            cap("a.pcap", "00:11:22:33:44:55", None),
            cap("b.pcap", "00:11:22:33:44:66", None),
        ];
        let mut manager = JobManager::new(MockVault::new(captures.clone()), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let id1 = manager.submit_job("dummy", &captures[0], BTreeMap::new(), &[], false).unwrap();
        let id2 = manager.submit_job("dummy", &captures[1], BTreeMap::new(), &[], false).unwrap();
        manager.poll_jobs();

        assert_eq!(manager.job(&id1).unwrap().status, ToolStatus::Running);
        assert_eq!(manager.job(&id2).unwrap().status, ToolStatus::Running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kill_all_running_respects_killable() {
        let dir = temp_dir("killable");
        let (killable, killable_state) = DummyTool::new("killable", ToolCapability::KILLABLE);
        let (headless, headless_state) = DummyTool::new("headless", ToolCapability::NONE);
        let captures = vec![
            cap("k.pcap", "00:11:22:33:44:55", None),
            cap("h.pcap", "00:11:22:33:44:66", None),
        ];
        let mut manager = JobManager::new(MockVault::new(captures.clone()), config_for(&dir));
        manager.register_tool(Box::new(killable));
        manager.register_tool(Box::new(headless));
        manager.submit_job("killable", &captures[0], BTreeMap::new(), &[], false).unwrap();
        manager.submit_job("headless", &captures[1], BTreeMap::new(), &[], false).unwrap();
        manager.poll_jobs();

        manager.kill_all_running();

        assert_eq!(killable_state.lock().unwrap().applied, vec![(JobAction::STOP, Some(1234))]);
        assert!(headless_state.lock().unwrap().applied.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kill_all_running_leaves_adoptable_alive() {
        let dir = temp_dir("adoptable-alive");
        let (adoptable, adoptable_state) =
            DummyTool::new("adoptable", ToolCapability::KILLABLE | ToolCapability::ADOPTABLE);
        let cap_entry = cap("ad.pcap", "00:11:22:33:44:77", None);
        let mut manager =
            JobManager::new(MockVault::new(vec![cap_entry.clone()]), config_for(&dir));
        manager.register_tool(Box::new(adoptable));
        manager.submit_job("adoptable", &cap_entry, BTreeMap::new(), &[], false).unwrap();
        manager.poll_jobs();

        manager.kill_all_running();

        assert!(adoptable_state.lock().unwrap().applied.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_skips_bad_entry_keeps_good() {
        let dir = temp_dir("load-bad");
        std::fs::write(
            dir.join("jobs.json"),
            r#"{"g": {"job_id": "g", "tool_name": "hashcat", "capture_path": "x.hc22000", "status": "RUNNING", "progress_msg": "..."}, "b": {"job_id": "b", "status": "RUNNING"}}"#,
        )
        .unwrap();

        let manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));

        assert!(manager.job("g").is_some());
        assert!(manager.job("b").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_finished_job_loaded_from_disk_can_still_be_cleared() {
        let dir = temp_dir("load-clear");
        std::fs::write(
            dir.join("jobs.json"),
            r#"{"j1": {"job_id": "j1", "tool_name": "hashcat", "capture_path": "a.hc22000", "status": "FAILURE", "progress_msg": "3 wordlists"}}"#,
        )
        .unwrap();

        let manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));

        assert_eq!(manager.job("j1").unwrap().actions, JobAction::CLEAR);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clearing_the_last_job_deletes_jobs_json_and_loads_as_no_jobs() {
        let dir = temp_dir("clear-last");
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        let mut job =
            JobRecord::new("j1", "cpu_crack", "a.hc22000", "a.hc22000", ToolStatus::Failure, "");
        job.display_name = "j1".to_string();
        manager.jobs.insert("j1".to_string(), job);
        manager.save();
        assert!(manager.get_jobs_file().exists());

        manager.clear_job("j1");

        assert!(!manager.get_jobs_file().exists());
        let reloaded = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        assert!(reloaded.jobs.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poll_copies_the_tools_progress_onto_the_job() {
        let dir = temp_dir("copy-progress");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let job_id = running_job(&mut manager, JobAction::STOP);
        state.lock().unwrap().poll = ToolResult {
            status: ToolStatus::Running,
            value: Some("Running (42.00%)".to_string()),
            percent: Some(42.0),
            detail: "rockyou.txt (2/3)".to_string(),
            keys: Vec::new(),
            actions: JobAction::NONE,
        };

        manager.poll_jobs();

        let job = manager.job(&job_id).unwrap();
        assert_eq!(job.percent, Some(42.0));
        assert_eq!(job.detail, "rockyou.txt (2/3)");
        assert_eq!(job.key, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jobs_json_keeps_the_progress_fields() {
        let dir = temp_dir("progress-fields");
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        let mut job = JobRecord::new(
            "j1",
            "cpu_crack",
            "a.hc22000",
            "a.hc22000",
            ToolStatus::Success,
            "Cracked! Key: k",
        );
        job.percent = Some(100.0);
        job.key = Some("k".to_string());
        manager.jobs.insert("j1".to_string(), job);
        manager.save();

        let loaded = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        let job = loaded.job("j1").unwrap();
        assert_eq!(job.percent, Some(100.0));
        assert_eq!(job.detail, "");
        assert_eq!(job.key.as_deref(), Some("k"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn submit_job_marks_an_auto_crack_job_and_jobs_json_keeps_it() {
        let dir = temp_dir("auto-crack-flag");
        let cap_entry = cap("a.hc22000", "00:11:22:33:44:55", None);
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        let auto_crack_id =
            manager.submit_job("cpu_crack", &cap_entry, BTreeMap::new(), &[], true).unwrap();
        let manual_id =
            manager.submit_job("sae_cpu_crack", &cap_entry, BTreeMap::new(), &[], false).unwrap();

        let loaded = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        assert!(loaded.job(&auto_crack_id).unwrap().auto_crack);
        assert!(!loaded.job(&manual_id).unwrap().auto_crack);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn submit_job_writes_the_hashlines_in_the_jobs_dir_and_clear_removes_the_jobs_files() {
        let dir = temp_dir("hashlines-dir");
        let capture = dir.join("a.hc22000");
        std::fs::write(&capture, "WPA*02*a\n").unwrap();
        let cap_entry = cap(&capture.to_string_lossy(), "00:11:22:33:44:55", None);
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        let job_id = manager
            .submit_job(
                "cpu_crack",
                &cap_entry,
                BTreeMap::new(),
                &["WPA*02*a".to_string(), "WPA*01*b".to_string()],
                false,
            )
            .unwrap();
        let loaded = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        let job = loaded.job(&job_id).unwrap();
        let jobs_dir = dir.join("jobs");
        assert_eq!(Path::new(&job.hashlines_path), jobs_dir.join(format!("{job_id}.hc22000")));
        assert_eq!(std::fs::read_to_string(&job.hashlines_path).unwrap(), "WPA*02*a\nWPA*01*b\n");
        assert_eq!(job.capture_path, capture.to_string_lossy());
        std::fs::write(jobs_dir.join(format!("{job_id}.potfile")), "x").unwrap();
        std::fs::write(jobs_dir.join(format!("{job_id}.log")), "x").unwrap();
        std::fs::write(jobs_dir.join(format!("{job_id}_2.hc22000")), "another job's").unwrap();

        manager.clear_job(&job_id);

        let mut remaining: Vec<String> = std::fs::read_dir(&jobs_dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        remaining.sort();
        assert_eq!(remaining, vec![format!("{job_id}_2.hc22000")]);
        assert!(capture.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clearing_a_job_from_an_older_jobs_json_never_deletes_its_capture() {
        let dir = temp_dir("older-job");
        let capture = dir.join("a.hc22000");
        std::fs::write(&capture, "WPA*02*a\n").unwrap();
        std::fs::write(dir.join("a.potfile"), "x").unwrap();
        std::fs::write(
            dir.join("jobs.json"),
            format!(
                r#"{{"j1": {{"job_id": "j1", "tool_name": "hashcat", "capture_path": "{}", "status": "FAILURE", "progress_msg": ""}}}}"#,
                capture.to_string_lossy()
            ),
        )
        .unwrap();
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        assert_eq!(manager.job("j1").unwrap().hashlines_path, capture.to_string_lossy());

        manager.clear_job("j1");

        assert!(capture.exists());
        assert!(dir.join("a.potfile").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jobs_submitted_back_to_back_each_get_their_own_id_and_hashlines_file() {
        let dir = temp_dir("back-to-back");
        let (tool, _) = DummyTool::new("dummy", ToolCapability::NONE);
        let cap_entry = cap("a.hc22000", "00:11:22:33:44:55", None);
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let lines = ["WPA*02*a", "WPA*02*b", "WPA*02*c"];

        let job_ids: Vec<String> = lines
            .iter()
            .map(|line| {
                manager
                    .submit_job("dummy", &cap_entry, BTreeMap::new(), &[line.to_string()], false)
                    .unwrap()
            })
            .collect();

        let unique: BTreeSet<_> = job_ids.iter().collect();
        assert_eq!(unique.len(), lines.len());
        for (job_id, line) in job_ids.iter().zip(lines) {
            let job = manager.job(job_id).unwrap();
            assert_eq!(std::fs::read_to_string(&job.hashlines_path).unwrap(), format!("{line}\n"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clearing_a_job_whose_file_cannot_be_removed_still_drops_the_job() {
        let dir = temp_dir("unremovable");
        let cap_entry = cap("a.hc22000", "00:11:22:33:44:55", None);
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        let job_id = manager
            .submit_job("cpu_crack", &cap_entry, BTreeMap::new(), &["WPA*02*a".to_string()], false)
            .unwrap();
        std::fs::create_dir(dir.join("jobs").join(format!("{job_id}.log"))).unwrap();

        manager.clear_job(&job_id);

        let reloaded = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        assert!(reloaded.job(&job_id).is_none());
        assert!(!dir.join("jobs").join(format!("{job_id}.hc22000")).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_job_saved_before_the_progress_fields_existed_still_loads() {
        let dir = temp_dir("pre-progress");
        std::fs::write(
            dir.join("jobs.json"),
            r#"{"j1": {"job_id": "j1", "tool_name": "hashcat", "capture_path": "a.hc22000", "status": "SUCCESS", "progress_msg": "Cracked! Key: k", "display_name": "hashcat (A)", "pid": null, "log_path": null, "api_id": null, "config": {}, "tool_state": {}}}"#,
        )
        .unwrap();

        let manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        let job = manager.job("j1").unwrap();
        assert_eq!(job.status, ToolStatus::Success);
        assert_eq!(job.percent, None);
        assert_eq!(job.detail, "");
        assert_eq!(job.key, None);
        assert!(!job.auto_crack);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ----- auto-crack channel (batch 4) -----

    fn auto_crack_request(tool_name: &str, hashlines: Vec<String>, sae: bool) -> AutoCrackRequest {
        AutoCrackRequest {
            tool_name: tool_name.to_string(),
            capture: cap("test.pcap", "00:11:22:33:44:55", None),
            hashlines,
            extra_passwords: vec!["CafeGuest".to_string()],
            sae,
        }
    }

    #[test]
    fn poll_jobs_submits_a_drained_auto_crack_request() {
        let dir = temp_dir("auto-drain");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        state.lock().unwrap().auto_crack_config = Some({
            let mut config = BTreeMap::new();
            config.insert("probed_ssid_passwords".to_string(), JobValue::Bool(true));
            config
        });
        let vault = MockVault::new(vec![cap("test.pcap", "00:11:22:33:44:55", None)]);
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(auto_crack_request("dummy", vec![pmkid_line("newpass1", "Cafe")], false)).unwrap();
        manager.set_auto_crack_receiver(rx);

        manager.poll_jobs();

        let job = manager.jobs.iter().next().unwrap().1.clone();
        assert!(job.auto_crack);
        assert_eq!(job.tool_name, "dummy");
        assert_eq!(
            job.config.get("extra_passwords"),
            Some(&JobValue::Array(vec![JobValue::String("CafeGuest".to_string())]))
        );
        // Drained at the top of poll_jobs, so it launches in the same tick.
        assert_eq!(job.status, ToolStatus::Running);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_drained_request_for_an_unconfigured_tool_is_dropped() {
        let dir = temp_dir("auto-unconfigured");
        let (tool, _state) = DummyTool::new("dummy", ToolCapability::NONE);
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(auto_crack_request("dummy", vec![pmkid_line("newpass1", "Cafe")], false)).unwrap();
        manager.set_auto_crack_receiver(rx);

        manager.poll_jobs();

        assert!(manager.jobs.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_drained_request_the_tool_cannot_crack_is_dropped() {
        let dir = temp_dir("auto-cannot-crack");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        state.lock().unwrap().can_crack = false;
        state.lock().unwrap().auto_crack_config = Some(BTreeMap::new());
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        manager.register_tool(Box::new(tool));
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(auto_crack_request("dummy", vec![pmkid_line("newpass1", "Cafe")], false)).unwrap();
        manager.set_auto_crack_receiver(rx);

        manager.poll_jobs();

        assert!(manager.jobs.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sae_request_skips_the_can_crack_gate() {
        let dir = temp_dir("auto-sae-gate");
        let (tool, state) = DummyTool::new("dummy", ToolCapability::NONE);
        state.lock().unwrap().can_crack = false;
        state.lock().unwrap().auto_crack_config = Some(BTreeMap::new());
        let vault = MockVault::new(vec![cap("test.pcap", "00:11:22:33:44:55", None)]);
        let mut manager = JobManager::new(vault, config_for(&dir));
        manager.register_tool(Box::new(tool));
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(auto_crack_request("dummy", Vec::new(), true)).unwrap();
        manager.set_auto_crack_receiver(rx);

        manager.poll_jobs();

        assert_eq!(manager.jobs.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_drained_request_for_an_unknown_tool_is_dropped() {
        let dir = temp_dir("auto-unknown-tool");
        let mut manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(auto_crack_request("nope", Vec::new(), false)).unwrap();
        manager.set_auto_crack_receiver(rx);

        manager.poll_jobs();

        assert!(manager.jobs.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_job_saved_with_the_older_automatic_key_loads_as_auto_crack() {
        let dir = temp_dir("automatic-legacy");
        std::fs::write(
            dir.join("jobs.json"),
            r#"{"j1": {"job_id": "j1", "tool_name": "cpu_crack", "capture_path": "a.hc22000", "status": "SUCCESS", "progress_msg": "Cracked! Key: k", "automatic": true}}"#,
        )
        .unwrap();

        let manager = JobManager::new(MockVault::new(vec![]), config_for(&dir));

        assert!(manager.job("j1").unwrap().auto_crack);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
