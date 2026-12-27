//! The Hashtopolis tool: crack on a Hashtopolis server (`vault/tools/hashtopolis.py`).
//!
//! A background worker uploads the hashlines, creates the task and polls its
//! progress; `poll_status` reads the cached result. The task runs on the server,
//! so a relaunched wifit3 re-attaches to it from `job.api_id` (ADOPTABLE).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use wifit3_crypto::hc22000_format::Hc22000Line;
use wifit3_storage::config::HashtopolisSettings;
use wifit3_types::models::{
    HASHLINE_CAPTURE_TYPES, JobAction, JobRecord, JobValue, PersistedCapture, ToolCapability,
    ToolResult, ToolStatus,
};

use crate::tools::base::{VaultTool, require_hashlines};
use crate::tools::cracker::{dedup_preserve, error_result};
use crate::tools::hashtopolis_api::{
    HashtopolisApi, HashtopolisApiCore, HashtopolisError, ServerFile, TaskProgress, api_endpoint,
};

/// How often the worker re-reads the task's progress.
pub const POLL_SECONDS: Duration = Duration::from_secs(5);
/// hashcat 7.1.2 rejects FT-PSK (WPA*03/04) under 22000, and a failed benchmark
/// deactivates the agent.
const UPLOADED_KINDS: [u8; 2] = [1, 2];

/// The WPA*01/WPA*02 hashlines, deduped in first-seen order.
pub fn uploadable_hashlines(lines: &[(String, Hc22000Line)]) -> Vec<String> {
    let raw = lines
        .iter()
        .filter(|(_, line)| UPLOADED_KINDS.contains(&line.kind))
        .map(|(raw, _)| raw.clone());
    dedup_preserve(raw)
}

fn configured_server(settings: &HashtopolisSettings) -> Option<String> {
    let url = settings.url.as_deref().filter(|url| !url.is_empty())?;
    Some(api_endpoint(url, settings.access_key.as_deref().unwrap_or("")))
}

struct RunState {
    result: ToolResult,
    stop_requested: bool,
    hashlist_id: Option<i64>,
    task_id: Option<i64>,
}

struct RunShared {
    state: Mutex<RunState>,
    cv: Condvar,
}

impl RunShared {
    fn new(result: ToolResult) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(RunState {
                result,
                stop_requested: false,
                hashlist_id: None,
                task_id: None,
            }),
            cv: Condvar::new(),
        })
    }
}

struct ServerRun {
    shared: Arc<RunShared>,
    thread: Option<JoinHandle<()>>,
}

impl ServerRun {
    fn is_alive(&self) -> bool {
        self.thread.as_ref().is_some_and(|handle| !handle.is_finished())
    }
}

fn running(value: &str, detail: &str, keys: Vec<String>, percent: Option<f64>) -> ToolResult {
    ToolResult {
        status: ToolStatus::Running,
        value: Some(value.to_string()),
        percent,
        detail: detail.to_string(),
        keys,
        actions: JobAction::STOP,
    }
}

pub struct HashtopolisTool {
    settings: HashtopolisSettings,
    runs: HashMap<String, ServerRun>,
    api: Arc<dyn HashtopolisApiCore>,
    poll_interval: Duration,
}

impl HashtopolisTool {
    pub fn new(settings: HashtopolisSettings) -> Self {
        let api = Arc::new(HashtopolisApi::new(
            settings.url.as_deref().unwrap_or(""),
            settings.access_key.as_deref().unwrap_or(""),
            Arc::new(crate::tools::hashtopolis_api::HttpTransport),
        ));
        Self { settings, runs: HashMap::new(), api, poll_interval: POLL_SECONDS }
    }

    /// Test hook: stand in for the server client.
    pub fn set_api(&mut self, api: Arc<dyn HashtopolisApiCore>) {
        self.api = api;
    }

    /// Test hook: how often the worker re-reads progress.
    pub fn set_poll_interval(&mut self, interval: Duration) {
        self.poll_interval = interval;
    }

    pub fn auto_crack_config(&self) -> Option<BTreeMap<String, JobValue>> {
        let settings = &self.settings;
        let wordlist_id = settings.wordlist_id?;
        let access_group_id = settings.access_group_id?;
        if settings.url.as_deref().is_none_or(str::is_empty)
            || settings.access_key.as_deref().is_none_or(str::is_empty)
        {
            return None;
        }
        let mut config = BTreeMap::new();
        config.insert("wordlist_id".to_string(), JobValue::Int(wordlist_id));
        config.insert(
            "wordlist_name".to_string(),
            JobValue::String(settings.wordlist_name.clone().unwrap_or_default()),
        );
        config.insert("access_group_id".to_string(), JobValue::Int(access_group_id));
        Some(config)
    }

    pub fn launch(
        &mut self,
        job: &mut JobRecord,
        capture: &PersistedCapture,
    ) -> Result<(), String> {
        if self.settings.url.as_deref().is_none_or(str::is_empty)
            || self.settings.access_key.as_deref().is_none_or(str::is_empty)
        {
            return Err("Hashtopolis server URL and access key are not set".to_string());
        }
        let hashlines = uploadable_hashlines(&require_hashlines(&job.hashlines_path)?);
        if hashlines.is_empty() {
            return Err(format!("No WPA*01/WPA*02 hashlines in {}", job.hashlines_path));
        }
        let server = configured_server(&self.settings);
        job.tool_state
            .insert("server".to_string(), server.map(JobValue::String).unwrap_or(JobValue::Null));
        let wordlist = self.wordlist(job)?;
        let hash_count = hashlines.len() as i64;
        job.tool_state.insert("hash_count".to_string(), JobValue::Int(hash_count));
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
        let name = format!("wifit3 {suffix}");
        let shared = RunShared::new(running("Uploading hashes...", "", Vec::new(), None));
        self.start(job, shared.clone(), wordlist, name, hashlines, hash_count);
        Ok(())
    }

    pub fn poll_status(
        &mut self,
        job: &mut JobRecord,
        _assume_dead: bool,
    ) -> Result<ToolResult, String> {
        if !self.runs.contains_key(&job.job_id) {
            let Some(api_id) = job.api_id.clone() else {
                return Ok(error_result("wifit3 closed before the Hashtopolis task was created"));
            };
            let started_on =
                job.tool_state.get("server").and_then(JobValue::as_str).map(str::to_string);
            if started_on != configured_server(&self.settings) {
                return Ok(error_result(format!(
                    "Hashtopolis URL changed since this job started on {}",
                    started_on.unwrap_or_default()
                )));
            }
            let wordlist = self.wordlist(job)?;
            let task_id: i64 =
                api_id.parse().map_err(|error: std::num::ParseIntError| error.to_string())?;
            let hashlist_id = job.tool_state.get("hashlist_id").and_then(JobValue::as_i64);
            let hash_count =
                job.tool_state.get("hash_count").and_then(JobValue::as_i64).unwrap_or(0);
            let shared = RunShared::new(running("Reconnecting...", "", Vec::new(), None));
            {
                let mut state = shared.state.lock().unwrap();
                state.hashlist_id = hashlist_id;
                state.task_id = Some(task_id);
            }
            self.start(job, shared, wordlist, String::new(), Vec::new(), hash_count);
        }
        let (result, task_id, hashlist_id) = {
            let run = self.runs.get(&job.job_id).expect("run inserted above");
            let state = run.shared.state.lock().unwrap();
            (state.result.clone(), state.task_id, state.hashlist_id)
        };
        if let Some(task_id) = task_id {
            job.api_id = Some(task_id.to_string());
        }
        if let Some(hashlist_id) = hashlist_id {
            job.tool_state.insert("hashlist_id".to_string(), JobValue::Int(hashlist_id));
        }
        if result.status != ToolStatus::Running {
            self.runs.remove(&job.job_id);
        }
        Ok(result)
    }

    pub fn apply(&mut self, action: JobAction, job: &mut JobRecord) -> bool {
        if action != JobAction::STOP {
            return false;
        }
        let Some(run) = self.runs.get(&job.job_id) else {
            return false;
        };
        if !run.is_alive() {
            return false;
        }
        run.shared.state.lock().unwrap().stop_requested = true;
        run.shared.cv.notify_all();
        true
    }

    fn wordlist(&self, job: &JobRecord) -> Result<ServerFile, String> {
        let file_id = job
            .config
            .get("wordlist_id")
            .and_then(JobValue::as_i64)
            .ok_or_else(|| "Hashtopolis job is missing wordlist_id".to_string())?;
        let filename =
            job.config.get("wordlist_name").and_then(JobValue::as_str).unwrap_or("").to_string();
        Ok(ServerFile { file_id, filename })
    }

    fn start(
        &mut self,
        job: &mut JobRecord,
        shared: Arc<RunShared>,
        wordlist: ServerFile,
        name: String,
        hashlines: Vec<String>,
        hash_count: i64,
    ) {
        let api = self.api.clone();
        let worker_shared = shared.clone();
        let poll_interval = self.poll_interval;
        let job_id = job.job_id.clone();
        let access_group_id =
            job.config.get("access_group_id").and_then(JobValue::as_i64).unwrap_or(0);
        let thread = std::thread::Builder::new()
            .name(format!("hashtopolis {job_id}"))
            .spawn(move || {
                work(
                    api,
                    worker_shared,
                    wordlist,
                    name,
                    hashlines,
                    access_group_id,
                    hash_count,
                    poll_interval,
                )
            })
            .expect("spawn hashtopolis worker");
        self.runs.insert(job.job_id.clone(), ServerRun { shared, thread: Some(thread) });
    }
}

fn task_result(
    api: &dyn HashtopolisApiCore,
    hashlist_id: i64,
    task_id: i64,
    wordlist: &ServerFile,
    hash_count: i64,
) -> Result<ToolResult, HashtopolisError> {
    let plains = api.cracked_keys(hashlist_id)?;
    let keys = dedup_preserve(plains.iter().cloned());
    let progress: TaskProgress = api.task_progress(task_id)?;
    if !keys.is_empty() && (progress.is_complete || plains.len() as i64 >= hash_count) {
        return Ok(ToolResult {
            status: ToolStatus::Success,
            value: Some(format!("Cracked! Keys: {}", keys.join(", "))),
            percent: Some(100.0),
            detail: String::new(),
            keys,
            actions: JobAction::NONE,
        });
    }
    if progress.is_complete {
        return Ok(ToolResult {
            status: ToolStatus::Failure,
            value: Some(wordlist.filename.clone()),
            percent: Some(100.0),
            detail: String::new(),
            keys: Vec::new(),
            actions: JobAction::NONE,
        });
    }
    if progress.keyspace == 0 {
        return Ok(running("Waiting for an agent", &wordlist.filename, keys, None));
    }
    let percent = (progress.searched as f64 / progress.keyspace as f64 * 100.0).min(100.0);
    Ok(running(&format!("Running ({percent:.2}%)"), &wordlist.filename, keys, Some(percent)))
}

#[allow(clippy::too_many_arguments)]
fn work(
    api: Arc<dyn HashtopolisApiCore>,
    shared: Arc<RunShared>,
    wordlist: ServerFile,
    name: String,
    hashlines: Vec<String>,
    access_group_id: i64,
    hash_count: i64,
    poll_interval: Duration,
) {
    let outcome = (|| -> Result<(), HashtopolisError> {
        if shared.state.lock().unwrap().task_id.is_none() {
            let cracker_version_id = api.newest_hashcat_version_id()?;
            let created_hashlist = api.create_hashlist(&name, &hashlines, access_group_id)?;
            let created_task =
                api.create_task(&name, created_hashlist, &wordlist, cracker_version_id)?;
            tracing::info!("Hashtopolis task {created_task} on hashlist {created_hashlist}");
            let mut state = shared.state.lock().unwrap();
            state.hashlist_id = Some(created_hashlist);
            state.task_id = Some(created_task);
        }
        let task_id = shared.state.lock().unwrap().task_id.expect("task id set above");
        loop {
            {
                let state = shared.state.lock().unwrap();
                if state.stop_requested {
                    drop(state);
                    api.archive_task(task_id)?;
                    let mut state = shared.state.lock().unwrap();
                    state.result = ToolResult {
                        status: ToolStatus::Stopped,
                        value: Some("Stopped by user".to_string()),
                        percent: None,
                        detail: String::new(),
                        keys: Vec::new(),
                        actions: JobAction::NONE,
                    };
                    return Ok(());
                }
            }
            let hashlist_id = shared.state.lock().unwrap().hashlist_id.expect("hashlist id set");
            let result =
                match task_result(api.as_ref(), hashlist_id, task_id, &wordlist, hash_count) {
                    Ok(result) => result,
                    // No answer from the server (or an answer that isn't its API): keep the
                    // job running so a recovered server is picked up on a later poll.
                    Err(HashtopolisError::Unreachable(message)) => {
                        running(&message, "", Vec::new(), None)
                    }
                    Err(other) => return Err(other),
                };
            let not_running = {
                let mut state = shared.state.lock().unwrap();
                state.result = result.clone();
                result.status != ToolStatus::Running
            };
            if not_running {
                return Ok(());
            }
            let mut state = shared.state.lock().unwrap();
            let deadline = Instant::now() + poll_interval;
            while !state.stop_requested {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (next, timeout) = shared
                    .cv
                    .wait_timeout(state, deadline - now)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state = next;
                if timeout.timed_out() {
                    break;
                }
            }
        }
    })();
    if let Err(error) = outcome {
        tracing::error!("Hashtopolis job failed: {error}");
        let mut state = shared.state.lock().unwrap();
        state.result = ToolResult {
            status: ToolStatus::Error,
            value: Some(error.message().to_string()),
            percent: None,
            detail: String::new(),
            keys: Vec::new(),
            actions: JobAction::NONE,
        };
    }
}

impl VaultTool for HashtopolisTool {
    fn name(&self) -> &str {
        "hashtopolis"
    }

    fn label(&self) -> &str {
        "Hashtopolis"
    }

    fn description(&self) -> &str {
        "Crack on a Hashtopolis server (WPA/WPA2/PMKID)"
    }

    fn capabilities(&self) -> ToolCapability {
        ToolCapability::ADOPTABLE
    }

    fn capture_types(&self) -> &[wifit3_types::models::CaptureType] {
        &HASHLINE_CAPTURE_TYPES
    }

    fn can_crack(&self, lines: &[Hc22000Line]) -> bool {
        lines.iter().any(|line| UPLOADED_KINDS.contains(&line.kind))
    }

    fn launch(&mut self, job: &mut JobRecord, capture: &PersistedCapture) -> Result<(), String> {
        HashtopolisTool::launch(self, job, capture)
    }

    fn poll_status(
        &mut self,
        job: &mut JobRecord,
        assume_dead: bool,
    ) -> Result<ToolResult, String> {
        HashtopolisTool::poll_status(self, job, assume_dead)
    }

    fn auto_crack_config(&self) -> Option<BTreeMap<String, JobValue>> {
        HashtopolisTool::auto_crack_config(self)
    }

    fn apply(&mut self, action: JobAction, job: &mut JobRecord) -> bool {
        HashtopolisTool::apply(self, action, job)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    use wifit3_types::models::CaptureType;
    use wifit3_types::newtypes::{Bssid, Timestamp};

    const PMKID: &str =
        "WPA*01*11111111111111111111111111111111*020000000a01*020000000b02*74657374***";
    const EAPOL: &str = "WPA*02*22222222222222222222222222222222*020000000a01*020000000b02*74657374*3333333333333333333333333333333333333333333333333333333333333333*444444444444444444444444444444444444444444444444444444444444*00";
    const FT_PMKID: &str = "WPA*03*55555555555555555555555555555555*020000000a01*020000000b02*74657374****a1b2*666666*777777";
    const TOKEN: &str = "header.payload.sig";

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir()
            .join(format!("wifit3-vault-ht-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A scripted server: `progress` and `cracked` are what the next poll sees.
    struct FakeApi {
        uploaded: Mutex<Vec<String>>,
        created_tasks: Mutex<usize>,
        archived: Mutex<Vec<i64>>,
        progress: Mutex<TaskProgress>,
        cracked: Mutex<Vec<String>>,
        poll_error: Mutex<Option<HashtopolisError>>,
        setup_error: Mutex<Option<HashtopolisError>>,
    }

    impl FakeApi {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                uploaded: Mutex::new(Vec::new()),
                created_tasks: Mutex::new(0),
                archived: Mutex::new(Vec::new()),
                progress: Mutex::new(TaskProgress { keyspace: 0, searched: 0, is_complete: false }),
                cracked: Mutex::new(Vec::new()),
                poll_error: Mutex::new(None),
                setup_error: Mutex::new(None),
            })
        }
    }

    impl HashtopolisApiCore for FakeApi {
        fn newest_hashcat_version_id(&self) -> Result<i64, HashtopolisError> {
            if let Some(error) = self.setup_error.lock().unwrap().clone() {
                return Err(error);
            }
            Ok(3)
        }
        fn create_hashlist(
            &self,
            _name: &str,
            hashlines: &[String],
            _group: i64,
        ) -> Result<i64, HashtopolisError> {
            *self.uploaded.lock().unwrap() = hashlines.to_vec();
            Ok(40)
        }
        fn create_task(
            &self,
            _n: &str,
            _h: i64,
            _w: &ServerFile,
            _c: i64,
        ) -> Result<i64, HashtopolisError> {
            *self.created_tasks.lock().unwrap() += 1;
            Ok(50)
        }
        fn cracked_keys(&self, _hashlist: i64) -> Result<Vec<String>, HashtopolisError> {
            if let Some(error) = self.poll_error.lock().unwrap().clone() {
                return Err(error);
            }
            Ok(self.cracked.lock().unwrap().clone())
        }
        fn task_progress(&self, _task: i64) -> Result<TaskProgress, HashtopolisError> {
            Ok(*self.progress.lock().unwrap())
        }
        fn archive_task(&self, task_id: i64) -> Result<(), HashtopolisError> {
            self.archived.lock().unwrap().push(task_id);
            Ok(())
        }
    }

    fn test_settings(url: &str, access_key: &str) -> HashtopolisSettings {
        HashtopolisSettings {
            url: Some(url.to_string()),
            access_key: Some(access_key.to_string()),
            ..Default::default()
        }
    }

    fn capture(dir: &std::path::Path, lines: &[&str]) -> PersistedCapture {
        let path = dir.join("test.hc22000");
        std::fs::write(&path, lines.iter().map(|line| format!("{line}\n")).collect::<String>())
            .unwrap();
        PersistedCapture {
            capture_type: CaptureType::Hs,
            timestamp: Timestamp::new(0),
            path: path.to_string_lossy().into_owned(),
            bssid: Bssid::parse("aa:bb:cc:dd:ee:ff").unwrap(),
            value: None,
            ssid: Some("test".to_string()),
            pin: None,
            ssid_bytes: None,
        }
    }

    fn job(capture: &PersistedCapture) -> JobRecord {
        let mut config = BTreeMap::new();
        config.insert("wordlist_id".to_string(), JobValue::Int(1));
        config.insert("wordlist_name".to_string(), JobValue::String("rockyou.txt".to_string()));
        config.insert("access_group_id".to_string(), JobValue::Int(1));
        let mut job = JobRecord::new(
            "job",
            "hashtopolis",
            capture.path.clone(),
            capture.path.clone(),
            ToolStatus::Running,
            "",
        );
        job.config = config;
        job
    }

    fn tool_with(
        dir: &std::path::Path,
        api: Arc<FakeApi>,
        url: &str,
        key: &str,
    ) -> HashtopolisTool {
        let mut tool = HashtopolisTool::new(test_settings(url, key));
        tool.set_api(api);
        tool.set_poll_interval(Duration::from_millis(5));
        let _ = dir;
        tool
    }

    fn tool_state_contains(job: &JobRecord, needle: &str) -> bool {
        job.tool_state.values().any(|value| match value {
            JobValue::String(text) => text.contains(needle),
            _ => false,
        })
    }

    fn poll_until(
        tool: &mut HashtopolisTool,
        job: &mut JobRecord,
        predicate: impl Fn(&ToolResult) -> bool,
    ) -> ToolResult {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut last = ToolResult {
            status: ToolStatus::Running,
            value: None,
            percent: None,
            detail: String::new(),
            keys: Vec::new(),
            actions: JobAction::NONE,
        };
        while Instant::now() < deadline {
            let result = tool.poll_status(job, false).unwrap();
            if predicate(&result) {
                return result;
            }
            last = result;
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the job never settled; last result: {last:?}");
    }

    #[test]
    fn cracked_hash_succeeds_with_its_key() {
        let dir = temp_dir("cracked");
        let api = FakeApi::new();
        let capture = capture(&dir, &[PMKID]);
        let mut job = job(&capture);
        let mut tool = tool_with(&dir, api.clone(), "http://server:8080", "key");
        tool.launch(&mut job, &capture).unwrap();
        *api.cracked.lock().unwrap() = vec!["secret-psk".to_string()];

        let result = poll_until(&mut tool, &mut job, |r| r.status != ToolStatus::Running);

        assert_eq!(result.status, ToolStatus::Success);
        assert_eq!(result.keys, vec!["secret-psk".to_string()]);
        assert_eq!(job.api_id.as_deref(), Some("50"));
        assert_eq!(job.tool_state.get("hashlist_id").and_then(JobValue::as_i64), Some(40));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exhausted_task_fails_naming_the_wordlist() {
        let dir = temp_dir("exhausted");
        let api = FakeApi::new();
        let capture = capture(&dir, &[PMKID]);
        let mut job = job(&capture);
        let mut tool = tool_with(&dir, api.clone(), "http://server:8080", "key");
        tool.launch(&mut job, &capture).unwrap();
        *api.progress.lock().unwrap() =
            TaskProgress { keyspace: 5, searched: 5, is_complete: true };

        let result = poll_until(&mut tool, &mut job, |r| r.status != ToolStatus::Running);

        assert_eq!(result.status, ToolStatus::Failure);
        assert_eq!(result.value.as_deref(), Some("rockyou.txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn task_no_agent_took_waits_then_reports_progress() {
        let dir = temp_dir("no-agent");
        let api = FakeApi::new();
        let capture = capture(&dir, &[PMKID]);
        let mut job = job(&capture);
        let mut tool = tool_with(&dir, api.clone(), "http://server:8080", "key");
        tool.launch(&mut job, &capture).unwrap();

        assert_eq!(
            poll_until(&mut tool, &mut job, |r| r.value.as_deref() == Some("Waiting for an agent"))
                .status,
            ToolStatus::Running
        );
        *api.progress.lock().unwrap() =
            TaskProgress { keyspace: 200, searched: 50, is_complete: false };
        let result = poll_until(&mut tool, &mut job, |r| r.percent.is_some());

        assert_eq!(result.value.as_deref(), Some("Running (25.00%)"));
        assert_eq!(result.percent, Some(25.0));
        assert_eq!(result.actions, JobAction::STOP);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn server_error_message_ends_the_job() {
        let dir = temp_dir("server-error");
        let api = FakeApi::new();
        *api.setup_error.lock().unwrap() =
            Some(HashtopolisError::Error("Expired access key!".to_string()));
        let capture = capture(&dir, &[PMKID]);
        let mut job = job(&capture);
        let mut tool = tool_with(&dir, api.clone(), "http://server:8080", "key");
        tool.launch(&mut job, &capture).unwrap();

        let result = poll_until(&mut tool, &mut job, |r| r.status != ToolStatus::Running);

        assert_eq!(result.status, ToolStatus::Error);
        assert_eq!(result.value.as_deref(), Some("Expired access key!"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreachable_server_while_polling_keeps_the_job_running() {
        let dir = temp_dir("unreachable");
        let api = FakeApi::new();
        let capture = capture(&dir, &[PMKID]);
        let mut job = job(&capture);
        let mut tool = tool_with(&dir, api.clone(), "http://server:8080", "key");
        tool.launch(&mut job, &capture).unwrap();
        *api.poll_error.lock().unwrap() = Some(HashtopolisError::Unreachable(
            "Cannot reach http://server:8080/api/user.php".to_string(),
        ));

        let result = poll_until(&mut tool, &mut job, |r| {
            r.value.as_deref().is_some_and(|value| value.starts_with("Cannot reach"))
        });
        assert_eq!(result.status, ToolStatus::Running);

        *api.poll_error.lock().unwrap() = None;
        *api.cracked.lock().unwrap() = vec!["secret-psk".to_string()];
        assert_eq!(
            poll_until(&mut tool, &mut job, |r| r.status != ToolStatus::Running).keys,
            vec!["secret-psk".to_string()]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_archives_the_task() {
        let dir = temp_dir("stop-archives");
        let api = FakeApi::new();
        let capture = capture(&dir, &[PMKID]);
        let mut job = job(&capture);
        let mut tool = tool_with(&dir, api.clone(), "http://server:8080", "key");
        tool.launch(&mut job, &capture).unwrap();
        poll_until(&mut tool, &mut job, |r| r.value.as_deref() == Some("Waiting for an agent"));

        assert!(tool.apply(JobAction::STOP, &mut job));
        let result = poll_until(&mut tool, &mut job, |r| r.status != ToolStatus::Running);

        assert_eq!(result.status, ToolStatus::Stopped);
        assert_eq!(*api.archived.lock().unwrap(), vec![50]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn relaunched_app_polls_the_existing_task() {
        let dir = temp_dir("relaunched");
        let api = FakeApi::new();
        *api.cracked.lock().unwrap() = vec!["secret-psk".to_string()];
        let capture = capture(&dir, &[PMKID]);
        let mut job = job(&capture);
        job.api_id = Some("50".to_string());
        job.tool_state.insert("hashlist_id".to_string(), JobValue::Int(40));
        job.tool_state.insert(
            "server".to_string(),
            JobValue::String(crate::tools::hashtopolis_api::user_api_endpoint(
                "http://server:8080",
            )),
        );
        let mut tool = tool_with(&dir, api.clone(), "http://server:8080", "key");

        let result = poll_until(&mut tool, &mut job, |r| r.status != ToolStatus::Running);

        assert_eq!(result.keys, vec!["secret-psk".to_string()]);
        assert_eq!(*api.created_tasks.lock().unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn job_on_another_server_is_not_adopted() {
        let dir = temp_dir("other-server");
        let api = FakeApi::new();
        let capture = capture(&dir, &[PMKID]);
        let mut job = job(&capture);
        job.api_id = Some("50".to_string());
        job.tool_state.insert(
            "server".to_string(),
            JobValue::String(crate::tools::hashtopolis_api::user_api_endpoint(
                "http://old-server:8080",
            )),
        );
        let mut tool = tool_with(&dir, api, "http://server:8080", "key");

        let result = tool.poll_status(&mut job, false).unwrap();

        assert_eq!(result.status, ToolStatus::Error);
        assert_eq!(
            result.value.as_deref(),
            Some(
                "Hashtopolis URL changed since this job started on http://old-server:8080/api/user.php"
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_records_the_server_but_not_the_access_key() {
        let dir = temp_dir("records-server");
        let api = FakeApi::new();
        let capture = capture(&dir, &[PMKID]);
        let mut job = job(&capture);
        let mut tool = tool_with(&dir, api.clone(), "http://server:8080", "SECRET-ACCESS-KEY");
        tool.launch(&mut job, &capture).unwrap();
        poll_until(&mut tool, &mut job, |r| r.value.as_deref() == Some("Waiting for an agent"));

        assert_eq!(
            job.tool_state.get("server").and_then(JobValue::as_str),
            Some("http://server:8080/api/user.php")
        );
        assert!(!tool_state_contains(&job, "SECRET-ACCESS-KEY"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn job_without_a_task_cannot_be_adopted() {
        let dir = temp_dir("no-task");
        let api = FakeApi::new();
        let capture = capture(&dir, &[PMKID]);
        let mut job = job(&capture);
        let mut tool = tool_with(&dir, api, "http://server:8080", "key");
        assert_eq!(tool.poll_status(&mut job, false).unwrap().status, ToolStatus::Error);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_wpa01_and_wpa02_lines_are_uploaded() {
        let dir = temp_dir("uploaded-kinds");
        let api = FakeApi::new();
        let capture = capture(&dir, &[PMKID, FT_PMKID, EAPOL, PMKID]);
        let mut job = job(&capture);
        let mut tool = tool_with(&dir, api.clone(), "http://server:8080", "key");
        tool.launch(&mut job, &capture).unwrap();
        poll_until(&mut tool, &mut job, |r| r.value.as_deref() == Some("Waiting for an agent"));

        assert_eq!(*api.uploaded.lock().unwrap(), vec![PMKID.to_string(), EAPOL.to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ft_only_hashlines_are_not_crackable() {
        let tool = HashtopolisTool::new(test_settings("http://server:8080", "key"));
        let ft = wifit3_crypto::hc22000_format::parse_hc22000(FT_PMKID).unwrap();
        let eapol = wifit3_crypto::hc22000_format::parse_hc22000(EAPOL).unwrap();
        assert!(!tool.can_crack(std::slice::from_ref(&ft)));
        assert!(tool.can_crack(&[ft, eapol]));
    }

    #[test]
    fn auto_crack_config_needs_server_wordlist_and_group() {
        let bare = HashtopolisTool::new(HashtopolisSettings::default());
        assert!(bare.auto_crack_config().is_none());
        let mut settings = test_settings("http://server:8080", "key");
        assert!(HashtopolisTool::new(settings.clone()).auto_crack_config().is_none());
        settings.wordlist_id = Some(1);
        settings.wordlist_name = Some("rockyou.txt".to_string());
        settings.access_group_id = Some(2);
        let config = HashtopolisTool::new(settings).auto_crack_config().unwrap();
        assert_eq!(config.get("wordlist_id"), Some(&JobValue::Int(1)));
        assert_eq!(config.get("wordlist_name"), Some(&JobValue::String("rockyou.txt".to_string())));
        assert_eq!(config.get("access_group_id"), Some(&JobValue::Int(2)));
    }

    #[test]
    fn jwt_job_records_the_v2_server() {
        let dir = temp_dir("jwt-server");
        let api = FakeApi::new();
        let capture = capture(&dir, &[PMKID]);
        let mut job = job(&capture);
        let mut tool = tool_with(&dir, api.clone(), "http://server:8080", TOKEN);
        tool.launch(&mut job, &capture).unwrap();
        poll_until(&mut tool, &mut job, |r| r.value.as_deref() == Some("Waiting for an agent"));

        assert_eq!(
            job.tool_state.get("server").and_then(JobValue::as_str),
            Some("http://server:8080/api/v2")
        );
        assert!(!tool_state_contains(&job, TOKEN));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
