//! Built-in SAE cracker: try passphrases against the PWE stored with an AP's
//! Commit (`vault/tools/sae_crack.py`).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use wifit3_crypto::hc22000_format::Hc22000Line;
use wifit3_crypto::passwords::{all_ssid_variants, expand_wordlists, ssid_passwords};
use wifit3_storage::config::CpuCrackSettings;
use wifit3_storage::exhaustion::{ssid_variants_identity, wordlist_identity};
use wifit3_storage::sae_capture::{read_sae_capture, sae_capture_id};
use wifit3_storage::sae_recovery::{passphrase_matches, sae_target};
use wifit3_types::models::{
    CaptureType, JobAction, JobRecord, JobValue, PersistedCapture, ToolCapability, ToolResult,
};

use crate::tools::base::VaultTool;
use crate::tools::cracker::{
    CrackQueue, Cracker, DEFAULT_PASSWORDS_ENTRY, config_bool, config_strings, cracked_result,
    dedup_preserve, error_result, pause_action, progress_msg, queue_actions, running_result,
    wordlist_entry_identity,
};
use crate::tools::run_state::{RunHandle, RunShared};

type DefaultPasswords = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

const SAE_CAPTURE_TYPES: [CaptureType; 1] = [CaptureType::Sae];

pub struct SaeCpuCrackTool {
    captures_dir: PathBuf,
    settings: CpuCrackSettings,
    default_passwords: DefaultPasswords,
    runs: HashMap<String, RunHandle>,
}

fn ap_ssid_variants(job: &JobRecord, capture: &wifit3_storage::SaeCapture) -> Vec<String> {
    if !config_bool(job, "ap_ssid_passwords", true) || capture.ssid_bytes.is_none() {
        return Vec::new();
    }
    let ssid_bytes = capture.ssid_bytes.clone().unwrap_or_default();
    all_ssid_variants(&[(ssid_bytes, capture.bssid.clone())])
}

fn ssid_passwords_list(job: &JobRecord, ap_variants: &[String]) -> Vec<String> {
    let probed = ssid_passwords(&config_strings(job, "extra_passwords"));
    dedup_preserve(ap_variants.iter().cloned().chain(probed))
}

fn ssid_passwords_for(job: &JobRecord, queue: &CrackQueue) -> Vec<String> {
    if !queue.on_ssid_passwords() {
        return Vec::new();
    }
    let Some(stored) = read_sae_capture(Path::new(&job.capture_path)) else {
        return Vec::new();
    };
    ssid_passwords_list(job, &ap_ssid_variants(job, &stored))
}

impl SaeCpuCrackTool {
    pub fn new(captures_dir: impl Into<PathBuf>, settings: CpuCrackSettings) -> Self {
        let default_passwords: DefaultPasswords = Arc::new(|| {
            wifit3_crypto::default_passwords().iter().map(|value| (*value).to_string()).collect()
        });
        Self {
            captures_dir: captures_dir.into(),
            settings,
            default_passwords,
            runs: HashMap::new(),
        }
    }

    /// Test hook: replace the embedded default-passphrase source.
    pub fn set_default_passwords<F>(&mut self, source: F)
    where
        F: Fn() -> Vec<String> + Send + Sync + 'static,
    {
        self.default_passwords = Arc::new(source);
    }

    pub fn set_cpu_settings(&mut self, settings: CpuCrackSettings) {
        self.settings = settings;
    }

    pub fn auto_crack_config(&self) -> Option<BTreeMap<String, JobValue>> {
        let s = &self.settings;
        if s.wordlists.is_empty()
            && !s.default_passwords
            && !s.ap_ssid_passwords
            && !s.probed_ssid_passwords
        {
            return None;
        }
        let mut config = BTreeMap::new();
        config.insert(
            "wordlists".to_string(),
            JobValue::Array(s.wordlists.iter().map(|path| JobValue::from(path.clone())).collect()),
        );
        config.insert("default_passwords".to_string(), JobValue::from(s.default_passwords));
        config.insert("ap_ssid_passwords".to_string(), JobValue::from(s.ap_ssid_passwords));
        config.insert("probed_ssid_passwords".to_string(), JobValue::from(s.probed_ssid_passwords));
        Some(config)
    }

    pub fn launch(
        &mut self,
        job: &mut JobRecord,
        capture: &PersistedCapture,
    ) -> Result<(), String> {
        let requested = config_strings(job, "wordlists");
        let expanded = expand_wordlists(&requested);
        let mut wordlists: Vec<String> =
            expanded.iter().map(|path| path.to_string_lossy().into_owned()).collect();
        if !requested.is_empty() && wordlists.is_empty() {
            return Err(format!("Wordlist not found: {}", requested.join(", ")));
        }
        if config_bool(job, "default_passwords", false) {
            wordlists.insert(0, DEFAULT_PASSWORDS_ENTRY.to_string());
        }
        let wordlists = dedup_preserve(wordlists);
        let Some(stored) = read_sae_capture(Path::new(&capture.path)) else {
            return Err(format!("Not a readable SAE capture: {}", capture.path));
        };
        let identities = wordlists
            .iter()
            .map(|entry| wordlist_entry_identity(entry))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        let mut queue = CrackQueue {
            wordlists,
            ssid: capture.ssid.clone().unwrap_or_default(),
            bssid: capture.bssid.to_string(),
            capture_ids: vec![sae_capture_id(&stored)],
            identities,
            ..CrackQueue::default()
        };
        let ap_variants = ap_ssid_variants(job, &stored);
        if !ssid_passwords_list(job, &ap_variants).is_empty() {
            let slot = if config_bool(job, "default_passwords", false) { 1 } else { 0 };
            queue.ssid_passwords_index = Some(slot);
            let identity =
                if ap_variants.is_empty() { String::new() } else { ssid_variants_identity() };
            let position = (slot as usize).min(queue.identities.len());
            queue.identities.insert(position, identity);
        }
        if queue.entry_count() == 0 {
            return Err("No passwords to try: choose a wordlist or a password source".to_string());
        }
        self.start_wordlist(job, &mut queue, false)
    }

    pub fn poll_status(&mut self, job: &mut JobRecord, assume_dead: bool) -> ToolResult {
        let mut queue = CrackQueue::from_job(job);
        let (run_snapshot, run_alive) = match self.runs.get(&job.job_id) {
            Some(handle) => (Some(handle.snapshot()), handle.is_alive()),
            None => (None, false),
        };
        let mut keys = queue.keys.clone();
        if let Some(snapshot) = &run_snapshot {
            for key in &snapshot.keys {
                if !keys.contains(key) {
                    keys.push(key.clone());
                }
            }
        }
        if run_alive && !assume_dead {
            let snapshot = run_snapshot.expect("live run has a snapshot");
            queue.passwords_tried = snapshot.passwords_tried;
            queue.passwords_total = snapshot.passwords_total;
            queue.keys = keys.clone();
            queue.write_to(job);
            let percent = percent_of(snapshot.passwords_tried, snapshot.passwords_total);
            let state = if snapshot.unpaused { "Running" } else { "Paused" };
            let message = progress_msg(state, percent);
            let actions = self.running_actions(&queue, &message);
            let mut result = running_result(&message, Some(percent), &queue.label(), actions);
            result.keys = keys;
            return result;
        }
        if run_snapshot.is_none() && !assume_dead && !queue.stopped {
            if let Some(wordlist) = queue.current().map(str::to_string) {
                let expected = queue.identities.get(queue.index.max(0) as usize);
                let valid = if wordlist == DEFAULT_PASSWORDS_ENTRY {
                    queue.index >= 0
                        && expected.map(String::as_str)
                            == Some(crate::tools::cracker::DEFAULT_PASSWORDS_IDENTITY)
                } else {
                    let path = Path::new(&wordlist);
                    path.is_file()
                        && wordlist_identity(path).ok().as_deref() == expected.map(String::as_str)
                };
                if !valid {
                    return error_result(format!("Wordlist changed or missing: {wordlist}"));
                }
            }
            let percent = percent_of(queue.passwords_tried, queue.passwords_total);
            if let Err(error) = self.start_wordlist(job, &mut queue, true) {
                return error_result(error);
            }
            let message = progress_msg("Paused", percent);
            let actions = self.running_actions(&queue, &message);
            return running_result(&message, Some(percent), &queue.label(), actions);
        }
        let mut run = self.runs.remove(&job.job_id);
        let snapshot = run.as_ref().map(|handle| handle.snapshot());
        if let Some(handle) = run.as_mut() {
            handle.join_finished();
        }
        queue.keys = keys.clone();
        queue.write_to(job);
        if !keys.is_empty() {
            return cracked_result(&keys);
        }
        let exhausted = snapshot.as_ref().is_some_and(|s| s.exhausted);
        if let Some(result) = self.wordlist_ended(job, &mut queue, exhausted) {
            return result;
        }
        let reason = snapshot.and_then(|s| s.error);
        error_result(
            reason.unwrap_or_else(|| "sae_crack ended without recovering the key".to_string()),
        )
    }

    pub fn apply(&mut self, action: JobAction, job: &mut JobRecord) -> bool {
        <Self as Cracker<CrackQueue>>::apply_action(self, action, job)
    }
}

fn percent_of(tried: i64, total: i64) -> f64 {
    if total != 0 { tried as f64 / total as f64 * 100.0 } else { 0.0 }
}

impl Cracker<CrackQueue> for SaeCpuCrackTool {
    fn captures_dir(&self) -> &Path {
        &self.captures_dir
    }

    fn start_next_wordlist(
        &mut self,
        job: &mut JobRecord,
        queue: &mut CrackQueue,
    ) -> Result<(), String> {
        queue.passwords_tried = 0;
        queue.passwords_total = 0;
        self.advance_and_start(job, queue)
    }

    fn start_wordlist(
        &mut self,
        job: &mut JobRecord,
        queue: &mut CrackQueue,
        paused: bool,
    ) -> Result<(), String> {
        let capture_path = PathBuf::from(&job.capture_path);
        let wordlist = queue.current().map(PathBuf::from);
        let ssid_passwords = ssid_passwords_for(job, queue);
        let shared = RunShared::new(!paused, queue.passwords_tried, queue.passwords_total);
        let worker_shared = shared.clone();
        let defaults = self.default_passwords.clone();
        let label = queue.label();
        let thread = std::thread::Builder::new()
            .name(format!("sae_crack {label}"))
            .spawn(move || {
                sae_worker(worker_shared, capture_path, wordlist, ssid_passwords, defaults)
            })
            .map_err(|error| error.to_string())?;
        self.runs.insert(job.job_id.clone(), RunHandle::new(shared, thread));
        queue.write_to(job);
        tracing::info!("sae_crack running for {}", queue.label());
        Ok(())
    }

    fn request_stop(&mut self, job: &mut JobRecord, _queue: &mut CrackQueue) -> bool {
        self.live_run(&job.job_id).is_some_and(|shared| {
            shared.request_stop();
            true
        })
    }

    fn request_pause(&mut self, job: &JobRecord, _queue: &CrackQueue) -> bool {
        self.live_run(&job.job_id).is_some_and(|shared| {
            shared.set_paused();
            true
        })
    }

    fn request_resume(&mut self, job: &JobRecord, _queue: &CrackQueue) -> bool {
        self.live_run(&job.job_id).is_some_and(|shared| {
            shared.resume();
            true
        })
    }

    fn kill(&mut self, job: &JobRecord) {
        if let Some(run) = self.runs.get_mut(&job.job_id) {
            run.shared.request_stop();
            run.join();
        }
    }

    fn running_actions(&self, queue: &CrackQueue, progress_msg: &str) -> JobAction {
        queue_actions(queue.has_next()) | pause_action(progress_msg)
    }
}

impl SaeCpuCrackTool {
    fn live_run(&mut self, job_id: &str) -> Option<Arc<RunShared>> {
        self.runs.get(job_id).filter(|run| run.is_alive()).map(|run| run.shared.clone())
    }

    /// Test helper: block until the job's worker has exited (the baseline's
    /// `tool._runs[job_id].thread.join()`).
    pub fn join_run(&mut self, job_id: &str) {
        if let Some(run) = self.runs.get_mut(job_id) {
            run.join();
        }
    }

    /// Test helper: the actions a running crack offers at a progress message
    /// (the baseline's `_running_actions`).
    pub fn running_actions_for_test(
        &self,
        queue: &crate::tools::cracker::CrackQueue,
        progress_msg: &str,
    ) -> JobAction {
        <Self as Cracker<CrackQueue>>::running_actions(self, queue, progress_msg)
    }
}

fn sae_worker(
    shared: Arc<RunShared>,
    capture_path: PathBuf,
    wordlist: Option<PathBuf>,
    ssid_passwords: Vec<String>,
    defaults: DefaultPasswords,
) {
    if shared.wait_active() {
        return;
    }
    let Some(capture) = read_sae_capture(&capture_path) else {
        let name = capture_path
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default();
        shared.set_error(format!("Not a readable SAE capture: {name}"));
        return;
    };
    let Some(target) = sae_target(&capture) else {
        shared.set_error("Commit may not be crackable: click check in the Vault".to_string());
        return;
    };
    let passwords = match crate::tools::cracker::load_passwords(
        wordlist.as_deref(),
        &ssid_passwords,
        &*defaults,
    ) {
        Ok(passwords) => passwords,
        Err(error) => {
            shared.set_error(error);
            return;
        }
    };
    if shared.snapshot().passwords_total == 0 {
        shared.set_passwords_total_if_zero(passwords.len() as i64);
    }
    let tried = shared.snapshot().passwords_tried;
    if tried < 0 {
        shared.set_error("passwords_tried cannot be negative".to_string());
        return;
    }
    for passphrase in passwords.iter().skip(tried as usize) {
        if shared.wait_active() {
            return;
        }
        if passphrase_matches(&target, passphrase.as_bytes()) {
            shared.add_key(passphrase.clone());
            return;
        }
        shared.increment_tried();
    }
    shared.set_exhausted();
}

impl VaultTool for SaeCpuCrackTool {
    fn name(&self) -> &str {
        "sae_cpu_crack"
    }

    fn label(&self) -> &str {
        "SAE Crack"
    }

    fn description(&self) -> &str {
        "Built-in CPU cracker (SAE / WPA3)"
    }

    fn capabilities(&self) -> ToolCapability {
        ToolCapability::KILLABLE | ToolCapability::SINGLETON | ToolCapability::ADOPTABLE
    }

    fn capture_types(&self) -> &[CaptureType] {
        &SAE_CAPTURE_TYPES
    }

    fn can_crack(&self, _lines: &[Hc22000Line]) -> bool {
        false
    }

    fn launch(&mut self, job: &mut JobRecord, capture: &PersistedCapture) -> Result<(), String> {
        SaeCpuCrackTool::launch(self, job, capture)
    }

    fn poll_status(
        &mut self,
        job: &mut JobRecord,
        assume_dead: bool,
    ) -> Result<ToolResult, String> {
        Ok(SaeCpuCrackTool::poll_status(self, job, assume_dead))
    }

    fn auto_crack_config(&self) -> Option<BTreeMap<String, JobValue>> {
        SaeCpuCrackTool::auto_crack_config(self)
    }

    fn apply(&mut self, action: JobAction, job: &mut JobRecord) -> bool {
        SaeCpuCrackTool::apply(self, action, job)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    use wifit3_crypto::passwords::all_ssid_variants;
    use wifit3_crypto::sae::{
        SaePoint, derive_pt, derive_pwe_from_pt, derive_pwe_hunting_and_pecking, point_multiply,
        point_negate,
    };
    use wifit3_crypto::state_search::{rand_and_mask, scalar_of};
    use wifit3_protocol::mac::str_to_mac;
    use wifit3_storage::exhaustion::read_exhaustion;
    use wifit3_storage::meta::MetaStore;
    use wifit3_storage::sae_capture::{read_sae_capture, sae_capture_id, write_sae_capture};
    use wifit3_storage::sae_recovery::store_recovered_state;
    use wifit3_types::dot11::SaeCommitStatus;
    use wifit3_types::models::{CaptureType, ToolName, ToolStatus};
    use wifit3_types::newtypes::{Bssid, Timestamp};

    const STATE: u32 = 0x1e1b_b039;
    const BSSID: &str = "02:00:00:00:00:01";
    const CLIENT: &str = "02:00:00:00:00:02";
    const SSID: &[u8] = b"example";
    const PASSPHRASE: &str = "password";

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir()
            .join(format!("wifit3-vault-sae-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn capture_with_pwe(status: u16, passphrase: &str) -> wifit3_storage::SaeCapture {
        let (rand, mask) = rand_and_mask(STATE);
        let mac_a = str_to_mac(BSSID).unwrap();
        let mac_b = str_to_mac(CLIENT).unwrap();
        let pwe = if status == 126 {
            derive_pwe_from_pt(
                Some(&derive_pt(passphrase.as_bytes(), SSID).unwrap()),
                &mac_a,
                &mac_b,
            )
            .unwrap()
        } else {
            derive_pwe_hunting_and_pecking(passphrase.as_bytes(), &mac_a, &mac_b).unwrap()
        };
        let element = point_negate(&point_multiply(&mask, Some(&pwe)).unwrap()).unwrap();
        let mut capture = wifit3_storage::SaeCapture {
            bssid: BSSID.to_string(),
            ssid: Some("example".to_string()),
            ssid_bytes: Some(SSID.to_vec()),
            client_mac: CLIENT.to_string(),
            method: SaeCommitStatus::from_u16(status).unwrap(),
            group: 19,
            captured_at: 1_765_900_000,
            scalar: scalar_of(&rand, &mask),
            element_x: element.x,
            element_y: element.y,
            lfsr_state: None,
            mask: None,
            pwe_x: None,
            pwe_y: None,
        };
        assert!(store_recovered_state(&mut capture, STATE));
        capture
    }

    fn capture_record(path: &str) -> PersistedCapture {
        PersistedCapture {
            capture_type: CaptureType::Sae,
            timestamp: Timestamp::new(1_765_900_000),
            path: path.to_string(),
            bssid: Bssid::parse(BSSID).unwrap(),
            value: None,
            ssid: Some("example".to_string()),
            pin: None,
            ssid_bytes: None,
        }
    }

    fn job_for(dir: &Path, status: u16, words: &[&str]) -> (JobRecord, PersistedCapture) {
        let capture_path = dir.join("example_02-00-00-00-00-01_1765900000_sae.json");
        write_sae_capture(&capture_with_pwe(status, PASSPHRASE), &capture_path).unwrap();
        let wordlist = dir.join("words.txt");
        std::fs::write(
            &wordlist,
            words.iter().map(|word| format!("{word}\n")).collect::<String>().as_bytes(),
        )
        .unwrap();
        let mut config = BTreeMap::new();
        config.insert(
            "wordlists".to_string(),
            JobValue::Array(vec![JobValue::String(wordlist.to_string_lossy().into_owned())]),
        );
        config.insert("processes".to_string(), JobValue::Int(1));
        config.insert("ap_ssid_passwords".to_string(), JobValue::Bool(false));
        let mut job = JobRecord::new(
            "sae_cpu_crack_example_1",
            ToolName::SaeCpuCrack.as_str(),
            capture_path.to_string_lossy().into_owned(),
            "",
            ToolStatus::Queued,
            "",
        );
        job.config = config;
        (job, capture_record(&capture_path.to_string_lossy()))
    }

    fn run_to_completion(tool: &mut SaeCpuCrackTool, job: &mut JobRecord) -> ToolResult {
        for _ in 0..10 {
            tool.join_run(&job.job_id);
            let result = tool.poll_status(job, false);
            if result.status != ToolStatus::Running {
                return result;
            }
        }
        panic!("the job never settled");
    }

    struct StubVault;
    impl wifit3_storage::VaultAccess for StubVault {
        fn all_captures(&self) -> Vec<PersistedCapture> {
            Vec::new()
        }
        fn ap_state(&mut self, bssid: &str) -> wifit3_storage::ApState {
            wifit3_storage::ApState {
                bssid: bssid.to_string(),
                ssids: Vec::new(),
                ssid_bytes: None,
                hashlines: Vec::new(),
                keys: Vec::new(),
                status: wifit3_storage::PasswordStatus::NotCracked,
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
        fn save_wpa_psk(
            &mut self,
            _ssid: Option<&str>,
            _bssid: &str,
            _psk: &str,
            _manual: bool,
            _ssid_bytes: Option<&[u8]>,
        ) -> wifit3_types::Result<Option<wifit3_storage::SaveResult>> {
            Ok(None)
        }
        fn propagate_verified_psk(
            &mut self,
            _source_bssid: &str,
            _source_ssid: Option<&str>,
            _psk: &str,
        ) -> wifit3_types::Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn notify_changed(&mut self, _bssid: Option<&str>) {}
    }

    #[test]
    fn the_tool_is_never_offered_for_hashlines() {
        let tool = SaeCpuCrackTool::new(temp_dir("types"), CpuCrackSettings::default());
        assert_eq!(tool.capture_types(), [CaptureType::Sae]);
        assert!(!tool.can_crack(&[]));
    }

    #[test]
    fn it_is_registered_with_the_job_manager() {
        let mut config = wifit3_storage::Config::default();
        config.captures_dir = temp_dir("registered").to_string_lossy().into_owned();
        let manager = crate::manager::JobManager::new(StubVault, config);
        let tool = manager.tool("sae_cpu_crack").expect("sae tool registered");
        assert_eq!(tool.capture_types(), [CaptureType::Sae]);
    }

    #[test]
    fn a_stored_pwe_cracks() {
        for status in [126u16, 0] {
            let dir = temp_dir(&format!("pwe-{status}"));
            let (mut job, capture) =
                job_for(&dir, status, &["letmein11", "hunter222", PASSPHRASE, "nope1234"]);
            let mut tool = SaeCpuCrackTool::new(&dir, CpuCrackSettings::default());
            tool.launch(&mut job, &capture).expect("launch");
            let result = run_to_completion(&mut tool, &mut job);
            assert_eq!(result.status, ToolStatus::Success, "status {status}");
            assert_eq!(result.keys, vec![PASSPHRASE.to_string()]);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn an_exhausted_wordlist_reports_not_found() {
        let dir = temp_dir("sae-exhausted");
        let (mut job, capture) = job_for(&dir, 126, &["letmein11", "hunter222", "nope1234"]);
        let mut tool = SaeCpuCrackTool::new(&dir, CpuCrackSettings::default());
        tool.launch(&mut job, &capture).expect("launch");
        let result = run_to_completion(&mut tool, &mut job);
        assert_eq!(result.status, ToolStatus::Failure);
        assert!(result.keys.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_old_capture_without_a_pwe_ends_with_an_error() {
        let dir = temp_dir("sae-old");
        let (mut job, capture) = job_for(&dir, 126, &[PASSPHRASE]);
        let mut stored = read_sae_capture(Path::new(&job.capture_path)).unwrap();
        stored.lfsr_state = None;
        stored.mask = None;
        stored.pwe_x = None;
        stored.pwe_y = None;
        write_sae_capture(&stored, Path::new(&job.capture_path)).unwrap();
        let mut tool = SaeCpuCrackTool::new(&dir, CpuCrackSettings::default());
        tool.launch(&mut job, &capture).expect("launch");
        let result = run_to_completion(&mut tool, &mut job);
        assert_eq!(result.status, ToolStatus::Error);
        assert_eq!(
            result.value.as_deref(),
            Some("Commit may not be crackable: click check in the Vault")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launching_on_a_file_that_is_not_a_capture_is_refused() {
        let dir = temp_dir("sae-not-capture");
        let (mut job, capture) = job_for(&dir, 126, &[PASSPHRASE]);
        std::fs::write(&job.capture_path, "{}").unwrap();
        let tool = SaeCpuCrackTool::new(&dir, CpuCrackSettings::default());
        let mut tool = tool;
        let error = tool.launch(&mut job, &capture).unwrap_err();
        assert!(error.contains("Not a readable SAE capture"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_running_crack_can_be_paused_and_skipped() {
        let tool = SaeCpuCrackTool::new(temp_dir("sae-actions"), CpuCrackSettings::default());
        let queue = CrackQueue {
            wordlists: vec!["a".to_string(), "b".to_string()],
            identities: vec![String::new(), String::new()],
            ..CrackQueue::default()
        };
        let actions = tool.running_actions_for_test(&queue, "Running (3.00%)");
        assert!(actions.contains(JobAction::PAUSE));
        assert!(actions.contains(JobAction::SKIP));
    }

    #[test]
    fn the_aps_own_ssid_variants_are_tried_without_any_wordlist() {
        let dir = temp_dir("sae-variants");
        let variant = all_ssid_variants(&[(SSID.to_vec(), BSSID.to_string())]).remove(0);
        let capture_path = dir.join("example_02-00-00-00-00-01_1765900000_sae.json");
        write_sae_capture(&capture_with_pwe(0, &variant), &capture_path).unwrap();
        let mut config = BTreeMap::new();
        config.insert("wordlists".to_string(), JobValue::Array(Vec::new()));
        config.insert("processes".to_string(), JobValue::Int(1));
        config.insert("ap_ssid_passwords".to_string(), JobValue::Bool(true));
        let mut job = JobRecord::new(
            "sae_variants_1",
            ToolName::SaeCpuCrack.as_str(),
            capture_path.to_string_lossy().into_owned(),
            "",
            ToolStatus::Queued,
            "",
        );
        job.config = config;
        let capture = capture_record(&capture_path.to_string_lossy());
        let mut tool = SaeCpuCrackTool::new(&dir, CpuCrackSettings::default());
        tool.launch(&mut job, &capture).expect("launch");
        let result = run_to_completion(&mut tool, &mut job);
        assert_eq!(result.status, ToolStatus::Success);
        assert_eq!(result.keys, vec![variant]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_wordlist_and_no_password_source_is_refused() {
        let dir = temp_dir("sae-no-source");
        let (mut job, capture) = job_for(&dir, 126, &[PASSPHRASE]);
        let mut config = BTreeMap::new();
        config.insert("wordlists".to_string(), JobValue::Array(Vec::new()));
        config.insert("ap_ssid_passwords".to_string(), JobValue::Bool(false));
        job.config = config;
        let mut tool = SaeCpuCrackTool::new(&dir, CpuCrackSettings::default());
        let error = tool.launch(&mut job, &capture).unwrap_err();
        assert!(error.contains("No passwords to try"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_exhausted_wordlist_is_recorded_against_the_commit() {
        let dir = temp_dir("sae-record");
        let (mut job, capture) = job_for(&dir, 126, &["letmein11", "hunter222"]);
        let mut tool = SaeCpuCrackTool::new(&dir, CpuCrackSettings::default());
        tool.launch(&mut job, &capture).expect("launch");
        assert_eq!(run_to_completion(&mut tool, &mut job).status, ToolStatus::Failure);

        let stored = read_sae_capture(Path::new(&job.capture_path)).unwrap();
        let metas = MetaStore::new(&dir).read_bssid_metas(BSSID);
        let config = wifit3_storage::Config::default();
        let exhausted = read_exhaustion(&config, &metas, &[sae_capture_id(&stored)]);
        assert_eq!(
            exhausted.values().map(|entry| entry.exhausted_hashlines).collect::<Vec<_>>(),
            vec![1]
        );
        assert!(read_exhaustion(&config, &metas, &["0".repeat(16)]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(dead_code)]
    fn _point_type(_: &SaePoint) {}
}
