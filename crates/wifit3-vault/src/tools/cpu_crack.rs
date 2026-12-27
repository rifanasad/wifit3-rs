//! Built-in CPU cracker for WPA/WPA2/PMKID hashlines (`vault/tools/cpu_crack.py`).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use wifit3_crypto::hc22000_format::Hc22000Line;
use wifit3_crypto::passwords::{expand_wordlists, ssid_passwords};
use wifit3_storage::config::CpuCrackSettings;
use wifit3_storage::exhaustion::{capture_hashline_ids, ssid_variants_identity, wordlist_identity};
use wifit3_types::models::{
    HASHLINE_CAPTURE_TYPES, JobAction, JobRecord, JobValue, PersistedCapture, ToolCapability,
    ToolResult, ToolStatus,
};

use crate::tools::base::{VaultTool, require_hashlines};
use crate::tools::cracker::{
    CrackQueue, Cracker, DEFAULT_PASSWORDS_ENTRY, DEFAULT_PASSWORDS_IDENTITY, LinesByEssid,
    config_bool, config_strings, cracked_result, dedup_preserve, error_result, pause_action,
    progress_msg, queue_actions, running_result, wordlist_entry_identity,
};
use crate::tools::run_state::{RunHandle, RunShared};

type DerivePmk = Arc<dyn Fn(&str, &[u8]) -> Vec<u8> + Send + Sync>;
type DefaultPasswords = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

pub struct CpuCrackTool {
    captures_dir: PathBuf,
    settings: CpuCrackSettings,
    derive_pmk: DerivePmk,
    default_passwords: DefaultPasswords,
    runs: HashMap<String, RunHandle>,
}

fn ap_ssid_variants(job: &JobRecord) -> Vec<String> {
    if !config_bool(job, "ap_ssid_passwords", true) {
        return Vec::new();
    }
    crate::tools::cracker::capture_ssid_variants(&job.hashlines_path)
}

fn ssid_passwords_list(job: &JobRecord, ap_ssid_variants: &[String]) -> Vec<String> {
    let probed = ssid_passwords(&config_strings(job, "extra_passwords"));
    dedup_preserve(ap_ssid_variants.iter().cloned().chain(probed))
}

impl CpuCrackTool {
    pub fn new(captures_dir: impl Into<PathBuf>, settings: CpuCrackSettings) -> Self {
        let derive_pmk: DerivePmk =
            Arc::new(|psk: &str, ssid: &[u8]| wifit3_protocol::wpa::derive_pmk(psk, ssid));
        let default_passwords: DefaultPasswords = Arc::new(|| {
            wifit3_crypto::default_passwords().iter().map(|value| (*value).to_string()).collect()
        });
        Self {
            captures_dir: captures_dir.into(),
            settings,
            derive_pmk,
            default_passwords,
            runs: HashMap::new(),
        }
    }

    /// Test hook: replace the PMK derivation used by the worker thread.
    pub fn set_derive_pmk<F>(&mut self, derive: F)
    where
        F: Fn(&str, &[u8]) -> Vec<u8> + Send + Sync + 'static,
    {
        self.derive_pmk = Arc::new(derive);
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
        require_hashlines(&job.hashlines_path)?;
        let identities = wordlists
            .iter()
            .map(|entry| wordlist_entry_identity(entry))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        let mut queue = CrackQueue {
            wordlists,
            ssid: capture.ssid.clone().unwrap_or_default(),
            bssid: capture.bssid.to_string(),
            capture_ids: capture_hashline_ids(Path::new(&job.hashlines_path)),
            identities,
            ..CrackQueue::default()
        };
        let ap_variants = ap_ssid_variants(job);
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
                        && expected.map(String::as_str) == Some(DEFAULT_PASSWORDS_IDENTITY)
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
            // Reap the finished worker (detached when a dead run is forced via
            // `assume_dead`, matching the baseline's daemon-thread pop).
            handle.join_finished();
        }
        queue.keys = keys.clone();
        queue.write_to(job);
        if !keys.is_empty() && snapshot.as_ref().is_some_and(|s| s.lines_empty) {
            return cracked_result(&keys);
        }
        let exhausted = snapshot.as_ref().is_some_and(|s| s.exhausted);
        let ended = self.wordlist_ended(job, &mut queue, exhausted);
        if !keys.is_empty()
            && (ended.is_none() || ended.as_ref().is_some_and(|r| r.status == ToolStatus::Failure))
        {
            return cracked_result(&keys);
        }
        if let Some(mut result) = ended {
            result.keys = keys;
            return result;
        }
        let reason = snapshot.and_then(|s| s.error);
        error_result(
            reason.unwrap_or_else(|| "cpu_crack ended without recovering the key".to_string()),
        )
    }

    pub fn apply(&mut self, action: JobAction, job: &mut JobRecord) -> bool {
        <Self as Cracker<CrackQueue>>::apply_action(self, action, job)
    }
}

fn percent_of(tried: i64, total: i64) -> f64 {
    if total != 0 { tried as f64 / total as f64 * 100.0 } else { 0.0 }
}

impl Cracker<CrackQueue> for CpuCrackTool {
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
        let mut lines = LinesByEssid::from_hashlines(&job.hashlines_path)?;
        for key in &queue.keys {
            lines.remove_cracked(key, &*self.derive_pmk);
        }
        let wordlist = queue.current().map(PathBuf::from);
        let ssid_passwords = if queue.on_ssid_passwords() {
            ssid_passwords_list(job, &ap_ssid_variants(job))
        } else {
            Vec::new()
        };
        let shared = RunShared::new(!paused, queue.passwords_tried, queue.passwords_total);
        shared.set_lines_empty(lines.is_empty());
        let worker_shared = shared.clone();
        let derive = self.derive_pmk.clone();
        let defaults = self.default_passwords.clone();
        let label = queue.label();
        let thread = std::thread::Builder::new()
            .name(format!("cpu_crack {label}"))
            .spawn(move || {
                crack_worker(worker_shared, wordlist, ssid_passwords, lines, derive, defaults)
            })
            .map_err(|error| error.to_string())?;
        self.runs.insert(job.job_id.clone(), RunHandle::new(shared, thread));
        queue.write_to(job);
        tracing::info!("cpu_crack running for {}", queue.label());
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
        if queue.stopped || queue.skipping_wordlist {
            return JobAction::STOP;
        }
        queue_actions(queue.has_next()) | pause_action(progress_msg)
    }
}

impl CpuCrackTool {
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
}

fn crack_worker(
    shared: Arc<RunShared>,
    wordlist: Option<PathBuf>,
    ssid_passwords: Vec<String>,
    mut lines: LinesByEssid,
    derive: DerivePmk,
    defaults: DefaultPasswords,
) {
    if shared.wait_active() {
        return;
    }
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
    let snapshot = shared.snapshot();
    if snapshot.passwords_total == 0 {
        shared.set_passwords_total_if_zero(passwords.len() as i64);
    }
    let tried = shared.snapshot().passwords_tried;
    if tried < 0 {
        shared.set_error("passwords_tried cannot be negative".to_string());
        return;
    }
    for psk in passwords.iter().skip(tried as usize) {
        if shared.wait_active() {
            return;
        }
        if lines.remove_cracked(psk, &*derive) {
            shared.add_key(psk.clone());
            if lines.is_empty() {
                shared.set_lines_empty(true);
                return;
            }
        }
        shared.increment_tried();
    }
    shared.set_exhausted();
    shared.set_lines_empty(lines.is_empty());
}

impl VaultTool for CpuCrackTool {
    fn name(&self) -> &str {
        "cpu_crack"
    }

    fn label(&self) -> &str {
        "CPU Crack"
    }

    fn description(&self) -> &str {
        "Built-in CPU cracker (WPA/WPA2/PMKID)"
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
        CpuCrackTool::launch(self, job, capture)
    }

    fn poll_status(
        &mut self,
        job: &mut JobRecord,
        assume_dead: bool,
    ) -> Result<ToolResult, String> {
        Ok(CpuCrackTool::poll_status(self, job, assume_dead))
    }

    fn auto_crack_config(&self) -> Option<BTreeMap<String, JobValue>> {
        CpuCrackTool::auto_crack_config(self)
    }

    fn apply(&mut self, action: JobAction, job: &mut JobRecord) -> bool {
        CpuCrackTool::apply(self, action, job)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use wifit3_crypto::hc22000_format::{parse_hc22000, pmkid_hashline};
    use wifit3_crypto::passwords::ssid_passwords;
    use wifit3_protocol::eapol::eapol_key;
    use wifit3_protocol::wpa::{
        KCK_LEN, derive_ptk, derive_ptk_sha256, eapol_mic, eapol_mic_aes_cmac, eapol_mic_hmac_md5,
    };
    use wifit3_protocol::wpa_psk::{pmkid, sha256_pmkid};
    use wifit3_storage::exhaustion::{capture_hashline_ids, read_exhaustion, wordlist_identity};
    use wifit3_storage::meta::MetaStore;
    use wifit3_types::models::handshake::{EapolHandshake, Handshake};
    use wifit3_types::newtypes::{Bssid, MacAddress, Timestamp};

    // hashcat wiki example_hashes, mode 22000 (password "hashcat!", essid "hashcat-essid").
    const HASHCAT_PMKID_LINE: &str = "WPA*01*4d4fe7aac3a2cecab195321ceb99a7d0*fc690c158264*f4747f87f9f4*686173686361742d6573736964***";
    const UNCRACKABLE_PMKID_LINE: &str = "WPA*01*00000000000000000000000000000000*fc690c158264*f4747f87f9f4*686173686361742d6573736964***";
    // ESSID "ab": too short for any numbered SSID variant, so it has only a few dozen.
    const UNCRACKABLE_SHORT_ESSID_LINE: &str =
        "WPA*01*00000000000000000000000000000000*fc690c158264*f4747f87f9f4*6162***";

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir()
            .join(format!("wifit3-vault-cpu-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_file(dir: &Path, name: &str, content: &str) -> String {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn new_tool(dir: &Path) -> CpuCrackTool {
        CpuCrackTool::new(dir, CpuCrackSettings::default())
    }

    fn capture_for(path: &str) -> PersistedCapture {
        PersistedCapture {
            capture_type: wifit3_types::models::CaptureType::Pmkid,
            timestamp: Timestamp::new(0),
            path: path.to_string(),
            bssid: Bssid::parse("fc:69:0c:15:82:64").unwrap(),
            value: None,
            ssid: None,
            pin: None,
            ssid_bytes: None,
        }
    }

    fn launch_job(
        tool: &mut CpuCrackTool,
        dir: &Path,
        hashlines: &[&str],
        wordlists: &[Vec<&str>],
        job_id: &str,
        extra_passwords: Option<&[&str]>,
        ap_ssid_passwords: bool,
    ) -> JobRecord {
        let capture_path = write_file(
            dir,
            &format!("{job_id}.hc22000"),
            &hashlines.iter().map(|line| format!("{line}\n")).collect::<String>(),
        );
        let paths: Vec<String> = wordlists
            .iter()
            .enumerate()
            .map(|(index, words)| {
                write_file(
                    dir,
                    &format!("{job_id}_words{index}.txt"),
                    &words.iter().map(|word| format!("{word}\n")).collect::<String>(),
                )
            })
            .collect();
        let mut config = BTreeMap::new();
        config.insert(
            "wordlists".to_string(),
            JobValue::Array(paths.into_iter().map(JobValue::String).collect()),
        );
        config.insert("ap_ssid_passwords".to_string(), JobValue::Bool(ap_ssid_passwords));
        if let Some(extra) = extra_passwords {
            config.insert(
                "extra_passwords".to_string(),
                JobValue::Array(
                    extra.iter().map(|word| JobValue::String((*word).to_string())).collect(),
                ),
            );
        }
        let mut job = JobRecord::new(
            job_id,
            "cpu_crack",
            capture_path.clone(),
            capture_path,
            ToolStatus::Running,
            "",
        );
        job.config = config;
        let capture = capture_for(&job.capture_path);
        tool.launch(&mut job, &capture).expect("launch");
        job
    }

    fn launch_with(
        tool: &mut CpuCrackTool,
        dir: &Path,
        hashlines: &[&str],
        config: BTreeMap<String, JobValue>,
    ) -> JobRecord {
        let capture_path = write_file(
            dir,
            "sources.hc22000",
            &hashlines.iter().map(|line| format!("{line}\n")).collect::<String>(),
        );
        let mut job = JobRecord::new(
            "sources",
            "cpu_crack",
            capture_path.clone(),
            capture_path,
            ToolStatus::Running,
            "",
        );
        let mut full = BTreeMap::new();
        full.insert("wordlists".to_string(), JobValue::Array(Vec::new()));
        full.extend(config);
        job.config = full;
        let capture = capture_for(&job.capture_path);
        tool.launch(&mut job, &capture).expect("launch");
        job
    }

    fn poll_finished(tool: &mut CpuCrackTool, job: &mut JobRecord) -> ToolResult {
        tool.join_run(&job.job_id);
        tool.poll_status(job, false)
    }

    struct Gate {
        entered: bool,
        released: bool,
    }

    fn gate_pmk(tool: &mut CpuCrackTool) -> GateArc {
        let gate = Arc::new((
            std::sync::Mutex::new(Gate { entered: false, released: false }),
            std::sync::Condvar::new(),
        ));
        let shared = gate.clone();
        tool.set_derive_pmk(move |psk, ssid| {
            {
                let (lock, cv) = &*shared;
                let mut state = lock.lock().unwrap();
                state.entered = true;
                cv.notify_all();
                while !state.released {
                    state = cv.wait(state).unwrap();
                }
            }
            wifit3_protocol::wpa::derive_pmk(psk, ssid)
        });
        gate
    }

    type GateArc = Arc<(std::sync::Mutex<Gate>, std::sync::Condvar)>;

    fn wait_entered(gate: &GateArc) -> bool {
        let (lock, cv) = &**gate;
        let mut state = lock.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !state.entered {
            let (next, timeout) =
                cv.wait_timeout(state, deadline.saturating_duration_since(Instant::now())).unwrap();
            state = next;
            if timeout.timed_out() {
                return false;
            }
        }
        true
    }

    fn release(gate: &GateArc) {
        let (lock, cv) = &**gate;
        let mut state = lock.lock().unwrap();
        state.released = true;
        cv.notify_all();
    }

    type SpyCalls = Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;

    struct Spy {
        calls: SpyCalls,
    }

    fn spy_pmk(tool: &mut CpuCrackTool) -> Spy {
        let calls: SpyCalls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shared = calls.clone();
        tool.set_derive_pmk(move |psk, ssid| {
            shared.lock().unwrap().push((psk.to_string(), ssid.to_vec()));
            wifit3_protocol::wpa::derive_pmk(psk, ssid)
        });
        Spy { calls }
    }

    fn capture_exhaustion(job: &JobRecord, dir: &Path) -> std::collections::BTreeSet<String> {
        let metas = MetaStore::new(dir).read_bssid_metas("fc:69:0c:15:82:64");
        let config = wifit3_storage::Config::default();
        read_exhaustion(&config, &metas, &capture_hashline_ids(Path::new(&job.capture_path)))
            .into_keys()
            .collect()
    }

    #[test]
    fn cpu_crack_can_crack_any_hashlines_but_not_none() {
        let tool = new_tool(&temp_dir("can"));
        assert!(tool.can_crack(&[parse_hc22000(HASHCAT_PMKID_LINE).unwrap()]));
        assert!(!tool.can_crack(&[]));
    }

    #[test]
    fn cpu_crack_corrects_an_anonce_for_every_key_version() {
        for key_descriptor_version in [1u16, 2, 3] {
            let dir = temp_dir(&format!("kdv{key_descriptor_version}"));
            let ssid = b"nonce-net";
            let password = "nonce-secret";
            let pmk = wifit3_protocol::wpa::derive_pmk(password, ssid);
            let mac_ap: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
            let mac_sta: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
            let snonce: Vec<u8> = vec![0x5b; 32];
            let true_anonce: Vec<u8> = [&[0xa0; 28][..], &1000u32.to_be_bytes()].concat();
            let stored: Vec<u8> = [&[0xa0; 28][..], &1001u32.to_be_bytes()].concat();
            let frame =
                eapol_key(0x0108 | key_descriptor_version, 0, 1, &snonce, &[], &[0u8; 16]).unwrap();
            let (kck, mic) = match key_descriptor_version {
                1 => (
                    derive_ptk(&pmk, &mac_ap, &mac_sta, &true_anonce, &snonce, KCK_LEN),
                    eapol_mic_hmac_md5(
                        &derive_ptk(&pmk, &mac_ap, &mac_sta, &true_anonce, &snonce, KCK_LEN),
                        &frame,
                    ),
                ),
                2 => (
                    derive_ptk(&pmk, &mac_ap, &mac_sta, &true_anonce, &snonce, KCK_LEN),
                    eapol_mic(
                        &derive_ptk(&pmk, &mac_ap, &mac_sta, &true_anonce, &snonce, KCK_LEN),
                        &frame,
                    ),
                ),
                _ => (
                    derive_ptk_sha256(&pmk, &mac_ap, &mac_sta, &true_anonce, &snonce, KCK_LEN),
                    eapol_mic_aes_cmac(
                        &derive_ptk_sha256(&pmk, &mac_ap, &mac_sta, &true_anonce, &snonce, KCK_LEN),
                        &frame,
                    )
                    .unwrap(),
                ),
            };
            let _ = kck;
            let line = format!(
                "WPA*02*{}*{}*{}*{}*{}*{}*80",
                hex(&mic),
                hex(&mac_ap),
                hex(&mac_sta),
                hex(ssid),
                hex(&stored),
                hex(&frame),
            );

            let mut tool = new_tool(&dir);
            let mut job = launch_job(
                &mut tool,
                &dir,
                &[line.as_str()],
                &[vec!["wrong-password", password]],
                "job",
                None,
                false,
            );
            let result = poll_finished(&mut tool, &mut job);
            assert_eq!(result.keys, vec![password.to_string()], "KDV {key_descriptor_version}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn cpu_crack_finds_a_stored_psk_sha256_pmkid() {
        let dir = temp_dir("sha256");
        let ssid = "sha256-net";
        let pmk = wifit3_protocol::wpa::derive_pmk("sha256-secret", ssid.as_bytes());
        let mut hs = EapolHandshake::new(
            Bssid::parse("11:22:33:44:55:66").unwrap(),
            MacAddress::parse("aa:bb:cc:dd:ee:ff").unwrap(),
        );
        hs.pmkid = Some(sha256_pmkid(
            &pmk,
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
            &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        ));
        hs.pmkid_akm = Some(6);
        let line = pmkid_hashline(ssid.as_bytes(), &Handshake::from(hs.clone())).unwrap();
        assert!(line.ends_with("***03"));

        let mut tool = new_tool(&dir);
        let mut job = launch_job(
            &mut tool,
            &dir,
            &[line.as_str()],
            &[vec!["nope", "sha256-secret"]],
            "job",
            None,
            false,
        );
        let result = poll_finished(&mut tool, &mut job);
        assert_eq!(result.keys, vec!["sha256-secret".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cpu_crack_finds_the_hashcat_example_key() {
        let dir = temp_dir("hashcat-example");
        let mut tool = new_tool(&dir);
        let mut job = launch_job(
            &mut tool,
            &dir,
            &[HASHCAT_PMKID_LINE],
            &[vec!["wrongpass1", "hashcat!"]],
            "job",
            None,
            false,
        );
        let result = poll_finished(&mut tool, &mut job);
        assert_eq!(result.status, ToolStatus::Success);
        assert_eq!(result.value.as_deref(), Some("Cracked! Keys: hashcat!"));
        assert_eq!(result.keys, vec!["hashcat!".to_string()]);
        assert_eq!(result.percent, Some(100.0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cpu_crack_reports_not_found_once_the_wordlist_is_exhausted() {
        let dir = temp_dir("not-found");
        let mut tool = new_tool(&dir);
        let mut job = launch_job(
            &mut tool,
            &dir,
            &[HASHCAT_PMKID_LINE],
            &[vec!["wrongpass1", "wrongpass2"]],
            "job",
            None,
            false,
        );
        let result = poll_finished(&mut tool, &mut job);
        assert_eq!(result.status, ToolStatus::Failure);
        assert_eq!(result.value.as_deref(), Some("job_words0.txt"));
        assert_eq!(result.percent, Some(100.0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cpu_crack_moves_on_to_the_next_wordlist() {
        let dir = temp_dir("moves-on");
        let mut tool = new_tool(&dir);
        let mut job = launch_job(
            &mut tool,
            &dir,
            &[HASHCAT_PMKID_LINE],
            &[vec!["wrongpass1"], vec!["hashcat!"]],
            "job",
            None,
            false,
        );
        let moved_on = poll_finished(&mut tool, &mut job);
        assert_eq!(moved_on.status, ToolStatus::Running);
        assert!(moved_on.value.as_deref().unwrap().ends_with(" · job_words1.txt (2/2)"));
        assert_eq!(moved_on.percent, None);
        assert_eq!(moved_on.detail, "job_words1.txt (2/2)");
        let result = poll_finished(&mut tool, &mut job);
        assert_eq!(result.status, ToolStatus::Success);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cpu_crack_tries_probed_ssid_variants_before_the_wordlist() {
        let dir = temp_dir("probed");
        let probed_ssid = "CafeGuest";
        let psk = "CafeGuest123";
        let mac_ap: [u8; 6] = [0xfc, 0x69, 0x0c, 0x15, 0x82, 0x64];
        let mac_sta: [u8; 6] = [0xf4, 0x74, 0x7f, 0x87, 0xf9, 0xf4];
        let essid = b"hashcat-essid";
        let pmkid_value = pmkid(&wifit3_protocol::wpa::derive_pmk(psk, essid), &mac_ap, &mac_sta);
        let line = format!(
            "WPA*01*{}*{}*{}*{}***",
            hex(&pmkid_value),
            hex(&mac_ap),
            hex(&mac_sta),
            hex(essid)
        );

        let mut tool = new_tool(&dir);
        let spy = spy_pmk(&mut tool);
        let mut job = launch_job(
            &mut tool,
            &dir,
            &[line.as_str()],
            &[vec!["wrongpass1"]],
            "job",
            Some(&[probed_ssid]),
            false,
        );
        let result = poll_finished(&mut tool, &mut job);
        assert_eq!(result.value.as_deref(), Some(format!("Cracked! Keys: {psk}").as_str()));

        let tried: Vec<String> =
            spy.calls.lock().unwrap().iter().map(|(psk, _)| psk.clone()).collect();
        let expected = ssid_passwords(&[probed_ssid.to_string()]);
        let stop = expected.iter().position(|value| value == psk).unwrap();
        assert_eq!(tried, expected[..=stop]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cpu_crack_derives_one_pmk_per_password_and_essid() {
        let dir = temp_dir("one-pmk");
        let mut tool = new_tool(&dir);
        let spy = spy_pmk(&mut tool);
        let mut first = launch_job(
            &mut tool,
            &dir,
            &[HASHCAT_PMKID_LINE, UNCRACKABLE_PMKID_LINE],
            &[vec!["wrongpass1"]],
            "first",
            None,
            false,
        );
        assert_eq!(poll_finished(&mut tool, &mut first).status, ToolStatus::Failure);
        let calls = spy.calls.lock().unwrap();
        let distinct: std::collections::BTreeSet<_> = calls.iter().cloned().collect();
        assert_eq!(calls.len(), distinct.len());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cpu_crack_stop_ends_the_job_as_stopped() {
        let dir = temp_dir("stop");
        let mut tool = new_tool(&dir);
        let gate = gate_pmk(&mut tool);
        let mut job = launch_job(
            &mut tool,
            &dir,
            &[HASHCAT_PMKID_LINE],
            &[vec!["wrongpass1", "hashcat!"]],
            "job",
            None,
            false,
        );
        assert!(wait_entered(&gate));

        assert!(tool.apply(JobAction::STOP, &mut job));
        let running = tool.poll_status(&mut job, false);
        assert_eq!(running.actions, JobAction::STOP);
        release(&gate);

        let result = poll_finished(&mut tool, &mut job);
        assert_eq!(result.status, ToolStatus::Stopped);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cpu_crack_refuses_pause_once_the_worker_has_ended() {
        let dir = temp_dir("pause-refused");
        let mut tool = new_tool(&dir);
        let mut job = launch_job(
            &mut tool,
            &dir,
            &[HASHCAT_PMKID_LINE],
            &[vec!["wrongpass1"]],
            "job",
            None,
            false,
        );
        tool.join_run(&job.job_id);
        assert!(!tool.apply(JobAction::PAUSE, &mut job));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cpu_crack_launch_rejects_a_capture_without_hashlines() {
        let dir = temp_dir("no-hashlines");
        let capture_path = write_file(&dir, "job.hc22000", "not a hashline\n");
        let wordlist = write_file(&dir, "job_words0.txt", "wrongpass1\n");
        let mut tool = new_tool(&dir);
        let mut config = BTreeMap::new();
        config.insert("wordlists".to_string(), JobValue::Array(vec![JobValue::String(wordlist)]));
        config.insert("ap_ssid_passwords".to_string(), JobValue::Bool(false));
        let capture = capture_for(&capture_path);
        let mut job = JobRecord::new(
            "job",
            "cpu_crack",
            capture_path.clone(),
            capture_path,
            ToolStatus::Running,
            "",
        );
        job.config = config;
        let error = tool.launch(&mut job, &capture).unwrap_err();
        assert!(error.starts_with("No hashlines in "), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_crack_config_uses_the_saved_cpu_crack_wordlists() {
        let settings = CpuCrackSettings {
            wordlists: vec!["/dicts/small.txt".to_string()],
            default_passwords: false,
            ap_ssid_passwords: true,
            probed_ssid_passwords: true,
        };
        let tool = new_tool(&temp_dir("auto"));
        let tool = {
            let mut tool = tool;
            tool.set_cpu_settings(settings);
            tool
        };
        let config = tool.auto_crack_config().unwrap();
        assert_eq!(
            config.get("wordlists"),
            Some(&JobValue::Array(vec![JobValue::String("/dicts/small.txt".to_string())]))
        );
        assert_eq!(config.get("default_passwords"), Some(&JobValue::Bool(false)));
        assert_eq!(config.get("ap_ssid_passwords"), Some(&JobValue::Bool(true)));
        assert_eq!(config.get("probed_ssid_passwords"), Some(&JobValue::Bool(true)));
    }

    #[test]
    fn auto_crack_config_is_none_without_a_wordlist_or_password_source() {
        let mut tool = new_tool(&temp_dir("auto-none"));
        tool.set_cpu_settings(CpuCrackSettings {
            wordlists: Vec::new(),
            default_passwords: false,
            ap_ssid_passwords: false,
            probed_ssid_passwords: false,
        });
        assert!(tool.auto_crack_config().is_none());
    }

    #[test]
    fn a_job_without_wordlist_files_cracks_from_the_ssid_passwords() {
        let dir = temp_dir("ssid-only");
        let mut tool = new_tool(&dir);
        let mut config = BTreeMap::new();
        config.insert(
            "extra_passwords".to_string(),
            JobValue::Array(vec![JobValue::String("hashcat!".to_string())]),
        );
        config.insert("ap_ssid_passwords".to_string(), JobValue::Bool(false));
        let mut job = launch_with(&mut tool, &dir, &[HASHCAT_PMKID_LINE], config);
        let result = poll_finished(&mut tool, &mut job);
        assert_eq!(result.status, ToolStatus::Success);
        assert_eq!(result.keys, vec!["hashcat!".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_passwords_box_runs_the_default_list_before_the_wordlists() {
        for ticked in [true, false] {
            let dir = temp_dir(&format!("default-{ticked}"));
            let wordlist = write_file(&dir, "words.txt", "unrelated\n");
            let mut tool = new_tool(&dir);
            tool.set_default_passwords(|| vec!["hashcat!".to_string()]);
            let mut config = BTreeMap::new();
            config
                .insert("wordlists".to_string(), JobValue::Array(vec![JobValue::String(wordlist)]));
            config.insert("default_passwords".to_string(), JobValue::Bool(ticked));
            config.insert("ap_ssid_passwords".to_string(), JobValue::Bool(false));
            let mut job = launch_with(&mut tool, &dir, &[HASHCAT_PMKID_LINE], config);
            let result = poll_finished(&mut tool, &mut job);
            assert_eq!(result.status == ToolStatus::Success, ticked);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_job_with_no_password_source_refuses_to_launch() {
        let dir = temp_dir("no-source");
        let mut tool = new_tool(&dir);
        let mut config = BTreeMap::new();
        config.insert("default_passwords".to_string(), JobValue::Bool(false));
        config.insert("ap_ssid_passwords".to_string(), JobValue::Bool(false));
        let capture_path = write_file(&dir, "sources.hc22000", &format!("{HASHCAT_PMKID_LINE}\n"));
        let capture = capture_for(&capture_path);
        let mut job = JobRecord::new(
            "sources",
            "cpu_crack",
            capture_path.clone(),
            capture_path,
            ToolStatus::Running,
            "",
        );
        job.config = config;
        let error = tool.launch(&mut job, &capture).unwrap_err();
        assert!(error.contains("No passwords to try"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn skip_moves_from_the_ssid_passwords_to_the_wordlist_without_recording_them() {
        let dir = temp_dir("skip");
        let wordlist = write_file(&dir, "words.txt", "unrelated\n");
        let mut tool = new_tool(&dir);
        let gate = gate_pmk(&mut tool);
        let mut config = BTreeMap::new();
        config.insert(
            "wordlists".to_string(),
            JobValue::Array(vec![JobValue::String(wordlist.clone())]),
        );
        config.insert("ap_ssid_passwords".to_string(), JobValue::Bool(true));
        let mut job = launch_with(&mut tool, &dir, &[UNCRACKABLE_SHORT_ESSID_LINE], config);
        assert!(wait_entered(&gate));
        let running = tool.poll_status(&mut job, false);
        assert_eq!(running.detail, "SSID passwords (1/2)");
        assert_eq!(running.actions, JobAction::STOP | JobAction::SKIP | JobAction::PAUSE);

        assert!(tool.apply(JobAction::SKIP, &mut job));
        release(&gate);
        let skipped = poll_finished(&mut tool, &mut job);
        assert_eq!(skipped.status, ToolStatus::Running);
        assert_eq!(skipped.detail, "words.txt (2/2)");
        assert!(capture_exhaustion(&job, &dir).is_empty());

        let result = poll_finished(&mut tool, &mut job);
        assert_eq!(result.value.as_deref(), Some("words.txt"));
        assert_eq!(
            capture_exhaustion(&job, &dir),
            [wordlist_identity(Path::new(&wordlist)).unwrap()].into_iter().collect()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exhausted_probed_ssid_passwords_alone_record_nothing() {
        let dir = temp_dir("exhausted-probed");
        let wordlist = write_file(&dir, "words.txt", "unrelated\n");
        let mut tool = new_tool(&dir);
        let mut config = BTreeMap::new();
        config.insert(
            "wordlists".to_string(),
            JobValue::Array(vec![JobValue::String(wordlist.clone())]),
        );
        config.insert("ap_ssid_passwords".to_string(), JobValue::Bool(false));
        config.insert(
            "extra_passwords".to_string(),
            JobValue::Array(vec![JobValue::String("CafeGuest".to_string())]),
        );
        let mut job = launch_with(&mut tool, &dir, &[UNCRACKABLE_SHORT_ESSID_LINE], config);

        assert_eq!(poll_finished(&mut tool, &mut job).detail, "words.txt (2/2)");
        assert!(capture_exhaustion(&job, &dir).is_empty());
        assert_eq!(poll_finished(&mut tool, &mut job).status, ToolStatus::Failure);
        assert_eq!(
            capture_exhaustion(&job, &dir),
            [wordlist_identity(Path::new(&wordlist)).unwrap()].into_iter().collect()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
