//! One AP's keys, hashlines and SSIDs across every SSID it has had, and its
//! password status (baseline `persist/ap_state.py`).
//!
//! `load_ap_state` merges the AP's indexed captures, its `.meta` records and
//! (for undated hashlines) the pcaps carrying their MIC/PMKID; the `record_*`
//! and `forget_key` helpers write the persisted annotations the baseline stores
//! in each SSID's `.meta`.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use wifit3_crypto::hc22000_format::{Hc22000Line, hashline_id, hex_to_bytes, read_hc22000};
use wifit3_protocol::eapol::{LLC_SNAP_EAPOL, MIC_LEN, MIC_OFFSET};
use wifit3_protocol::wpa_psk::{is_raw_pmk, psk_matches};
use wifit3_types::dot11::{RSN_OUI, SaeCommitStatus};
use wifit3_types::models::{
    AP_RECOVERED_CAPTURE_TYPES, CaptureType, PSK_CAPTURE_TYPES, PersistedCapture,
};
use wifit3_types::{displayable_ssid, safe_ssid};

use crate::config::Config;
use crate::exhaustion::{ExhaustedWordlist, read_exhausted_wordlists, state_search_failed};
use crate::meta::{MetaFields, MetaMap, MetaStore};
use crate::pcap::read_pcap;
use crate::sae_capture::{read_sae_capture, sae_capture_id};
use crate::sae_recovery::{SaeTarget, passphrase_matches, sae_target};

/// `.meta` key storing per-hashline capture dates.
pub const HASHLINES_KEY: &str = "hashlines";
/// `.meta` key storing live verification results.
pub const LIVE_VERIFICATIONS_KEY: &str = "live_verifications";
/// `.meta` key storing names of captures holding a manually-added key.
pub const MANUAL_CAPTURES_KEY: &str = "manual_captures";

const PMKID_KDE: [u8; 6] = [0xdd, 0x14, RSN_OUI[0], RSN_OUI[1], RSN_OUI[2], 0x04];
const PMKID_LEN: usize = 16;

/// The AP's password verdict shown by the Vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PasswordStatus {
    Current,
    NotVerified,
    Stale,
    NotCracked,
}

impl PasswordStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "CURRENT PASSWORD",
            Self::NotVerified => "NOT VERIFIED",
            Self::Stale => "STALE PASSWORD",
            Self::NotCracked => "NOT CRACKED",
        }
    }
}

impl std::fmt::Display for PasswordStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A hashline with the epochs its MIC/PMKID was seen in the AP's captures.
#[derive(Debug, Clone)]
pub struct DatedHashline {
    pub id: String,
    pub raw: String,
    pub line: Hc22000Line,
    pub captured: Vec<i64>,
    /// No `.meta` record: the dates came from the AP's pcaps.
    pub dated_from_pcaps: bool,
}

impl DatedHashline {
    pub fn first_captured(&self) -> Option<i64> {
        self.captured.iter().min().copied()
    }
}

/// Baseline dataclass equality ignores `dated_from_pcaps` (`compare=False`).
impl PartialEq for DatedHashline {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.raw == other.raw
            && self.line == other.line
            && self.captured == other.captured
    }
}

impl Eq for DatedHashline {}

/// One live check that accepted or rejected a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LiveVerification {
    pub at: i64,
    pub correct: bool,
}

/// A saved key and every capture that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The key's kind: `WpaPsk` (also when recovered over WPS), `WpsPin` or `Wep`.
    pub key_type: CaptureType,
    /// Passphrase or raw PMK, WPS PIN, or WEP key hex.
    pub value: String,
    /// Every saved capture holding it, newest first.
    pub captures: Vec<PersistedCapture>,
    pub hashline_ids: BTreeSet<String>,
    pub live_verifications: Vec<LiveVerification>,
    /// Names of its captures typed in through Add key.
    pub manual_capture_names: BTreeSet<String>,
    /// The AP's SAE Commits it derives, of those with a PWE.
    pub sae_commit_ids: BTreeSet<String>,
}

impl Key {
    pub fn id(&self) -> (CaptureType, String) {
        (self.key_type, self.value.clone())
    }

    pub fn newest_capture(&self) -> Option<&PersistedCapture> {
        self.captures.first()
    }

    pub fn is_password(&self) -> bool {
        matches!(self.key_type, CaptureType::WpaPsk | CaptureType::Wep)
    }

    /// When the AP itself last gave the key up (WEP IVs, WPS), so it was correct then.
    pub fn ap_recovered_at(&self) -> Option<i64> {
        self.captures.iter().find_map(|capture| {
            if !AP_RECOVERED_CAPTURE_TYPES.contains(&capture.capture_type) {
                return None;
            }
            let name = Path::new(&capture.path)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            if self.manual_capture_names.contains(&name) {
                None
            } else {
                Some(capture.timestamp.get() as i64)
            }
        })
    }
}

/// One SSID the AP has advertised or been saved under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsidHistory {
    pub ssid: String,
    /// A hashline's ESSID; None when only key captures name it.
    pub ssid_bytes: Option<Vec<u8>>,
    pub first_seen: Option<i64>,
    pub last_seen: Option<i64>,
}

impl SsidHistory {
    pub fn displayed_ssid(&self) -> String {
        match &self.ssid_bytes {
            None => self.ssid.clone(),
            Some(bytes) => displayable_ssid(bytes),
        }
    }
}

/// One `captures/*_sae.json`: what the Vault lists and files a Commit under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaeCommitFile {
    pub capture: PersistedCapture,
    pub capture_id: String,
    pub method: SaeCommitStatus,
    pub client_mac: String,
    /// No PWE could be recovered: this AP's PRNG is not the broken one.
    pub state_search_failed: bool,
    /// What a PSK is checked against; None until the PWE is stored.
    pub target: Option<SaeTarget>,
}

/// Everything the Vault needs about one AP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApState {
    pub bssid: String,
    /// Newest first.
    pub ssids: Vec<SsidHistory>,
    /// The newest hashline's ESSID, else the newest SSID's `.meta` `ssid_hex`.
    pub ssid_bytes: Option<Vec<u8>>,
    /// Newest first, undated last.
    pub hashlines: Vec<DatedHashline>,
    /// Most recently confirmed first.
    pub keys: Vec<Key>,
    pub status: PasswordStatus,
    pub status_key: Option<Key>,
    pub key_statuses: BTreeMap<(CaptureType, String), PasswordStatus>,
    /// The newest SSID's `.hc22000`; jobs are filed under it.
    pub hashline_capture: Option<PersistedCapture>,
    /// The hashlines no key matches, newest first.
    pub uncracked: Vec<DatedHashline>,
    /// By uncracked hashline or Commit id.
    pub exhausted_wordlists: BTreeMap<String, BTreeSet<ExhaustedWordlist>>,
    /// One per file, crackable or not, newest first.
    pub handshake_and_pmkid_files: Vec<PersistedCapture>,
    /// Newest first.
    pub sae_commits: Vec<SaeCommitFile>,
    /// The Commits no key matches, newest first.
    pub uncracked_sae_commits: Vec<SaeCommitFile>,
}

/// Sort key for an optional epoch; with a descending comparison, newest first
/// and undated last.
pub fn epoch_sort_key(epoch: Option<i64>) -> (bool, i64) {
    (epoch.is_some(), epoch.unwrap_or(0))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|window| window == needle)
}

fn find_subslice_from(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if start > haystack.len() {
        return None;
    }
    find_subslice(&haystack[start..], needle).map(|index| start + index)
}

fn clamped_slice(frame: &[u8], start: usize, len: usize) -> &[u8] {
    if start >= frame.len() {
        return &[];
    }
    let end = start.saturating_add(len).min(frame.len());
    &frame[start..end]
}

/// Per hashline id, the time of each pcap frame carrying its MIC or PMKID.
fn pcap_dates(
    lines: &BTreeMap<String, Hc22000Line>,
    pcaps: &[PathBuf],
) -> BTreeMap<String, BTreeSet<i64>> {
    let mut hids_by_needle: BTreeMap<Vec<u8>, Vec<String>> = BTreeMap::new();
    for (hid, line) in lines {
        if let Some(needle) = hex_to_bytes(&line.pmkid_or_mic) {
            hids_by_needle.entry(needle).or_default().push(hid.clone());
        }
    }
    let mut found: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    for pcap in pcaps {
        for (frame, timestamp) in read_pcap(pcap) {
            let Some(llc) = find_subslice(&frame, &LLC_SNAP_EAPOL) else {
                continue;
            };
            let mic_start = llc + LLC_SNAP_EAPOL.len() + MIC_OFFSET;
            let mut needles = vec![clamped_slice(&frame, mic_start, MIC_LEN)];
            if let Some(kde) = find_subslice_from(&frame, &PMKID_KDE, mic_start + MIC_LEN) {
                let pmkid_start = kde + PMKID_KDE.len();
                needles.push(clamped_slice(&frame, pmkid_start, PMKID_LEN));
            }
            for needle in needles {
                if let Some(hids) = hids_by_needle.get(needle) {
                    for hid in hids {
                        found.entry(hid.clone()).or_default().insert(timestamp as i64);
                    }
                }
            }
        }
    }
    found
}

/// Dates per hashline id with a `.meta` record; an empty set records that none
/// were found.
fn stored_dates(metas: &[MetaMap]) -> BTreeMap<String, BTreeSet<i64>> {
    let mut found: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    for meta in metas {
        let Some(Value::Object(stored)) = meta.get(HASHLINES_KEY) else {
            continue;
        };
        for (hid, record) in stored {
            let Some(record) = record.as_object() else {
                continue;
            };
            let Some(Value::Array(captured)) = record.get("captured") else {
                continue;
            };
            let entry = found.entry(hid.clone()).or_default();
            entry.extend(captured.iter().filter_map(Value::as_i64));
        }
    }
    found
}

fn value_capture_type(value: Option<&Value>) -> Option<CaptureType> {
    value.and_then(Value::as_str).and_then(CaptureType::parse)
}

fn python_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

fn stored_verifications(
    metas: &[MetaMap],
) -> BTreeMap<(CaptureType, String), Vec<LiveVerification>> {
    let mut found: BTreeMap<(CaptureType, String), Vec<LiveVerification>> = BTreeMap::new();
    for meta in metas {
        let Some(Value::Array(stored)) = meta.get(LIVE_VERIFICATIONS_KEY) else {
            continue;
        };
        for record in stored {
            let Some(record) = record.as_object() else {
                continue;
            };
            let kind = value_capture_type(record.get("kind"));
            let value = record.get("key").and_then(Value::as_str);
            let at = record.get("at").and_then(Value::as_i64);
            if let (Some(kind), Some(value), Some(at)) = (kind, value, at) {
                let correct = record.get("correct").is_some_and(python_truthy);
                found
                    .entry((kind, value.to_string()))
                    .or_default()
                    .push(LiveVerification { at, correct });
            }
        }
    }
    found
}

fn collect_manual_capture_names(metas: &[MetaMap]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for meta in metas {
        if let Some(Value::Array(stored)) = meta.get(MANUAL_CAPTURES_KEY) {
            for name in stored {
                if let Some(name) = name.as_str() {
                    names.insert(name.to_string());
                }
            }
        }
    }
    names
}

/// The AP's lines in its captures' `.hc22000` files, `(hashline id, (raw, parsed))`
/// in first-seen order, deduplicated by id like the baseline dict.
pub fn read_hashlines(
    bssid: &str,
    captures: &[PersistedCapture],
) -> Vec<(String, (String, Hc22000Line))> {
    let compact_bssid = bssid.replace(':', "").to_lowercase();
    let mut found: Vec<(String, (String, Hc22000Line))> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut seen_paths: BTreeSet<&str> = BTreeSet::new();
    for capture in captures {
        if !capture.path.ends_with(".hc22000") {
            continue;
        }
        if !seen_paths.insert(capture.path.as_str()) {
            continue;
        }
        for (raw, line) in read_hc22000(Path::new(&capture.path)) {
            if line.mac_ap == compact_bssid {
                let id = hashline_id(&raw);
                if seen_ids.insert(id.clone()) {
                    found.push((id, (raw, line)));
                }
            }
        }
    }
    found
}

fn keys_in_capture(capture: &PersistedCapture) -> Vec<(CaptureType, String)> {
    let mut keys = Vec::new();
    if capture.capture_type == CaptureType::Wep {
        if let Some(value) = capture.value.as_deref().filter(|value| !value.is_empty()) {
            keys.push((CaptureType::Wep, value.to_string()));
        }
    }
    if capture.capture_type == CaptureType::WpsPin {
        if let Some(pin) = &capture.pin {
            keys.push((CaptureType::WpsPin, pin.clone()));
        }
    }
    if PSK_CAPTURE_TYPES.contains(&capture.capture_type) {
        if let Some(value) = capture.value.as_deref().filter(|value| !value.is_empty()) {
            keys.push((CaptureType::WpaPsk, value.to_string()));
        }
    }
    keys
}

/// Every saved key, `(kind, value)`, and the captures holding it, newest first.
/// Insertion order is preserved like the baseline dict.
fn key_captures(
    captures: &[PersistedCapture],
) -> Vec<((CaptureType, String), Vec<PersistedCapture>)> {
    let mut ordered: Vec<&PersistedCapture> = captures.iter().collect();
    ordered.sort_by_key(|capture| std::cmp::Reverse(capture.timestamp));
    let mut found: Vec<((CaptureType, String), Vec<PersistedCapture>)> = Vec::new();
    for capture in ordered {
        for kind_and_value in keys_in_capture(capture) {
            let index = match found.iter().position(|(key, _)| *key == kind_and_value) {
                Some(index) => index,
                None => {
                    found.push((kind_and_value, Vec::new()));
                    found.len() - 1
                }
            };
            found[index].1.push(capture.clone());
        }
    }
    found
}

/// Dates of the authorized hashlines (None when undated), SAE Commits, correct
/// live checks and AP recoveries that confirm the key. An M1+M2 match doesn't:
/// it may be a client's wrong password.
fn confirmations(
    key: &Key,
    hashlines: &[DatedHashline],
    sae_commits: &[SaeCommitFile],
) -> Vec<Option<i64>> {
    let mut dates: Vec<Option<i64>> = hashlines
        .iter()
        .filter(|line| key.hashline_ids.contains(&line.id) && line.line.authorized())
        .map(DatedHashline::first_captured)
        .collect();
    dates.extend(
        sae_commits
            .iter()
            .filter(|commit| key.sae_commit_ids.contains(&commit.capture_id))
            .map(|commit| Some(commit.capture.timestamp.get() as i64)),
    );
    dates.extend(
        key.live_verifications
            .iter()
            .filter(|verification| verification.correct)
            .map(|verification| Some(verification.at)),
    );
    if let Some(at) = key.ap_recovered_at() {
        dates.push(Some(at));
    }
    dates
}

/// When the key was last confirmed; None if nothing dated has.
pub fn confirmed_at(
    key: &Key,
    hashlines: &[DatedHashline],
    sae_commits: &[SaeCommitFile],
) -> Option<i64> {
    confirmations(key, hashlines, sae_commits).into_iter().flatten().max()
}

pub fn is_confirmed(key: &Key, hashlines: &[DatedHashline], sae_commits: &[SaeCommitFile]) -> bool {
    !confirmations(key, hashlines, sae_commits).is_empty()
}

fn matching_password_key<'a>(hashline: &DatedHashline, keys: &[&'a Key]) -> Option<&'a Key> {
    keys.iter().copied().find(|key| key.hashline_ids.contains(&hashline.id))
}

/// Judged on the newest authorized hashline, SAE Commit with a PWE, correct live
/// check, or AP recovery of a PSK or WEP key, else the newest M1+M2 hashline.
/// Newest first, keys by confirmation.
pub fn password_status(
    hashlines: &[DatedHashline],
    keys: &[Key],
    sae_commits: &[SaeCommitFile],
) -> (PasswordStatus, Option<Key>) {
    let password_keys: Vec<&Key> = keys.iter().filter(|key| key.is_password()).collect();
    if password_keys.is_empty() {
        return (PasswordStatus::NotCracked, None);
    }

    let mut proofs: Vec<(Option<i64>, Option<&Key>)> = Vec::new();
    for hashline in hashlines {
        if hashline.line.authorized() {
            proofs
                .push((hashline.first_captured(), matching_password_key(hashline, &password_keys)));
        }
    }
    for commit in sae_commits {
        if commit.target.is_some() {
            let key = password_keys
                .iter()
                .copied()
                .find(|key| key.sae_commit_ids.contains(&commit.capture_id));
            proofs.push((Some(commit.capture.timestamp.get() as i64), key));
        }
    }
    for key in &password_keys {
        for verification in &key.live_verifications {
            if verification.correct {
                proofs.push((Some(verification.at), Some(*key)));
            }
        }
        if let Some(at) = key.ap_recovered_at() {
            proofs.push((Some(at), Some(*key)));
        }
    }

    if proofs.is_empty() {
        for hashline in hashlines {
            if let Some(key) = matching_password_key(hashline, &password_keys) {
                return (PasswordStatus::NotVerified, Some(Key::clone(key)));
            }
        }
        return (PasswordStatus::NotVerified, Some(Key::clone(password_keys[0])));
    }

    proofs.sort_by_key(|proof| std::cmp::Reverse(epoch_sort_key(proof.0)));
    let (newest_at, newest_key) = proofs[0];
    let Some(newest_key) = newest_key else {
        for (_, key) in &proofs {
            if let Some(key) = key {
                return (PasswordStatus::Stale, Some(Key::clone(*key)));
            }
        }
        return (PasswordStatus::Stale, None);
    };

    for verification in &newest_key.live_verifications {
        if !verification.correct
            && epoch_sort_key(Some(verification.at)) > epoch_sort_key(newest_at)
        {
            return (PasswordStatus::Stale, Some(Key::clone(newest_key)));
        }
    }
    (PasswordStatus::Current, Some(Key::clone(newest_key)))
}

/// By `Key::id`: the AP's status for its status key; else `NotVerified` when
/// unconfirmed, `Current` for a confirmed PIN, `Stale` for a confirmed password
/// key (newer evidence won).
pub fn key_statuses(
    keys: &[Key],
    hashlines: &[DatedHashline],
    sae_commits: &[SaeCommitFile],
    status: PasswordStatus,
    status_key: Option<&Key>,
) -> BTreeMap<(CaptureType, String), PasswordStatus> {
    let mut statuses = BTreeMap::new();
    for key in keys {
        let key_status = if status_key.is_some_and(|status_key| status_key == key) {
            status
        } else if !is_confirmed(key, hashlines, sae_commits) {
            PasswordStatus::NotVerified
        } else if key.is_password() {
            PasswordStatus::Stale
        } else {
            PasswordStatus::Current
        };
        statuses.insert(key.id(), key_status);
    }
    statuses
}

/// Read each saved SAE Commit for the fields the Vault lists; unreadable files
/// are skipped.
fn sae_commit_files(captures_dir: &Path, captures: &[PersistedCapture]) -> Vec<SaeCommitFile> {
    let mut ordered: Vec<&PersistedCapture> =
        captures.iter().filter(|capture| capture.capture_type == CaptureType::Sae).collect();
    ordered.sort_by_key(|capture| std::cmp::Reverse(capture.timestamp));
    let mut files = Vec::new();
    for capture in ordered {
        let Some(commit) = read_sae_capture(Path::new(&capture.path)) else {
            continue;
        };
        let capture_id = sae_capture_id(&commit);
        let failed = state_search_failed(captures_dir, &commit).unwrap_or(false);
        let target = sae_target(&commit);
        files.push(SaeCommitFile {
            capture: capture.clone(),
            capture_id,
            method: commit.method,
            client_mac: commit.client_mac.clone(),
            state_search_failed: failed,
            target,
        });
    }
    files
}

fn seen_epochs<'a>(seen: &'a mut Vec<(String, Vec<i64>)>, ssid: &str) -> &'a mut Vec<i64> {
    let index = match seen.iter().position(|(name, _)| name.as_str() == ssid) {
        Some(index) => index,
        None => {
            seen.push((ssid.to_string(), Vec::new()));
            seen.len() - 1
        }
    };
    &mut seen[index].1
}

fn ssid_histories(
    hashlines: &[DatedHashline],
    keys: &[Key],
    sae_commits: &[SaeCommitFile],
) -> Vec<SsidHistory> {
    let mut seen: Vec<(String, Vec<i64>)> = Vec::new();
    let mut ssid_bytes_by_ssid: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for hashline in hashlines {
        let ssid = hashline.line.ssid();
        seen_epochs(&mut seen, &ssid).extend(hashline.captured.iter().copied());
        ssid_bytes_by_ssid
            .entry(ssid)
            .or_insert_with(|| hex_to_bytes(&hashline.line.essid).unwrap_or_default());
    }
    for key in keys {
        for capture in &key.captures {
            let Some(ssid) = capture.ssid.as_deref().filter(|ssid| !ssid.is_empty()) else {
                continue;
            };
            if !seen.iter().any(|(name, _)| name.as_str() == ssid) {
                seen_epochs(&mut seen, ssid).push(capture.timestamp.get() as i64);
            }
        }
    }
    // An SAE-only AP has no hashline to name it.
    for commit in sae_commits {
        let capture = &commit.capture;
        let Some(ssid) = capture.ssid.as_deref().filter(|ssid| !ssid.is_empty()) else {
            continue;
        };
        seen_epochs(&mut seen, ssid).push(capture.timestamp.get() as i64);
        if let Some(bytes) = &capture.ssid_bytes {
            ssid_bytes_by_ssid.entry(ssid.to_string()).or_insert_with(|| bytes.as_bytes().to_vec());
        }
    }
    let mut histories: Vec<SsidHistory> = seen
        .into_iter()
        .map(|(ssid, epochs)| SsidHistory {
            ssid_bytes: ssid_bytes_by_ssid.get(&ssid).cloned(),
            first_seen: epochs.iter().min().copied(),
            last_seen: epochs.iter().max().copied(),
            ssid,
        })
        .collect();
    histories.sort_by(|left, right| {
        epoch_sort_key(right.last_seen).cmp(&epoch_sort_key(left.last_seen))
    });
    histories
}

fn handshake_and_pmkid_files(captures: &[PersistedCapture]) -> Vec<PersistedCapture> {
    let mut ordered: Vec<&PersistedCapture> = captures
        .iter()
        .filter(|capture| matches!(capture.capture_type, CaptureType::Hs | CaptureType::Pmkid))
        .collect();
    ordered.sort_by_key(|capture| capture.timestamp);
    let mut order: Vec<String> = Vec::new();
    let mut by_path: BTreeMap<String, PersistedCapture> = BTreeMap::new();
    for capture in ordered {
        if !by_path.contains_key(&capture.path) {
            order.push(capture.path.clone());
        }
        by_path.insert(capture.path.clone(), capture.clone());
    }
    order.iter().rev().filter_map(|path| by_path.get(path).cloned()).collect()
}

/// Load one AP's keys, hashlines, SSIDs and password status. `captures` is the
/// AP's indexed captures (every SSID); hashlines with no `.meta` record are
/// dated from the AP's pcaps.
pub fn load_ap_state(config: &Config, bssid: &str, captures: &[PersistedCapture]) -> ApState {
    let captures_dir = Path::new(&config.captures_dir);
    let store = MetaStore::new(captures_dir);
    let metas = store.read_bssid_metas(bssid);
    let lines = read_hashlines(bssid, captures);
    let mut dates = stored_dates(&metas);
    let unrecorded: BTreeMap<String, Hc22000Line> = lines
        .iter()
        .filter(|entry| !dates.contains_key(&entry.0))
        .map(|entry| (entry.0.clone(), entry.1.1.clone()))
        .collect();
    if !unrecorded.is_empty() {
        let pcaps: Vec<PathBuf> = captures
            .iter()
            .filter(|capture| capture.path.ends_with(".pcap"))
            .map(|capture| PathBuf::from(&capture.path))
            .collect();
        let found = pcap_dates(&unrecorded, &pcaps);
        for hid in unrecorded.keys() {
            let entry = dates.entry(hid.clone()).or_default();
            if let Some(epochs) = found.get(hid) {
                entry.extend(epochs.iter().copied());
            }
        }
    }

    let mut hashlines: Vec<DatedHashline> = lines
        .into_iter()
        .map(|(hid, (raw, line))| {
            let captured =
                dates.get(&hid).map(|set| set.iter().copied().collect()).unwrap_or_default();
            let dated_from_pcaps = unrecorded.contains_key(&hid);
            DatedHashline { id: hid, raw, line, captured, dated_from_pcaps }
        })
        .collect();
    hashlines.sort_by(|left, right| {
        epoch_sort_key(right.first_captured()).cmp(&epoch_sort_key(left.first_captured()))
    });

    let verifications = stored_verifications(&metas);
    let manual_capture_names = collect_manual_capture_names(&metas);
    let sae_commits = sae_commit_files(captures_dir, captures);
    let mut keys: Vec<Key> = Vec::new();
    for ((key_type, value), key_captures) in key_captures(captures) {
        let mut matched = BTreeSet::new();
        if key_type == CaptureType::WpaPsk {
            for hashline in &hashlines {
                if psk_matches(&value, &hashline.line) {
                    matched.insert(hashline.id.clone());
                }
            }
        }
        let mut matched_commits = BTreeSet::new();
        if key_type == CaptureType::WpaPsk && !is_raw_pmk(&value) {
            for commit in &sae_commits {
                if let Some(target) = &commit.target {
                    if passphrase_matches(target, value.as_bytes()) {
                        matched_commits.insert(commit.capture_id.clone());
                    }
                }
            }
        }
        let mut live_verifications =
            verifications.get(&(key_type, value.clone())).cloned().unwrap_or_default();
        live_verifications.sort_by_key(|verification| verification.at);
        let manual: BTreeSet<String> = key_captures
            .iter()
            .filter_map(|capture| {
                Path::new(&capture.path).file_name().and_then(|name| name.to_str())
            })
            .filter(|name| manual_capture_names.contains(*name))
            .map(str::to_string)
            .collect();
        keys.push(Key {
            key_type,
            value,
            captures: key_captures,
            hashline_ids: matched,
            live_verifications,
            manual_capture_names: manual,
            sae_commit_ids: matched_commits,
        });
    }
    keys.sort_by(|left, right| {
        epoch_sort_key(confirmed_at(right, &hashlines, &sae_commits))
            .cmp(&epoch_sort_key(confirmed_at(left, &hashlines, &sae_commits)))
    });

    let (status, status_key) = password_status(&hashlines, &keys, &sae_commits);
    let ssids = ssid_histories(&hashlines, &keys, &sae_commits);
    let newest_ssid = ssids.first().map(|history| safe_ssid(Some(history.ssid.as_str())));
    let ssid_bytes: Option<Vec<u8>> = if let Some(first) = hashlines.first() {
        hex_to_bytes(&first.line.essid)
    } else if let Some(first) = ssids.first() {
        if let Some(bytes) = &first.ssid_bytes {
            Some(bytes.clone())
        } else {
            let path = store.meta_path(Some(first.ssid.as_str()), bssid);
            store.read_meta(&path).get("ssid_hex").and_then(Value::as_str).and_then(hex_to_bytes)
        }
    } else {
        None
    };

    let mut hc22000: Vec<&PersistedCapture> =
        captures.iter().filter(|capture| capture.path.ends_with(".hc22000")).collect();
    hc22000.sort_by(|left, right| {
        let left_key = (
            newest_ssid.as_deref().is_some_and(|newest| safe_ssid(left.ssid.as_deref()) == newest),
            left.timestamp,
        );
        let right_key = (
            newest_ssid.as_deref().is_some_and(|newest| safe_ssid(right.ssid.as_deref()) == newest),
            right.timestamp,
        );
        right_key.cmp(&left_key)
    });

    let cracked: BTreeSet<String> =
        keys.iter().flat_map(|key| key.hashline_ids.iter().cloned()).collect();
    let uncracked: Vec<DatedHashline> =
        hashlines.iter().filter(|line| !cracked.contains(&line.id)).cloned().collect();
    let cracked_commits: BTreeSet<String> =
        keys.iter().flat_map(|key| key.sae_commit_ids.iter().cloned()).collect();
    let uncracked_sae_commits: Vec<SaeCommitFile> = sae_commits
        .iter()
        .filter(|commit| !cracked_commits.contains(&commit.capture_id))
        .cloned()
        .collect();
    let uncracked_ids: Vec<String> = uncracked
        .iter()
        .map(|line| line.id.clone())
        .chain(uncracked_sae_commits.iter().map(|commit| commit.capture_id.clone()))
        .collect();
    let exhausted: BTreeMap<String, BTreeSet<ExhaustedWordlist>> = if uncracked_ids.is_empty() {
        BTreeMap::new()
    } else {
        read_exhausted_wordlists(config, &metas, &uncracked_ids)
            .into_iter()
            .map(|(id, wordlists)| (id, wordlists.into_iter().collect()))
            .collect()
    };
    let key_statuses_map =
        key_statuses(&keys, &hashlines, &sae_commits, status, status_key.as_ref());
    ApState {
        bssid: bssid.to_string(),
        ssids,
        ssid_bytes,
        hashlines,
        keys,
        status,
        status_key,
        key_statuses: key_statuses_map,
        hashline_capture: hc22000.first().map(|capture| (*capture).clone()),
        uncracked,
        exhausted_wordlists: exhausted,
        handshake_and_pmkid_files: handshake_and_pmkid_files(captures),
        sae_commits,
        uncracked_sae_commits,
    }
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Note in the SSID's `.meta` that these hashlines were captured, now.
pub fn record_hashlines_captured<I, S>(
    captures_dir: &Path,
    ssid: Option<&str>,
    bssid: &str,
    raw_lines: I,
) -> io::Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let now = now_epoch();
    let mut dates = BTreeMap::new();
    for raw_line in raw_lines {
        dates.insert(hashline_id(raw_line.as_ref()), vec![now]);
    }
    record_hashline_dates(captures_dir, ssid, bssid, &dates)
}

/// Add capture dates, by hashline id, to the SSID's `.meta`; no dates records
/// that none exist.
pub fn record_hashline_dates(
    captures_dir: &Path,
    ssid: Option<&str>,
    bssid: &str,
    dates: &BTreeMap<String, Vec<i64>>,
) -> io::Result<()> {
    let store = MetaStore::new(captures_dir);
    let path = store.meta_path(ssid, bssid);
    let meta = store.read_meta(&path);
    let mut stored = match meta.get(HASHLINES_KEY) {
        Some(Value::Object(map)) => map.clone(),
        _ => Map::new(),
    };
    for (hid, epochs) in dates {
        if !matches!(stored.get(hid), Some(Value::Object(_))) {
            stored.insert(hid.clone(), Value::Object(Map::new()));
        }
        let Some(Value::Object(entry)) = stored.get_mut(hid) else {
            continue;
        };
        if !matches!(entry.get("captured"), Some(Value::Array(_))) {
            entry.insert("captured".to_string(), Value::Array(Vec::new()));
        }
        let Some(Value::Array(captured)) = entry.get_mut("captured") else {
            continue;
        };
        for &epoch in epochs {
            if !captured.iter().any(|value| value.as_i64() == Some(epoch)) {
                captured.push(Value::from(epoch));
            }
        }
    }
    store.update_meta(
        ssid,
        bssid,
        None,
        MetaFields::new().set(HASHLINES_KEY, Value::Object(stored)),
    )?;
    Ok(())
}

/// Note in the SSID's `.meta` that this capture holds a key typed in through
/// Add key.
pub fn record_manual_capture(
    captures_dir: &Path,
    ssid: Option<&str>,
    bssid: &str,
    path: &Path,
) -> io::Result<()> {
    let store = MetaStore::new(captures_dir);
    let meta_path = store.meta_path(ssid, bssid);
    let meta = store.read_meta(&meta_path);
    let mut stored: Vec<String> = match meta.get(MANUAL_CAPTURES_KEY) {
        Some(Value::Array(items)) => {
            items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect()
        }
        _ => Vec::new(),
    };
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    if !stored.contains(&name) {
        stored.push(name);
    }
    let fields = MetaFields::new()
        .set(MANUAL_CAPTURES_KEY, Value::Array(stored.into_iter().map(Value::String).collect()));
    store.update_meta(ssid, bssid, None, fields)?;
    Ok(())
}

/// Note in the `.meta` of the key's newest capture that a live check accepted
/// or rejected it.
pub fn record_live_verification(captures_dir: &Path, key: &Key, correct: bool) -> io::Result<()> {
    let Some(capture) = key.newest_capture() else {
        return Ok(());
    };
    let store = MetaStore::new(captures_dir);
    let bssid = capture.bssid.to_string();
    let ssid = capture.ssid.as_deref();
    let path = store.meta_path(ssid, &bssid);
    let meta = store.read_meta(&path);
    let mut stored: Vec<Value> = match meta.get(LIVE_VERIFICATIONS_KEY) {
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    let mut record = Map::new();
    record.insert("kind".to_string(), Value::String(key.key_type.as_str().to_string()));
    record.insert("key".to_string(), Value::String(key.value.clone()));
    record.insert("at".to_string(), Value::from(now_epoch()));
    record.insert("correct".to_string(), Value::Bool(correct));
    stored.push(Value::Object(record));
    store.update_meta(
        ssid,
        &bssid,
        None,
        MetaFields::new().set(LIVE_VERIFICATIONS_KEY, Value::Array(stored)),
    )?;
    Ok(())
}

/// Drop the key's live checks, and the Add key marks of its captures, from
/// every SSID's `.meta`.
pub fn forget_key(captures_dir: &Path, key: &Key) -> io::Result<()> {
    let Some(newest) = key.newest_capture() else {
        return Ok(());
    };
    let bssid = newest.bssid.to_string();
    let capture_names: BTreeSet<String> = key
        .captures
        .iter()
        .map(|capture| {
            Path::new(&capture.path)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
        .collect();
    let store = MetaStore::new(captures_dir);
    for path in store.bssid_meta_paths(&bssid) {
        let meta = store.read_meta(&path);
        let mut fields = MetaFields::new();
        let mut changed = false;
        if let Some(Value::Array(verifications)) = meta.get(LIVE_VERIFICATIONS_KEY) {
            let kept: Vec<Value> = verifications
                .iter()
                .filter(|record| {
                    let Some(record) = record.as_object() else {
                        return true;
                    };
                    let same_key =
                        record.get("key").and_then(Value::as_str) == Some(key.value.as_str());
                    let same_kind = value_capture_type(record.get("kind")) == Some(key.key_type);
                    !(same_key && same_kind)
                })
                .cloned()
                .collect();
            if kept.len() != verifications.len() {
                changed = true;
                if kept.is_empty() {
                    fields.insert(LIVE_VERIFICATIONS_KEY, None);
                } else {
                    fields.insert(LIVE_VERIFICATIONS_KEY, Some(Value::Array(kept)));
                }
            }
        }
        if let Some(Value::Array(manual)) = meta.get(MANUAL_CAPTURES_KEY) {
            let kept_names: Vec<Value> = manual
                .iter()
                .filter(|name| match name {
                    Value::String(name) => !capture_names.contains(name),
                    _ => true,
                })
                .cloned()
                .collect();
            if kept_names.len() != manual.len() {
                changed = true;
                if kept_names.is_empty() {
                    fields.insert(MANUAL_CAPTURES_KEY, None);
                } else {
                    fields.insert(MANUAL_CAPTURES_KEY, Some(Value::Array(kept_names)));
                }
            }
        }
        if changed {
            store.update_meta_file(&path, fields)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::time::Duration;
    use wifit3_crypto::hc22000_format::parse_hc22000;
    use wifit3_protocol::eapol::{data_header, set_mic};
    use wifit3_protocol::wpa::derive_pmk;
    use wifit3_protocol::wpa_psk::pmkid;
    use wifit3_types::{Bssid, Timestamp};

    use crate::capture_history::load_capture_index;
    use crate::pcap::write_pcap;

    // hashcat wiki example_hashes, mode 22000 (password "hashcat!"); message pair a2 = M2+M3.
    const BSSID: &str = "64:66:b3:8e:c3:fc";
    const DASHED: &str = "64-66-b3-8e-c3-fc";
    const MIC: &str = "024022795224bffca545276c3762686f";
    const ESSID_HEX: &str = "54502d4c494e4b5f484153484341545f54455354";
    const SSID: &str = "TP-LINK_HASHCAT_TEST";
    const EAPOL_LINE: &str = concat!(
        "WPA*02*024022795224bffca545276c3762686f*6466b38ec3fc*225edc49b7aa",
        "*54502d4c494e4b5f484153484341545f54455354",
        "*10e3be3b005a629e89de088d6a2fdc489db83ad4764f2d186b9cde15446e972e",
        "*0103007502010a0000000000000000000148ce2ccba9c1fda130ff2fbbfb4fd3b063d1a93920b0f7df54a5cb",
        "f787b16171000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000001630140100000fac040100000fac040100000fac028000*a2"
    );

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn other_line() -> String {
        EAPOL_LINE.replace(MIC, &"f".repeat(32))
    }

    fn eapol_challenge_line() -> String {
        let mut line = EAPOL_LINE.to_string();
        line.truncate(line.len() - 2);
        line.push_str("80");
        line
    }

    fn other_challenge_line() -> String {
        let mut line = other_line();
        line.truncate(line.len() - 2);
        line.push_str("80");
        line
    }

    fn old_ssid_line() -> String {
        other_line().replace(ESSID_HEX, &hex(b"Old"))
    }

    fn dated_hashline(raw: &str, captured: &[i64]) -> DatedHashline {
        DatedHashline {
            id: hashline_id(raw),
            raw: raw.to_string(),
            line: parse_hc22000(raw).expect("hashline"),
            captured: captured.to_vec(),
            dated_from_pcaps: false,
        }
    }

    fn make_capture(
        capture_type: CaptureType,
        saved_at: i64,
        value: &str,
        ssid: &str,
    ) -> PersistedCapture {
        PersistedCapture {
            capture_type,
            timestamp: Timestamp::new(saved_at as u64),
            path: format!("{saved_at}.txt"),
            bssid: Bssid::parse(BSSID).expect("bssid"),
            value: Some(value.to_string()),
            ssid: Some(ssid.to_string()),
            pin: None,
            ssid_bytes: None,
        }
    }

    fn make_key(
        hashlines: &[&DatedHashline],
        value: &str,
        key_type: CaptureType,
        capture_type: CaptureType,
        saved_at: i64,
        verifications: &[LiveVerification],
    ) -> Key {
        Key {
            key_type,
            value: value.to_string(),
            captures: vec![make_capture(capture_type, saved_at, value, SSID)],
            hashline_ids: hashlines.iter().map(|line| line.id.clone()).collect(),
            live_verifications: verifications.to_vec(),
            manual_capture_names: BTreeSet::new(),
            sae_commit_ids: BTreeSet::new(),
        }
    }

    fn key(hashlines: &[&DatedHashline], value: &str, saved_at: i64) -> Key {
        make_key(hashlines, value, CaptureType::WpaPsk, CaptureType::WpaPsk, saved_at, &[])
    }

    fn key_statuses_for(
        hashlines: &[DatedHashline],
        keys: &[Key],
    ) -> BTreeMap<(CaptureType, String), PasswordStatus> {
        let (status, status_key) = password_status(hashlines, keys, &[]);
        key_statuses(keys, hashlines, &[], status, status_key.as_ref())
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("wifit3-ap-state-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[allow(clippy::field_reassign_with_default)]
    fn config_for(dir: &Path) -> Config {
        let mut config = Config::default();
        config.captures_dir = dir.to_string_lossy().into_owned();
        config
    }

    fn state_for(dir: &Path) -> ApState {
        let config = config_for(dir);
        let captures = load_capture_index(&config).get(BSSID).cloned().unwrap_or_default();
        load_ap_state(&config, BSSID, &captures)
    }

    fn write_aggregate(dir: &Path, ssid: &str, lines: &[&str]) -> PathBuf {
        let path = dir.join(format!("{ssid}_{DASHED}.hc22000"));
        let mut content = lines.join("\n");
        content.push('\n');
        fs::write(&path, content).expect("write aggregate");
        path
    }

    fn write_psk(dir: &Path, ssid: &str, epoch: i64, psk: &str) {
        fs::write(
            dir.join(format!("{ssid}_{DASHED}_{epoch}_wpa_psk.txt")),
            format!("SSID: {ssid}\nBSSID: {BSSID}\nPSK: {psk}\n"),
        )
        .expect("write psk");
    }

    /// Replaces the SSID's stored hashline dates, as `tests/hashline_dates.py` does.
    fn write_hashline_dates(dir: &Path, ssid: &str, epochs: &[(&str, i64)]) {
        let mut stored = Map::new();
        for (raw, epoch) in epochs {
            stored.insert(hashline_id(raw), json!({"captured": [*epoch]}));
        }
        MetaStore::new(dir)
            .update_meta(
                Some(ssid),
                BSSID,
                None,
                MetaFields::new().set("hashlines", Value::Object(stored)),
            )
            .expect("write hashline dates");
    }

    fn set_mtime(path: &Path, secs: u64) {
        let file = fs::OpenOptions::new().write(true).open(path).expect("open for mtime");
        file.set_modified(UNIX_EPOCH + Duration::from_secs(secs)).expect("set mtime");
    }

    #[test]
    fn no_key_is_not_cracked() {
        let line = dated_hashline(EAPOL_LINE, &[10]);
        assert_eq!(password_status(&[line], &[], &[]), (PasswordStatus::NotCracked, None));
    }

    #[test]
    fn only_a_wps_pin_is_not_cracked() {
        let pin = make_key(&[], "12345670", CaptureType::WpsPin, CaptureType::WpsPin, 1, &[]);
        assert_eq!(password_status(&[], &[pin], &[]), (PasswordStatus::NotCracked, None));
    }

    #[test]
    fn a_key_matching_the_newest_authorized_hashline_is_current() {
        let newest = dated_hashline(EAPOL_LINE, &[20]);
        let key = key(&[&newest], "hashcat!", 1);
        let other = dated_hashline(&other_line(), &[10]);
        assert_eq!(
            password_status(&[newest, other], std::slice::from_ref(&key), &[]),
            (PasswordStatus::Current, Some(key))
        );
    }

    #[test]
    fn a_newer_authorized_hashline_no_key_matches_is_stale() {
        let old = dated_hashline(EAPOL_LINE, &[10]);
        let key = key(&[&old], "hashcat!", 1);
        let newer = dated_hashline(&other_line(), &[20]);
        assert_eq!(
            password_status(&[newer, old], std::slice::from_ref(&key), &[]),
            (PasswordStatus::Stale, Some(key))
        );
    }

    #[test]
    fn stale_names_the_key_that_matched_last_not_the_first_listed() {
        let old = dated_hashline(EAPOL_LINE, &[10]);
        let matched = key(&[&old], "hashcat!", 1);
        let unmatched_older = key(&[], "guess", 5);
        let newer = dated_hashline(&other_line(), &[20]);
        assert_eq!(
            password_status(&[newer, old], &[unmatched_older, matched.clone()], &[]),
            (PasswordStatus::Stale, Some(matched))
        );
    }

    #[test]
    fn a_key_cracked_late_from_an_old_capture_is_still_stale() {
        let old = dated_hashline(EAPOL_LINE, &[10]);
        let late = key(&[&old], "hashcat!", 30);
        let newer = dated_hashline(&other_line(), &[20]);
        assert_eq!(
            password_status(&[newer, old], std::slice::from_ref(&late), &[]),
            (PasswordStatus::Stale, Some(late))
        );
    }

    #[test]
    fn stale_with_no_key_ever_matching_names_no_key() {
        let guess = key(&[], "guess", 5);
        let newer = dated_hashline(&other_line(), &[20]);
        assert_eq!(password_status(&[newer], &[guess], &[]), (PasswordStatus::Stale, None));
    }

    #[test]
    fn a_key_cracked_from_a_newer_m1m2_line_is_refuted_by_the_older_authorized_one() {
        let challenge = dated_hashline(&eapol_challenge_line(), &[25]);
        let newer = key(&[&challenge], "newpass", 30);
        let older = dated_hashline(&other_line(), &[20]);
        assert_eq!(
            password_status(&[challenge, older], &[newer], &[]),
            (PasswordStatus::Stale, None)
        );
    }

    #[test]
    fn a_key_the_ap_gave_up_before_the_unmatched_capture_is_stale_though_saved_again_after() {
        let key = Key {
            key_type: CaptureType::WpaPsk,
            value: "hashcat!".to_string(),
            captures: vec![
                make_capture(CaptureType::WpaPsk, 30, "hashcat!", SSID),
                make_capture(CaptureType::WpsPbc, 10, "hashcat!", SSID),
            ],
            hashline_ids: BTreeSet::new(),
            live_verifications: Vec::new(),
            manual_capture_names: BTreeSet::new(),
            sae_commit_ids: BTreeSet::new(),
        };
        let newer = dated_hashline(&other_line(), &[20]);
        assert_eq!(
            password_status(&[newer], std::slice::from_ref(&key), &[]),
            (PasswordStatus::Stale, Some(key))
        );
    }

    #[test]
    fn a_key_saved_after_the_unmatched_capture_is_refuted_by_it() {
        let old = dated_hashline(EAPOL_LINE, &[10]);
        let old_key = key(&[&old], "hashcat!", 1);
        let added = key(&[], "newpass", 30);
        let newer = dated_hashline(&other_line(), &[20]);
        assert_eq!(
            password_status(&[newer, old], &[added, old_key.clone()], &[]),
            (PasswordStatus::Stale, Some(old_key))
        );
    }

    #[test]
    fn a_newer_challenge_hashline_does_not_make_it_stale() {
        let old = dated_hashline(EAPOL_LINE, &[10]);
        let key = key(&[&old], "hashcat!", 1);
        let challenge = dated_hashline(&other_challenge_line(), &[20]);
        let (status, status_key) = password_status(&[challenge, old], &[key], &[]);
        assert_eq!(status, PasswordStatus::Current);
        assert!(status_key.is_some());
    }

    #[test]
    fn only_challenge_matches_is_not_verified() {
        let challenge = dated_hashline(&eapol_challenge_line(), &[10]);
        let key = key(&[&challenge], "hashcat!", 1);
        assert_eq!(
            password_status(&[challenge], std::slice::from_ref(&key), &[]),
            (PasswordStatus::NotVerified, Some(key))
        );
    }

    #[test]
    fn a_correct_live_verification_after_a_change_makes_the_new_key_current() {
        let old = dated_hashline(EAPOL_LINE, &[10]);
        let old_key = key(&[&old], "hashcat!", 1);
        let new_key = make_key(
            &[],
            "newpass",
            CaptureType::WpaPsk,
            CaptureType::WpaPsk,
            25,
            &[LiveVerification { at: 30, correct: true }],
        );
        let newer = dated_hashline(&other_line(), &[20]);
        assert_eq!(
            password_status(&[newer, old], &[new_key.clone(), old_key], &[]),
            (PasswordStatus::Current, Some(new_key))
        );
    }

    #[test]
    fn a_live_rejection_newer_than_the_proof_makes_the_key_stale() {
        let newest = dated_hashline(EAPOL_LINE, &[10]);
        let key = make_key(
            &[&newest],
            "hashcat!",
            CaptureType::WpaPsk,
            CaptureType::WpaPsk,
            1,
            &[LiveVerification { at: 20, correct: false }],
        );
        assert_eq!(
            password_status(&[newest], std::slice::from_ref(&key), &[]),
            (PasswordStatus::Stale, Some(key))
        );
    }

    #[test]
    fn a_key_recovered_from_the_ap_is_current_without_hashlines() {
        let wep = make_key(&[], "6162636465", CaptureType::Wep, CaptureType::Wep, 1, &[]);
        assert_eq!(
            password_status(&[], std::slice::from_ref(&wep), &[]),
            (PasswordStatus::Current, Some(wep))
        );
    }

    #[test]
    fn a_rejected_wps_pin_does_not_touch_the_psk() {
        let psk = make_key(&[], "hashcat!", CaptureType::WpaPsk, CaptureType::WpsPin, 10, &[]);
        let pin = make_key(
            &[],
            "12345670",
            CaptureType::WpsPin,
            CaptureType::WpsPin,
            10,
            &[LiveVerification { at: 20, correct: false }],
        );
        assert_eq!(
            password_status(&[], &[pin, psk.clone()], &[]),
            (PasswordStatus::Current, Some(psk))
        );
    }

    #[test]
    fn undated_authorized_evidence_is_older_than_any_dated() {
        let dated = dated_hashline(EAPOL_LINE, &[10]);
        let key = key(&[&dated], "hashcat!", 1);
        let undated = dated_hashline(&other_line(), &[]);
        assert_eq!(
            password_status(&[dated, undated], std::slice::from_ref(&key), &[]),
            (PasswordStatus::Current, Some(key))
        );
    }

    #[test]
    fn a_key_matched_only_by_an_undated_authorized_hashline_is_confirmed_but_undated() {
        let undated = dated_hashline(EAPOL_LINE, &[]);
        let key = key(&[&undated], "hashcat!", 1);
        assert_eq!(
            password_status(std::slice::from_ref(&undated), std::slice::from_ref(&key), &[]),
            (PasswordStatus::Current, Some(key.clone()))
        );
        assert!(is_confirmed(&key, std::slice::from_ref(&undated), &[]));
        assert_eq!(confirmed_at(&key, std::slice::from_ref(&undated), &[]), None);
    }

    #[test]
    fn an_m1m2_match_does_not_confirm() {
        let challenge = dated_hashline(&eapol_challenge_line(), &[10]);
        let key = key(&[&challenge], "hashcat!", 1);
        assert!(!is_confirmed(&key, std::slice::from_ref(&challenge), &[]));
        assert_eq!(confirmed_at(&key, std::slice::from_ref(&challenge), &[]), None);
    }

    #[test]
    fn a_key_newer_evidence_refutes_is_stale_beside_the_current_one() {
        let old = dated_hashline(&other_line(), &[10]);
        let new = dated_hashline(EAPOL_LINE, &[20]);
        let current = key(&[&new], "hashcat!", 1);
        let replaced =
            make_key(&[&old], "old-password", CaptureType::WpaPsk, CaptureType::WpaPsk, 1, &[]);
        let statuses = key_statuses_for(&[new, old], &[current.clone(), replaced.clone()]);
        assert_eq!(
            statuses,
            BTreeMap::from([
                (current.id(), PasswordStatus::Current),
                (replaced.id(), PasswordStatus::Stale),
            ])
        );
    }

    #[test]
    fn with_only_undated_evidence_the_status_key_alone_is_current() {
        let first = dated_hashline(EAPOL_LINE, &[]);
        let second = dated_hashline(&other_line(), &[]);
        let one = key(&[&first], "hashcat!", 1);
        let other = key(&[&second], "other-password", 1);
        let (status, status_key) =
            password_status(&[first.clone(), second.clone()], &[one.clone(), other.clone()], &[]);
        assert_eq!(status, PasswordStatus::Current);
        assert_eq!(status_key.as_ref().map(|key| key.value.as_str()), Some("hashcat!"));
        let statuses = key_statuses_for(&[first, second], &[one, other]);
        let current_key = status_key.expect("status key");
        assert_eq!(statuses.get(&current_key.id()), Some(&PasswordStatus::Current));
        let labels: Vec<String> =
            statuses.values().map(|status| status.as_str().to_string()).collect();
        assert!(labels.contains(&"CURRENT PASSWORD".to_string()));
        assert!(labels.contains(&"STALE PASSWORD".to_string()));
    }

    #[test]
    fn a_key_nothing_confirms_is_not_verified_and_a_pin_from_the_ap_is_current() {
        let newest = dated_hashline(EAPOL_LINE, &[20]);
        let current = key(&[&newest], "hashcat!", 1);
        let guess = key(&[], "guess", 1);
        let pin = make_key(&[], "12345670", CaptureType::WpsPin, CaptureType::WpsPin, 1, &[]);
        let statuses = key_statuses_for(&[newest], &[current.clone(), guess.clone(), pin.clone()]);
        assert_eq!(
            statuses,
            BTreeMap::from([
                (current.id(), PasswordStatus::Current),
                (guess.id(), PasswordStatus::NotVerified),
                (pin.id(), PasswordStatus::Current),
            ])
        );
    }

    #[test]
    fn a_loaded_state_carries_each_keys_status() {
        let dir = temp_dir("loaded-status");
        write_aggregate(&dir, SSID, &[EAPOL_LINE]);
        write_psk(&dir, SSID, 100, "hashcat!");
        write_psk(&dir, SSID, 200, "guess");
        let state = state_for(&dir);
        let statuses: BTreeMap<&str, PasswordStatus> = state
            .keys
            .iter()
            .map(|key| (key.value.as_str(), *state.key_statuses.get(&key.id()).expect("status")))
            .collect();
        assert_eq!(
            statuses,
            BTreeMap::from([
                ("hashcat!", PasswordStatus::Current),
                ("guess", PasswordStatus::NotVerified),
            ])
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_matches_saved_psks_against_every_ssid_file() {
        let dir = temp_dir("every-ssid");
        let old_line = old_ssid_line();
        write_aggregate(&dir, "Old", &[&old_line]);
        write_aggregate(&dir, SSID, &[EAPOL_LINE]);
        write_psk(&dir, SSID, 1_700_000_000, "hashcat!");
        write_hashline_dates(&dir, "Old", &[(&old_line, 1_600_000_000)]);
        write_hashline_dates(&dir, SSID, &[(EAPOL_LINE, 1_700_000_000)]);
        let state = state_for(&dir);
        assert_eq!(state.status, PasswordStatus::Current);
        assert_eq!(state.status_key.as_ref().map(|key| key.value.as_str()), Some("hashcat!"));
        assert_eq!(
            state.uncracked.iter().map(|line| line.raw.as_str()).collect::<Vec<_>>(),
            vec![old_line.as_str()]
        );
        assert_eq!(
            state
                .ssids
                .iter()
                .map(|history| (history.ssid.as_str(), history.first_seen))
                .collect::<Vec<_>>(),
            vec![(SSID, Some(1_700_000_000)), ("Old", Some(1_600_000_000))]
        );
        let capture = state.hashline_capture.expect("hashline capture");
        assert!(capture.path.ends_with(&format!("{SSID}_{DASHED}.hc22000")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn jobs_are_filed_under_the_newest_ssids_file_even_when_its_ssid_is_not_utf8() {
        let dir = temp_dir("non-utf8-ssid");
        let old_line = old_ssid_line();
        let non_utf8_line = other_line().replace(ESSID_HEX, &hex(b"Caf\xe9"));
        let newest = write_aggregate(&dir, "Caf", &[&non_utf8_line]);
        let older = write_aggregate(&dir, "Old", &[&old_line]);
        set_mtime(&newest, 1_600_000_000);
        set_mtime(&older, 1_700_000_000);
        write_hashline_dates(&dir, "Caf", &[(&non_utf8_line, 1_700_000_000)]);
        write_hashline_dates(&dir, "Old", &[(&old_line, 1_600_000_000)]);
        let state = state_for(&dir);
        assert_eq!(state.ssids[0].ssid, "Caf");
        let capture = state.hashline_capture.expect("hashline capture");
        assert_eq!(Path::new(&capture.path), newest);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_lists_undated_hashlines_last() {
        let dir = temp_dir("undated-last");
        let other = other_line();
        write_aggregate(&dir, SSID, &[&other, EAPOL_LINE]);
        write_hashline_dates(&dir, SSID, &[(EAPOL_LINE, 1_700_000_000)]);
        let state = state_for(&dir);
        let listed: Vec<(&str, Option<i64>)> =
            state.hashlines.iter().map(|line| (line.raw.as_str(), line.first_captured())).collect();
        assert_eq!(listed, vec![(EAPOL_LINE, Some(1_700_000_000)), (other.as_str(), None)]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_undated_authorized_match_beside_a_dated_m1m2_line_is_current() {
        let dir = temp_dir("undated-authorized");
        let unmatched_challenge = other_challenge_line();
        write_aggregate(&dir, SSID, &[EAPOL_LINE, &unmatched_challenge]);
        write_psk(&dir, SSID, 1_700_000_000, "hashcat!");
        write_hashline_dates(&dir, SSID, &[(&unmatched_challenge, 1_700_000_000)]);
        let state = state_for(&dir);
        let listed: Vec<&str> = state.hashlines.iter().map(|line| line.raw.as_str()).collect();
        assert_eq!(listed, vec![unmatched_challenge.as_str(), EAPOL_LINE]);
        assert_eq!(state.status, PasswordStatus::Current);
        assert_eq!(state.status_key.as_ref().map(|key| key.value.as_str()), Some("hashcat!"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_ssids_with_different_psks_each_match_their_own_lines() {
        let dir = temp_dir("two-ssids");
        let sta = hex_to_bytes("225edc49b7aa").expect("sta");
        let aa = hex_to_bytes("6466b38ec3fc").expect("aa");
        let old_pmkid = pmkid(&derive_pmk("oldpass1", b"Old"), &aa, &sta);
        let old_line = format!(
            "WPA*01*{}*{}*{}*{}***",
            hex(&old_pmkid),
            "6466b38ec3fc",
            "225edc49b7aa",
            hex(b"Old")
        );
        write_aggregate(&dir, "Old", &[&old_line]);
        write_aggregate(&dir, SSID, &[EAPOL_LINE]);
        write_psk(&dir, "Old", 1_600_000_001, "oldpass1");
        write_psk(&dir, SSID, 1_700_000_001, "hashcat!");
        write_hashline_dates(&dir, "Old", &[(&old_line, 1_600_000_000)]);
        write_hashline_dates(&dir, SSID, &[(EAPOL_LINE, 1_700_000_000)]);
        let state = state_for(&dir);
        let matched: BTreeMap<String, BTreeSet<String>> =
            state.keys.iter().map(|key| (key.value.clone(), key.hashline_ids.clone())).collect();
        assert_eq!(
            matched,
            BTreeMap::from([
                ("hashcat!".to_string(), BTreeSet::from([hashline_id(EAPOL_LINE)])),
                ("oldpass1".to_string(), BTreeSet::from([hashline_id(&old_line)])),
            ])
        );
        assert_eq!(state.status, PasswordStatus::Current);
        assert_eq!(state.status_key.as_ref().map(|key| key.value.as_str()), Some("hashcat!"));
        assert!(state.uncracked.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_wps_pbc_capture_is_a_current_psk() {
        let dir = temp_dir("wps-pbc-psk");
        let state = load_ap_state(
            &config_for(&dir),
            BSSID,
            &[make_capture(CaptureType::WpsPbc, 1, "hashcat!", SSID)],
        );
        assert_eq!(
            state.keys.iter().map(|key| (key.key_type, key.value.as_str())).collect::<Vec<_>>(),
            vec![(CaptureType::WpaPsk, "hashcat!")]
        );
        assert_eq!(state.status, PasswordStatus::Current);
        assert_eq!(state.status_key, state.keys.first().cloned());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_dates_a_hashline_from_the_pcap_frame_carrying_its_mic() {
        let dir = temp_dir("pcap-mic");
        write_aggregate(&dir, SSID, &[EAPOL_LINE]);
        let parsed = parse_hc22000(EAPOL_LINE).expect("hashline");
        let mic = hex_to_bytes(MIC).expect("mic");
        let eapol = hex_to_bytes(&parsed.eapol).expect("eapol");
        let m2 = set_mic(&eapol, &mic).expect("set mic");
        let bssid_bytes = hex_to_bytes("6466b38ec3fc").expect("bssid");
        let mut frame = data_header(true, &bssid_bytes, &[0u8; 6]);
        frame.extend_from_slice(&LLC_SNAP_EAPOL);
        frame.extend_from_slice(&m2);
        write_pcap(
            &dir.join(format!("{SSID}_{DASHED}_1700000005_handshake.pcap")),
            &[(frame, 1_700_000_003.5)],
        )
        .expect("write pcap");
        let state = state_for(&dir);
        assert_eq!(state.hashlines[0].captured, vec![1_700_000_003]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_hashlines_captured_dates_them_now_and_replaces_a_bad_record() {
        let dir = temp_dir("record-hashlines");
        let other = other_line();
        write_aggregate(&dir, SSID, &[EAPOL_LINE, &other]);
        let mut bad = Map::new();
        bad.insert(hashline_id(EAPOL_LINE), json!("not a record"));
        MetaStore::new(&dir)
            .update_meta(
                Some(SSID),
                BSSID,
                None,
                MetaFields::new().set("hashlines", Value::Object(bad)),
            )
            .expect("seed bad record");
        let before = SystemTime::now().duration_since(UNIX_EPOCH).expect("time").as_secs() as i64;
        record_hashlines_captured(&dir, Some(SSID), BSSID, [EAPOL_LINE, other.as_str()])
            .expect("record hashlines");
        let state = state_for(&dir);
        let after = SystemTime::now().duration_since(UNIX_EPOCH).expect("time").as_secs() as i64;
        assert!(!state.hashlines.is_empty());
        for line in &state.hashlines {
            let first = line.first_captured().expect("dated");
            assert!(before <= first && first <= after);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_recorded_live_verification_is_read_back() {
        let dir = temp_dir("live-verification");
        let challenge = eapol_challenge_line();
        write_aggregate(&dir, SSID, &[&challenge]);
        write_psk(&dir, SSID, 1_700_000_000, "hashcat!");
        let state = state_for(&dir);
        assert_eq!(state.status, PasswordStatus::NotVerified);
        record_live_verification(&dir, &state.keys[0], true).expect("record verification");
        let state = state_for(&dir);
        assert_eq!(state.status, PasswordStatus::Current);
        assert_eq!(
            state.keys[0]
                .live_verifications
                .iter()
                .map(|verification| verification.correct)
                .collect::<Vec<_>>(),
            vec![true]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_live_verification_of_an_unknown_kind_is_ignored() {
        let dir = temp_dir("unknown-kind");
        write_psk(&dir, SSID, 1_700_000_000, "hashcat!");
        let records = json!([
            {"kind": "PSK", "key": "hashcat!", "at": 1_700_000_001_i64, "correct": true},
            {"kind": "WPA_PSK", "key": "hashcat!", "at": 1_700_000_002_i64, "correct": true}
        ]);
        MetaStore::new(&dir)
            .update_meta(
                Some(SSID),
                BSSID,
                None,
                MetaFields::new().set("live_verifications", records),
            )
            .expect("seed verifications");
        let state = state_for(&dir);
        assert_eq!(
            state.keys[0]
                .live_verifications
                .iter()
                .map(|verification| verification.at)
                .collect::<Vec<_>>(),
            vec![1_700_000_002]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_wps_pin_capture_gives_a_current_psk_key_and_a_pin_key() {
        let dir = temp_dir("wps-pin-keys");
        let capture = PersistedCapture {
            capture_type: CaptureType::WpsPin,
            timestamp: Timestamp::new(1),
            path: "x.txt".to_string(),
            bssid: Bssid::parse(BSSID).expect("bssid"),
            value: Some("hashcat!".to_string()),
            ssid: Some(SSID.to_string()),
            pin: Some("12345670".to_string()),
            ssid_bytes: None,
        };
        let state = load_ap_state(&config_for(&dir), BSSID, &[capture]);
        let mut pairs: Vec<(CaptureType, &str)> =
            state.keys.iter().map(|key| (key.key_type, key.value.as_str())).collect();
        pairs.sort_by_key(|(key_type, value)| (key_type.as_str(), *value));
        assert_eq!(
            pairs,
            vec![(CaptureType::WpaPsk, "hashcat!"), (CaptureType::WpsPin, "12345670")]
        );
        assert_eq!(state.status, PasswordStatus::Current);
        assert_eq!(state.status_key.as_ref().map(|key| key.key_type), Some(CaptureType::WpaPsk));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_psk_saved_in_two_files_keeps_both_captures() {
        let dir = temp_dir("two-captures");
        let wps = make_capture(CaptureType::WpsPbc, 1, "hashcat!", SSID);
        let cracked = make_capture(CaptureType::WpaPsk, 2, "hashcat!", SSID);
        let state = load_ap_state(&config_for(&dir), BSSID, &[wps.clone(), cracked.clone()]);
        assert_eq!(state.keys.len(), 1);
        let key = state.keys.first().expect("key");
        assert_eq!(key.captures, vec![cracked, wps]);
        assert_eq!(key.ap_recovered_at(), Some(1));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_live_verification_is_recorded_in_the_newest_captures_ssid() {
        let dir = temp_dir("verification-ssid");
        let key = Key {
            key_type: CaptureType::WpaPsk,
            value: "hashcat!".to_string(),
            captures: vec![
                make_capture(CaptureType::WpaPsk, 2, "hashcat!", "New"),
                make_capture(CaptureType::WpaPsk, 1, "hashcat!", "Old"),
            ],
            hashline_ids: BTreeSet::new(),
            live_verifications: Vec::new(),
            manual_capture_names: BTreeSet::new(),
            sae_commit_ids: BTreeSet::new(),
        };
        record_live_verification(&dir, &key, true).expect("record verification");
        let store = MetaStore::new(&dir);
        let new_meta = store.read_meta(&store.meta_path(Some("New"), BSSID));
        let stored = new_meta
            .get("live_verifications")
            .and_then(Value::as_array)
            .expect("live verifications");
        assert_eq!(stored.len(), 1);
        let old_meta = store.read_meta(&store.meta_path(Some("Old"), BSSID));
        assert!(!old_meta.contains_key("live_verifications"));
        let _ = fs::remove_dir_all(&dir);
    }
}
