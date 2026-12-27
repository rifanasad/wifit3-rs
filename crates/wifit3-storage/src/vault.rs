//! In-memory index over `captures/` plus the single write path for capture
//! artifacts (baseline `persist/vault.py`).
//!
//! The Vault caches the on-disk capture index and each AP's [`ApState`], and
//! refreshes the cache on every save, so reads never re-scan the directory.
//! This port owns the captures directory and config explicitly (the baseline
//! reads the `Config` class globals); `refresh` re-points at a new config the
//! way the baseline re-reads the mutated global. The `JobManager` coupling
//! (auto-crack submission, startup reconciliation) and the background
//! propagation executor land with `wifit3-vault`; propagation is synchronous
//! here.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use wifit3_crypto::hc22000_format::Hc22000Line;
use wifit3_crypto::state_search::recover_state;
use wifit3_fingerprint::strip_suffix;
use wifit3_protocol::wpa_psk::{is_raw_pmk, psk_matches, psk_verdict};
use wifit3_types::Result;
use wifit3_types::dot11::SaeCommitStatus;
use wifit3_types::error::Wifit3Error;
use wifit3_types::models::{
    AccessPoint, CaptureType, JobValue, PersistedCapture, ToolName, WPS_CAPTURE_TYPES,
};
use wifit3_types::newtypes::{Bssid, SsidBytes, Timestamp};
use wifit3_types::text::displayable_ssid;
use wifit3_types::{bssid_to_dashed, safe_ssid};

use crate::ap_state::{
    ApState, Key, PasswordStatus, load_ap_state, read_hashlines, record_hashline_dates,
};
use crate::capture_history::{load_capture_index, summarize};
use crate::common::parse_legacy_capture_filename;
use crate::config::Config;
use crate::exhaustion::{STATE_SEARCH_IDENTITY, STATE_SEARCH_NAME, record_exhausted};
use crate::meta::{MetaFields, MetaStore, read_meta_unlocked};
use crate::pcap_analysis::{HandshakePcaps, read_handshakes};
use crate::sae_capture::{
    SaeCapture, hc49800_path, read_sae_capture, sae_capture_id, save_sae_capture, write_hc49800,
    write_sae_capture,
};
use crate::sae_recovery::{passphrase_matches, sae_target, store_recovered_state};
use crate::save::{
    SaveResult, consolidate_hc_files, save_handshake as write_handshake_file,
    save_pmkid as write_pmkid_file, write_wep_key, write_wpa_psk, write_wps_pbc, write_wps_pin,
};
use crate::sink::OfflineSink;

/// Capture-kind -> human label, in display order (the baseline `_KIND_LABELS`).
pub const KIND_LABELS: [(CaptureType, &str); 7] = [
    (CaptureType::Hs, "Handshake"),
    (CaptureType::Pmkid, "PMKID"),
    (CaptureType::Sae, "SAE Commit"),
    (CaptureType::Wep, "WEP Key"),
    (CaptureType::WpsPin, "WPS PIN"),
    (CaptureType::WpsPbc, "WPS PBC"),
    (CaptureType::WpaPsk, "WPA PSK"),
];

fn epoch_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|duration| duration.as_secs()).unwrap_or(0)
}

/// The baseline NFKC-normalizes and casefolds; this port lowercases instead
/// (no Unicode-normalization crate in the dependency policy). For ASCII SSIDs
/// — the overwhelming majority — the family key is identical; exotic
/// compatibility characters and special casefold mappings (ß → ss) differ.
fn ssid_family(ssid: &str) -> String {
    strip_suffix(ssid.to_lowercase().trim()).trim_end_matches([' ', '_', '-']).to_string()
}

/// True when two SSIDs share a family: equal after normalization, or one is
/// the other plus a `_`/`-`/` ` separator (name at least 4 characters).
fn related_ssids(left: &str, right: &str) -> bool {
    let left_family = ssid_family(left);
    let right_family = ssid_family(right);
    if left_family.is_empty() || right_family.is_empty() {
        return false;
    }
    if left_family == right_family {
        return true;
    }
    let (shorter, longer) = if left_family.chars().count() <= right_family.chars().count() {
        (&left_family, &right_family)
    } else {
        (&right_family, &left_family)
    };
    if shorter.chars().count() < 4 {
        return false;
    }
    ["_", "-", " "].iter().any(|separator| longer.starts_with(&format!("{shorter}{separator}")))
}

/// True when two BSSIDs differ within the sibling heuristic (`OfflineSink`).
fn sibling_bssids(left: &str, right: &str) -> bool {
    match (OfflineSink::mac_octets(left), OfflineSink::mac_octets(right)) {
        (Some(left_octets), Some(right_octets)) => {
            OfflineSink::is_sibling(&left_octets, &right_octets)
        }
        _ => false,
    }
}

/// True when a save gives an AP (all its SSIDs) its first line, or its first
/// authorized line after only M1+M2 lines; at most twice per AP.
pub fn crosses_auto_crack_threshold(before: &[Hc22000Line], after: &[Hc22000Line]) -> bool {
    if before.is_empty() {
        return !after.is_empty();
    }
    !before.iter().any(Hc22000Line::authorized) && after.iter().any(Hc22000Line::authorized)
}

/// True on the AP's first Commit only: a later one runs the same wordlists for
/// the same passphrase.
pub fn crosses_sae_auto_crack_threshold(sae_commits: &[crate::ap_state::SaeCommitFile]) -> bool {
    sae_commits.len() == 1
}

/// A change listener: gets the BSSID of the AP that changed, or `None` when
/// every AP may have.
pub type ChangeListener = Box<dyn FnMut(Option<&str>)>;

/// The on-disk capture index and the single write path for capture artifacts.
pub struct Vault {
    config: Config,
    index: BTreeMap<String, Vec<PersistedCapture>>,
    ap_states: BTreeMap<String, ApState>,
    pcap_handshakes: BTreeMap<String, Vec<crate::pcap_analysis::FourWayHandshake>>,
    change_listeners: Vec<ChangeListener>,
    probed_ssids_source: Box<dyn Fn() -> Vec<String>>,
    /// The JobManager's end of the auto-crack channel; `None` until wired.
    auto_crack_tx: Option<mpsc::Sender<AutoCrackRequest>>,
    refresh_count: u64,
    change_counts: BTreeMap<String, u64>,
    /// Surfaced as toasts by the app on mount. The ported index load is
    /// infallible, so this stays empty until a fallible path lands.
    pub errors: Vec<String>,
    handshake_pcaps: HandshakePcaps,
}

/// A hashline save's result, plus whether the new hashlines match the saved
/// PSKs (`psk_verdict`; `None` when an unmatched M1+M2 proves nothing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashlineSaveResult {
    pub path: PathBuf,
    pub was_new: bool,
    pub matches_saved_psk: Option<bool>,
}

/// A pending auto-crack submission: the save paths detect the baseline's
/// `_auto_crack`/`_auto_crack_sae` storage-side conditions and hand the decision
/// inputs to the `JobManager` over a channel. The manager owns the Vault, so the
/// reverse edge (Vault calling the manager) would be an ownership cycle; the
/// channel carries data only. The manager still applies the tool-side gates
/// (`auto_crack_config`, `can_crack`) before submitting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoCrackRequest {
    /// The tool the baseline would name: `Config.auto_crack` for hashlines,
    /// always SAE_CPU_CRACK for a Commit.
    pub tool_name: String,
    /// The capture the job cracks: the AP's newest hashline file, or the Commit.
    pub capture: PersistedCapture,
    /// The AP's uncracked hashlines (raw), empty for a Commit.
    pub hashlines: Vec<String>,
    /// This session's probed SSIDs, applied as `extra_passwords` when the
    /// tool's auto-crack config asks for them.
    pub extra_passwords: Vec<String>,
    /// True for the SAE path: no `can_crack` gate (a Commit is not a hashline).
    pub sae: bool,
}

/// Python truthiness of a persisted config value.
fn json_truthy(value: Option<&JobValue>) -> bool {
    match value {
        None | Some(JobValue::Null) => false,
        Some(JobValue::Bool(flag)) => *flag,
        Some(JobValue::Int(number)) => *number != 0,
        Some(JobValue::Float(number)) => *number != 0.0,
        Some(JobValue::String(text)) => !text.is_empty(),
        Some(JobValue::Array(items)) => !items.is_empty(),
        Some(JobValue::Object(map)) => !map.is_empty(),
    }
}

/// `config` plus the probed SSIDs as `extra_passwords`, when it asks for them
/// (the baseline's `Vault.add_probed_ssids`).
pub fn with_probed_ssids(
    config: &BTreeMap<String, JobValue>,
    probed: &[String],
) -> BTreeMap<String, JobValue> {
    if !json_truthy(config.get("probed_ssid_passwords")) {
        return config.clone();
    }
    let mut out = config.clone();
    out.insert(
        "extra_passwords".to_string(),
        JobValue::Array(probed.iter().cloned().map(JobValue::String).collect()),
    );
    out
}

impl Vault {
    /// Builds the Vault over `config`'s captures directory and scans it.
    pub fn new(config: &Config) -> Self {
        let mut vault = Self {
            config: config.clone(),
            index: BTreeMap::new(),
            ap_states: BTreeMap::new(),
            pcap_handshakes: BTreeMap::new(),
            change_listeners: Vec::new(),
            probed_ssids_source: Box::new(Vec::new),
            auto_crack_tx: None,
            refresh_count: 0,
            change_counts: BTreeMap::new(),
            errors: Vec::new(),
            handshake_pcaps: HandshakePcaps::new(),
        };
        vault.refresh(config);
        vault
    }

    fn captures_dir(&self) -> &Path {
        Path::new(&self.config.captures_dir)
    }

    /// Re-scan the current captures directory into the cache.
    pub fn refresh(&mut self, config: &Config) {
        self.config = config.clone();
        self.index = load_capture_index(&self.config);
        self.notify_changed(None);
    }

    /// The listener gets the BSSID of the AP that changed, or `None` when
    /// every AP may have. Listeners cannot re-enter the Vault.
    pub fn subscribe(&mut self, listener: impl FnMut(Option<&str>) + 'static) {
        self.change_listeners.push(Box::new(listener));
    }

    /// Where cracking jobs read this session's probed SSIDs, tried before the
    /// wordlists.
    pub fn set_probed_ssids_source(&mut self, source: impl Fn() -> Vec<String> + 'static) {
        self.probed_ssids_source = Box::new(source);
    }

    /// Hand the JobManager's channel end to the Vault; the save paths'
    /// auto-crack requests flow through it (plan §8.2: the manager owns the
    /// Vault, so the trigger crosses the crate boundary as data, not a call).
    pub fn set_auto_crack_sink(&mut self, sender: mpsc::Sender<AutoCrackRequest>) {
        self.auto_crack_tx = Some(sender);
    }

    /// `config` plus this session's probed SSIDs as `extra_passwords`, when it
    /// asks for them.
    pub fn add_probed_ssids(
        &self,
        config: &BTreeMap<String, JobValue>,
    ) -> BTreeMap<String, JobValue> {
        with_probed_ssids(config, &self.probed_ssids())
    }

    /// This session's probed SSIDs, sorted.
    pub fn probed_ssids(&self) -> Vec<String> {
        let mut ssids = (self.probed_ssids_source)();
        ssids.sort();
        ssids
    }

    /// Changes whenever the AP's captures or state may; a cache key for readers.
    pub fn revision(&self, bssid: &str) -> (u64, u64) {
        (self.refresh_count, self.change_counts.get(bssid).copied().unwrap_or(0))
    }

    /// Bump the AP's revision and drop its cached state (every AP's for
    /// `None`), then tell the listeners.
    pub fn notify_changed(&mut self, bssid: Option<&str>) {
        match bssid {
            None => {
                self.refresh_count += 1;
                self.ap_states.clear();
                self.pcap_handshakes.clear();
            }
            Some(bssid) => {
                *self.change_counts.entry(bssid.to_string()).or_insert(0) += 1;
                self.ap_states.remove(bssid);
                self.pcap_handshakes.remove(bssid);
            }
        }
        for listener in &mut self.change_listeners {
            listener(bssid);
        }
    }

    fn insert_capture(&mut self, capture: PersistedCapture) {
        let bssid = capture.bssid.to_string();
        self.index.entry(bssid.clone()).or_default().insert(0, capture);
        self.notify_changed(Some(&bssid));
    }

    // ----- reads -----

    /// This AP's saved captures, newest-first (empty if none).
    pub fn persisted(&self, bssid: &str) -> &[PersistedCapture] {
        self.index.get(bssid).map(Vec::as_slice).unwrap_or(&[])
    }

    /// The cached state for `bssid`, or `None` while it has not been loaded.
    pub fn cached_ap_state(&self, bssid: &str) -> Option<&ApState> {
        self.ap_states.get(bssid)
    }

    /// The AP's keys, hashlines and password status, cached until the AP
    /// changes.
    pub fn ap_state(&mut self, bssid: &str) -> ApState {
        if let Some(state) = self.ap_states.get(bssid) {
            return state.clone();
        }
        let revision = self.revision(bssid);
        let captures = self.index.get(bssid).cloned().unwrap_or_default();
        let state = load_ap_state(&self.config, bssid, &captures);
        if self.revision(bssid) != revision {
            // Changed by another caller meanwhile: do not cache it.
            self.ap_states.remove(bssid);
        } else {
            self.ap_states.insert(bssid.to_string(), state.clone());
        }
        self.record_pcap_dates(&state);
        state
    }

    /// The AP's 4-ways read from its pcaps, newest first, cached until the AP
    /// changes.
    pub fn pcap_handshakes(&mut self, bssid: &str) -> Vec<crate::pcap_analysis::FourWayHandshake> {
        if let Some(handshakes) = self.pcap_handshakes.get(bssid) {
            return handshakes.clone();
        }
        let revision = self.revision(bssid);
        let paths: Vec<PathBuf> = self
            .index
            .get(bssid)
            .map(|captures| {
                captures
                    .iter()
                    .filter(|capture| capture.path.ends_with(".pcap"))
                    .map(|capture| PathBuf::from(&capture.path))
                    .collect()
            })
            .unwrap_or_default();
        let handshakes = read_handshakes(bssid, self.ssid(bssid).as_deref(), &paths);
        if self.revision(bssid) != revision {
            self.pcap_handshakes.remove(bssid);
        } else {
            self.pcap_handshakes.insert(bssid.to_string(), handshakes.clone());
        }
        handshakes
    }

    /// Save the dates read from pcaps to the .meta, so they are read once.
    fn record_pcap_dates(&self, state: &ApState) {
        let mut by_ssid: BTreeMap<String, BTreeMap<String, Vec<i64>>> = BTreeMap::new();
        for hashline in &state.hashlines {
            if hashline.dated_from_pcaps {
                by_ssid
                    .entry(hashline.line.ssid())
                    .or_default()
                    .insert(hashline.id.clone(), hashline.captured.clone());
            }
        }
        for (ssid, dates) in by_ssid {
            // A failed .meta date write only means the dates are re-read next time.
            let _ = record_hashline_dates(self.captures_dir(), Some(&ssid), &state.bssid, &dates);
        }
    }

    /// The AP's SSID from its newest capture.
    pub fn ssid(&self, bssid: &str) -> Option<String> {
        self.ssid_capture(bssid).and_then(|capture| capture.ssid.clone())
    }

    /// `ssid` as the UI shows it: from its hashline's SSID bytes when it has
    /// them.
    pub fn displayed_ssid(&self, bssid: &str) -> Option<String> {
        let capture = self.ssid_capture(bssid)?;
        match &capture.ssid_bytes {
            None => capture.ssid.clone(),
            Some(bytes) => Some(displayable_ssid(bytes.as_bytes())),
        }
    }

    /// A PSK is saved under the SSID it cracked, whenever it cracked, so PSK
    /// files come last; a .pcap only knows the filename-safe form.
    fn ssid_capture(&self, bssid: &str) -> Option<&PersistedCapture> {
        let mut captures: Vec<&PersistedCapture> = self.persisted(bssid).iter().collect();
        captures.sort_by_key(|capture| capture.capture_type == CaptureType::WpaPsk);
        let mut pcap_capture: Option<&PersistedCapture> = None;
        for capture in captures {
            if capture.ssid.is_some() {
                if !capture.path.ends_with(".pcap") {
                    return Some(capture);
                }
                if pcap_capture.is_none() {
                    pcap_capture = Some(capture);
                }
            }
        }
        pcap_capture
    }

    /// Every saved capture across all APs, unordered (callers sort as needed).
    pub fn all_captures(&self) -> Vec<PersistedCapture> {
        self.index.values().flatten().cloned().collect()
    }

    /// Copyable text for a capture: its stored value (WEP/WPS), else the file's
    /// own contents (HS/PMKID hashlines). Empty string if unreadable.
    pub fn capture_payload(&self, capture: &PersistedCapture) -> String {
        if let Some(value) = &capture.value {
            return value.clone();
        }
        fs::read(&capture.path)
            .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
            .unwrap_or_default()
    }

    /// One-line count of every saved capture, or `None` when nothing is saved.
    pub fn summary(&self) -> Option<String> {
        let (handshakes, pmkids, weps, psks) = summarize(&self.index);
        let plural = |count: usize| if count != 1 { "s" } else { "" };
        let mut parts = Vec::new();
        if handshakes > 0 {
            parts.push(format!("{handshakes} handshake{}", plural(handshakes)));
        }
        if pmkids > 0 {
            parts.push(format!("{pmkids} PMKID{}", plural(pmkids)));
        }
        if weps > 0 {
            parts.push(format!("{weps} WEP key{}", plural(weps)));
        }
        if psks > 0 {
            parts.push(format!("{psks} PSK{}", plural(psks)));
        }
        if parts.is_empty() { None } else { Some(parts.join(", ")) }
    }

    /// Per-kind rollup for the Focus "Existing captures" panel:
    /// `(label, (newest capture, count))`, absent kinds omitted, kind order.
    pub fn detailed_summary(&self, ap: &AccessPoint) -> Vec<(String, (PersistedCapture, usize))> {
        let captures = self.persisted(&ap.bssid.to_string());
        let mut result = Vec::new();
        for (kind, label) in KIND_LABELS {
            let matching: Vec<&PersistedCapture> =
                captures.iter().filter(|capture| capture.capture_type == kind).collect();
            if matching.is_empty() {
                continue;
            }
            // Python `max` keeps the first maximum; the index is newest-first.
            let mut newest = matching[0];
            for capture in &matching[1..] {
                if capture.timestamp.get() > newest.timestamp.get() {
                    newest = capture;
                }
            }
            result.push((label.to_string(), ((*newest).clone(), matching.len())));
        }
        result
    }

    /// The passphrase held for this AP: recovered this session (PBC/PIN), else
    /// the saved one. A WPS PIN alone does not count.
    pub fn known_psk(&mut self, ap: &AccessPoint) -> Option<String> {
        ap.wps_pbc_psk
            .clone()
            .or_else(|| ap.wps_pin_psk.clone())
            .or_else(|| self.saved_psk(&ap.bssid.to_string()))
    }

    /// The saved PSK the AP's password status names CURRENT or NOT VERIFIED;
    /// a STALE one is not held.
    fn saved_psk(&mut self, bssid: &str) -> Option<String> {
        if self.persisted(bssid).is_empty() {
            return None;
        }
        let state = self.ap_state(bssid);
        let key = state.status_key?;
        if key.key_type != CaptureType::WpaPsk {
            return None;
        }
        match state.status {
            PasswordStatus::Current | PasswordStatus::NotVerified => Some(key.value),
            _ => None,
        }
    }

    /// True once we hold this AP's passphrase.
    pub fn has_psk(&mut self, ap: &AccessPoint) -> bool {
        self.known_psk(ap).is_some()
    }

    /// Check a PSK or 64-hex raw PMK against the AP's saved hashlines.
    pub fn verify_wpa_psk(&self, bssid: &str, psk: &str) -> Option<bool> {
        let captures = self.index.get(bssid).cloned().unwrap_or_default();
        let lines: Vec<Hc22000Line> =
            read_hashlines(bssid, &captures).into_iter().map(|(_, (_, line))| line).collect();
        psk_verdict(&[psk.to_string()], &lines)
    }

    /// Save `psk` for every related AP (SSID family or sibling BSSID); returns
    /// their BSSIDs. The baseline runs this on a one-worker background thread;
    /// this port is synchronous and the caller spawns if it wants async.
    pub fn propagate_verified_psk(
        &mut self,
        source_bssid: &str,
        source_ssid: Option<&str>,
        psk: &str,
    ) -> Result<Vec<String>> {
        let mut matched = Vec::new();
        for (bssid, ssid) in self.related_aps(source_bssid, source_ssid) {
            let state = self.ap_state(&bssid);
            if state.keys.iter().any(|key| key.value == psk) {
                continue;
            }
            let captures = self.index.get(&bssid).cloned().unwrap_or_default();
            let matches_hashline = read_hashlines(&bssid, &captures)
                .iter()
                .any(|(_, (_, line))| psk_matches(psk, line));
            let matches_commit = !is_raw_pmk(psk)
                && state.sae_commits.iter().any(|commit| {
                    commit
                        .target
                        .as_ref()
                        .is_some_and(|target| passphrase_matches(target, psk.as_bytes()))
                });
            if matches_hashline || matches_commit {
                self.save_wpa_psk(ssid.as_deref(), &bssid, psk, false, None)?;
                matched.push(bssid);
            }
        }
        Ok(matched)
    }

    /// Every other saved AP in the SSID family or a sibling BSSID, with its
    /// SSID.
    fn related_aps(&self, bssid: &str, ssid: Option<&str>) -> Vec<(String, Option<String>)> {
        let mut related = Vec::new();
        for other in self.index.keys() {
            if other == bssid {
                continue;
            }
            let other_ssid = self.ssid(other);
            let family = ssid.is_some_and(|ssid| {
                other_ssid.as_deref().is_some_and(|other_ssid| related_ssids(ssid, other_ssid))
            });
            if family || sibling_bssids(bssid, other) {
                related.push((other.clone(), other_ssid));
            }
        }
        related
    }

    pub fn has_handshake(&self, ap: &AccessPoint) -> bool {
        self.has(ap, CaptureType::Hs)
    }

    pub fn has_pmkid(&self, ap: &AccessPoint) -> bool {
        self.has(ap, CaptureType::Pmkid)
    }

    pub fn has_wep_key(&self, ap: &AccessPoint) -> bool {
        self.has(ap, CaptureType::Wep)
    }

    pub fn has_wps_psk(&self, ap: &AccessPoint) -> bool {
        self.persisted(&ap.bssid.to_string())
            .iter()
            .any(|capture| WPS_CAPTURE_TYPES.contains(&capture.capture_type) && has_value(capture))
    }

    /// Newest saved WPS credential for this AP (PIN- or PBC-derived), or None.
    pub fn wps_capture(&self, ap: &AccessPoint) -> Option<PersistedCapture> {
        self.persisted(&ap.bssid.to_string())
            .iter()
            .find(|capture| WPS_CAPTURE_TYPES.contains(&capture.capture_type) && has_value(capture))
            .cloned()
    }

    fn has(&self, ap: &AccessPoint, kind: CaptureType) -> bool {
        self.persisted(&ap.bssid.to_string()).iter().any(|capture| capture.capture_type == kind)
    }

    // ----- writes (persist to disk, then fold into the cache) -----

    /// `manual`: typed in, not recovered from the AP, so unverified until a
    /// live check.
    pub fn save_wep_key(
        &mut self,
        ap: &AccessPoint,
        key: &[u8],
        manual: bool,
    ) -> Result<Option<SaveResult>> {
        if key.is_empty() {
            return Ok(None);
        }
        let bssid = ap.bssid.to_string();
        let value = key.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let result = match self.saved_key(&bssid, CaptureType::Wep, Some(&value), None) {
            Some(capture) => SaveResult { path: PathBuf::from(&capture.path), was_new: false },
            None => {
                SaveResult { path: write_wep_key(self.captures_dir(), ap, key)?, was_new: true }
            }
        };
        self.update_meta(
            ap.ssid.as_deref(),
            &bssid,
            ap.ssid_bytes.as_ref().map(SsidBytes::as_bytes),
        )?;
        if result.was_new {
            if manual {
                crate::ap_state::record_manual_capture(
                    self.captures_dir(),
                    ap.ssid.as_deref(),
                    &bssid,
                    &result.path,
                )?;
            }
            self.insert_capture(PersistedCapture {
                capture_type: CaptureType::Wep,
                timestamp: Timestamp::new(epoch_now()),
                path: result.path.to_string_lossy().into_owned(),
                bssid: ap.bssid,
                value: Some(value),
                ssid: ap.ssid.clone(),
                pin: None,
                ssid_bytes: None,
            });
        } else if !manual {
            // The AP gave up a key already saved: a correct live check.
            self.record_key_recovered_again(&bssid, (CaptureType::Wep, value))?;
        }
        Ok(Some(result))
    }

    /// `manual`: typed in, not recovered from the AP, so unverified until a
    /// live check.
    pub fn save_wps_pin(
        &mut self,
        ap: &AccessPoint,
        pin: &str,
        psk: Option<&str>,
        manual: bool,
    ) -> Result<Option<SaveResult>> {
        if psk == Some("") {
            return Ok(None);
        }
        let bssid = ap.bssid.to_string();
        let result = match self.saved_key(&bssid, CaptureType::WpsPin, psk, Some(pin)) {
            Some(capture) => SaveResult { path: PathBuf::from(&capture.path), was_new: false },
            None => SaveResult {
                path: write_wps_pin(self.captures_dir(), ap, pin, psk)?,
                was_new: true,
            },
        };
        self.update_meta(
            ap.ssid.as_deref(),
            &bssid,
            ap.ssid_bytes.as_ref().map(SsidBytes::as_bytes),
        )?;
        if result.was_new {
            if manual {
                crate::ap_state::record_manual_capture(
                    self.captures_dir(),
                    ap.ssid.as_deref(),
                    &bssid,
                    &result.path,
                )?;
            }
            self.insert_capture(PersistedCapture {
                capture_type: CaptureType::WpsPin,
                timestamp: Timestamp::new(epoch_now()),
                path: result.path.to_string_lossy().into_owned(),
                bssid: ap.bssid,
                value: psk.map(str::to_string),
                ssid: ap.ssid.clone(),
                pin: Some(pin.to_string()),
                ssid_bytes: None,
            });
        } else if psk.is_some() && !manual {
            self.record_key_recovered_again(
                &bssid,
                (CaptureType::WpaPsk, psk.expect("psk checked").to_string()),
            )?;
        }
        Ok(Some(result))
    }

    pub fn save_wps_pbc(&mut self, ap: &AccessPoint, psk: &str) -> Result<Option<SaveResult>> {
        if psk.is_empty() {
            return Ok(None);
        }
        let bssid = ap.bssid.to_string();
        let result = match self.saved_key(&bssid, CaptureType::WpsPbc, Some(psk), None) {
            Some(capture) => SaveResult { path: PathBuf::from(&capture.path), was_new: false },
            None => {
                SaveResult { path: write_wps_pbc(self.captures_dir(), ap, psk)?, was_new: true }
            }
        };
        self.update_meta(
            ap.ssid.as_deref(),
            &bssid,
            ap.ssid_bytes.as_ref().map(SsidBytes::as_bytes),
        )?;
        if result.was_new {
            self.insert_capture(PersistedCapture {
                capture_type: CaptureType::WpsPbc,
                timestamp: Timestamp::new(epoch_now()),
                path: result.path.to_string_lossy().into_owned(),
                bssid: ap.bssid,
                value: Some(psk.to_string()),
                ssid: ap.ssid.clone(),
                pin: None,
                ssid_bytes: None,
            });
        } else {
            self.record_key_recovered_again(&bssid, (CaptureType::WpaPsk, psk.to_string()))?;
        }
        Ok(Some(result))
    }

    /// `manual`: typed in, not cracked or recovered from the AP.
    pub fn save_wpa_psk(
        &mut self,
        ssid: Option<&str>,
        bssid: &str,
        psk: &str,
        manual: bool,
        ssid_bytes: Option<&[u8]>,
    ) -> Result<Option<SaveResult>> {
        if psk.is_empty() {
            return Ok(None);
        }
        let bssid_key = Bssid::parse(bssid)?;
        let result = match self.saved_key(bssid, CaptureType::WpaPsk, Some(psk), None) {
            Some(capture) => SaveResult { path: PathBuf::from(&capture.path), was_new: false },
            None => SaveResult {
                path: write_wpa_psk(self.captures_dir(), ssid, &bssid_key, psk)?,
                was_new: true,
            },
        };
        self.update_meta(ssid, bssid, ssid_bytes)?;
        if result.was_new {
            if manual {
                crate::ap_state::record_manual_capture(
                    self.captures_dir(),
                    ssid,
                    bssid,
                    &result.path,
                )?;
            }
            self.insert_capture(PersistedCapture {
                capture_type: CaptureType::WpaPsk,
                timestamp: Timestamp::new(epoch_now()),
                path: result.path.to_string_lossy().into_owned(),
                bssid: bssid_key,
                value: Some(psk.to_string()),
                ssid: ssid.map(str::to_string),
                pin: None,
                ssid_bytes: ssid_bytes.map(SsidBytes::new),
            });
        }
        Ok(Some(result))
    }

    /// The AP's indexed capture of this type holding `value` (and `pin`).
    fn saved_key(
        &self,
        bssid: &str,
        capture_type: CaptureType,
        value: Option<&str>,
        pin: Option<&str>,
    ) -> Option<PersistedCapture> {
        self.persisted(bssid)
            .iter()
            .find(|capture| {
                capture.capture_type == capture_type
                    && capture.value.as_deref() == value
                    && capture.pin.as_deref() == pin
            })
            .cloned()
    }

    /// The AP gave up a key already saved: a correct live check, so it is
    /// CURRENT again.
    fn record_key_recovered_again(
        &mut self,
        bssid: &str,
        key_id: (CaptureType, String),
    ) -> Result<()> {
        let state = self.ap_state(bssid);
        let Some(key) = state.keys.iter().find(|key| key.id() == key_id).cloned() else {
            return Ok(());
        };
        self.record_live_verification(&key, true)
    }

    /// Note that a live check against the AP accepted or rejected the key.
    pub fn record_live_verification(&mut self, key: &Key, correct: bool) -> Result<()> {
        crate::ap_state::record_live_verification(self.captures_dir(), key, correct)?;
        match key.newest_capture() {
            Some(capture) => self.notify_changed(Some(&capture.bssid.to_string())),
            None => self.notify_changed(None),
        }
        Ok(())
    }

    fn update_meta(
        &self,
        ssid: Option<&str>,
        bssid: &str,
        ssid_bytes: Option<&[u8]>,
    ) -> Result<()> {
        MetaStore::new(self.captures_dir()).update_meta(
            ssid,
            bssid,
            ssid_bytes,
            MetaFields::new(),
        )?;
        Ok(())
    }

    // ----- hashline saves -----

    /// Save the AP's 4-way handshake for `client_mac`, and its pcap when
    /// `save_pcap` is on.
    pub fn save_handshake(
        &mut self,
        ap: &AccessPoint,
        client_mac: &str,
    ) -> Result<Option<HashlineSaveResult>> {
        let captures_dir = self.captures_dir().to_path_buf();
        let result = self.save_hashlines(ap, CaptureType::Hs, move || {
            write_handshake_file(&captures_dir, ap, client_mac)
        })?;
        if result.is_some() && self.config.save_pcap {
            self.index_handshake_pcap(ap, client_mac);
        }
        Ok(result)
    }

    /// Save the AP's PMKID for `client_mac`.
    pub fn save_pmkid(
        &mut self,
        ap: &AccessPoint,
        client_mac: &str,
    ) -> Result<Option<HashlineSaveResult>> {
        let captures_dir = self.captures_dir().to_path_buf();
        self.save_hashlines(ap, CaptureType::Pmkid, move || {
            write_pmkid_file(&captures_dir, ap, client_mac)
        })
    }

    /// Hand a request to the JobManager, when a sink is wired. A disconnected
    /// receiver means nothing is listening; the save still succeeded.
    fn offer_auto_crack(&self, request: AutoCrackRequest) {
        if let Some(sender) = &self.auto_crack_tx {
            let _ = sender.send(request);
        }
    }

    /// The baseline's `_auto_crack`: the storage-side conditions (a named tool,
    /// a non-CURRENT status, a crossed threshold or a newly stale one, and a
    /// hashline capture to crack) become a request; the tool-side gates
    /// (`auto_crack_config`, `can_crack`) stay with the manager.
    fn auto_crack(&mut self, bssid: &str, before: &ApState) {
        let Some(tool_name) = self.config.auto_crack.map(|tool| tool.as_str().to_string()) else {
            return;
        };
        let after = self.ap_state(bssid);
        if after.status == PasswordStatus::Current {
            return;
        }
        let became_stale =
            before.status == PasswordStatus::Current && after.status == PasswordStatus::Stale;
        let before_lines: Vec<Hc22000Line> =
            before.hashlines.iter().map(|hashline| hashline.line.clone()).collect();
        let after_lines: Vec<Hc22000Line> =
            after.hashlines.iter().map(|hashline| hashline.line.clone()).collect();
        if !(crosses_auto_crack_threshold(&before_lines, &after_lines) || became_stale) {
            return;
        }
        let Some(capture) = after.hashline_capture.clone() else {
            return;
        };
        let hashlines: Vec<String> =
            after.uncracked.iter().map(|hashline| hashline.raw.clone()).collect();
        self.offer_auto_crack(AutoCrackRequest {
            tool_name,
            capture,
            hashlines,
            extra_passwords: self.probed_ssids(),
            sae: false,
        });
    }

    /// The baseline's `_auto_crack_sae`: whichever tool auto-crack names, the
    /// SAE tool is the one that reads a Commit, and only the first Commit of an
    /// AP crosses the threshold.
    fn auto_crack_sae(&mut self, capture: &PersistedCapture) {
        if self.config.auto_crack.is_none() {
            return;
        }
        let bssid = capture.bssid.to_string();
        let state = self.ap_state(&bssid);
        if state.status == PasswordStatus::Current {
            return;
        }
        if !crosses_sae_auto_crack_threshold(&state.sae_commits) {
            return;
        }
        self.offer_auto_crack(AutoCrackRequest {
            tool_name: ToolName::SaeCpuCrack.as_str().to_string(),
            capture: capture.clone(),
            hashlines: Vec::new(),
            extra_passwords: self.probed_ssids(),
            sae: true,
        });
    }

    /// Run `write`; date its new hashlines in the .meta and check them against
    /// the saved PSKs. Unless one matches, the baseline auto-cracks the AP's
    /// uncracked hashlines — the request goes to `wifit3-vault`'s `JobManager`
    /// over the auto-crack channel.
    fn save_hashlines(
        &mut self,
        ap: &AccessPoint,
        kind: CaptureType,
        write: impl FnOnce() -> Result<Option<SaveResult>>,
    ) -> Result<Option<HashlineSaveResult>> {
        let bssid = ap.bssid.to_string();
        let state = self.ap_state(&bssid);
        let Some(result) = write()? else {
            return Ok(None);
        };
        self.update_meta(
            ap.ssid.as_deref(),
            &bssid,
            ap.ssid_bytes.as_ref().map(SsidBytes::as_bytes),
        )?;
        if !result.was_new {
            return Ok(Some(HashlineSaveResult {
                path: result.path,
                was_new: false,
                matches_saved_psk: None,
            }));
        }
        let capture = PersistedCapture {
            capture_type: kind,
            timestamp: Timestamp::new(epoch_now()),
            path: result.path.to_string_lossy().into_owned(),
            bssid: ap.bssid,
            value: None,
            ssid: ap.ssid.clone(),
            pin: None,
            ssid_bytes: ap.ssid_bytes.clone(),
        };
        let mut with_capture = self.index.get(&bssid).cloned().unwrap_or_default();
        with_capture.insert(0, capture.clone());
        let after = read_hashlines(&bssid, &with_capture);
        let before: BTreeSet<String> =
            state.hashlines.iter().map(|hashline| hashline.id.clone()).collect();
        let new_lines: Vec<Hc22000Line> = after
            .iter()
            .filter(|(id, _)| !before.contains(id))
            .map(|(_, (_, line))| line.clone())
            .collect();
        let mut psks: BTreeSet<String> = BTreeSet::new();
        let mut matches_saved_psk = None;
        if !new_lines.is_empty() {
            crate::ap_state::record_hashlines_captured(
                self.captures_dir(),
                ap.ssid.as_deref(),
                &bssid,
                after
                    .iter()
                    .filter(|(id, _)| !before.contains(id))
                    .map(|(_, (raw, _))| raw.as_str()),
            )?;
            for key in &state.keys {
                if key.key_type == CaptureType::WpaPsk {
                    psks.insert(key.value.clone());
                }
            }
            psks.extend(ap.wps_pbc_psk.clone());
            psks.extend(ap.wps_pin_psk.clone());
            psks.retain(|value| !value.is_empty());
            let psk_list: Vec<String> = psks.iter().cloned().collect();
            matches_saved_psk = psk_verdict(&psk_list, &new_lines);
        }
        self.insert_capture(capture);
        if !new_lines.is_empty() && matches_saved_psk != Some(true) {
            let mut related_psks: BTreeSet<String> = BTreeSet::new();
            for (other, _) in self.related_aps(&bssid, ap.ssid.as_deref()) {
                let other_state = self.ap_state(&other);
                for key in &other_state.keys {
                    if key.key_type == CaptureType::WpaPsk {
                        related_psks.insert(key.value.clone());
                    }
                }
            }
            let candidates: Vec<String> = related_psks.difference(&psks).cloned().collect();
            for psk in candidates {
                if new_lines.iter().any(|line| psk_matches(&psk, line)) {
                    self.save_wpa_psk(ap.ssid.as_deref(), &bssid, &psk, false, None)?;
                    psks.insert(psk);
                }
            }
            let psk_list: Vec<String> = psks.iter().cloned().collect();
            matches_saved_psk = psk_verdict(&psk_list, &new_lines);
        }
        if matches_saved_psk != Some(true) {
            self.auto_crack(&bssid, &state);
        }
        Ok(Some(HashlineSaveResult { path: result.path, was_new: true, matches_saved_psk }))
    }

    /// Index the handshake pcaps [`HandshakePcaps`] just wrote (the baseline's
    /// `save_handshake` pcap half).
    fn index_handshake_pcap(&mut self, ap: &AccessPoint, client_mac: &str) {
        let bssid = ap.bssid.to_string();
        let captures_dir = self.captures_dir().to_path_buf();
        let written = self.handshake_pcaps.save(ap, client_mac, &captures_dir, epoch_now() as i64);
        let indexed: BTreeSet<String> =
            self.persisted(&bssid).iter().map(|capture| capture.path.clone()).collect();
        for path in &written {
            if indexed.contains(&path.to_string_lossy().into_owned()) {
                continue;
            }
            let name = path
                .file_name()
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_default();
            // fresh_capture_path names always parse; keep the baseline's guard.
            let Some(parsed) = parse_legacy_capture_filename(&name) else {
                continue;
            };
            self.index.entry(bssid.clone()).or_default().insert(
                0,
                PersistedCapture {
                    capture_type: CaptureType::Hs,
                    timestamp: Timestamp::new(parsed.epoch),
                    path: path.to_string_lossy().into_owned(),
                    bssid: ap.bssid,
                    value: None,
                    ssid: Some(safe_ssid(ap.ssid.as_deref())),
                    pin: None,
                    ssid_bytes: None,
                },
            );
        }
        if !written.is_empty() {
            self.notify_changed(Some(&bssid));
        }
    }

    /// Write a SAE Commit and its PWE to the captures directory.
    pub fn save_sae_commit(&mut self, capture: &SaeCapture) -> Result<SaveResult> {
        if capture.ssid.is_none() || capture.ssid_bytes.is_none() {
            return Err(Wifit3Error::Message(
                "Cannot save an SAE Commit when the SSID is hidden".to_string(),
            ));
        }
        let result = save_sae_capture(self.captures_dir(), capture)?;
        self.update_meta(capture.ssid.as_deref(), &capture.bssid, capture.ssid_bytes.as_deref())?;
        if result.was_new {
            let name = result
                .path
                .file_name()
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_default();
            let Some(parsed) = parse_legacy_capture_filename(&name) else {
                return Err(Wifit3Error::Message(format!(
                    "{name} is not a wifit3 capture file name"
                )));
            };
            let persisted = PersistedCapture {
                capture_type: CaptureType::Sae,
                timestamp: Timestamp::new(parsed.epoch),
                path: result.path.to_string_lossy().into_owned(),
                bssid: Bssid::parse(&capture.bssid)?,
                value: None,
                ssid: capture.ssid.clone(),
                pin: None,
                ssid_bytes: capture.ssid_bytes.as_deref().map(SsidBytes::new),
            };
            let auto_crack_capture = persisted.clone();
            self.insert_capture(persisted);
            let bssid = capture.bssid.clone();
            let own_psks: BTreeSet<String> =
                self.ap_state(&bssid).keys.iter().map(|key| key.value.clone()).collect();
            let mut related_psks: BTreeSet<String> = BTreeSet::new();
            for (other, _) in self.related_aps(&bssid, capture.ssid.as_deref()) {
                let other_state = self.ap_state(&other);
                for key in &other_state.keys {
                    if key.key_type == CaptureType::WpaPsk && !is_raw_pmk(&key.value) {
                        related_psks.insert(key.value.clone());
                    }
                }
            }
            let target = sae_target(capture);
            let candidates: Vec<String> = related_psks.difference(&own_psks).cloned().collect();
            for psk in candidates {
                if let Some(target) = &target {
                    if passphrase_matches(target, psk.as_bytes()) {
                        self.save_wpa_psk(capture.ssid.as_deref(), &bssid, &psk, false, None)?;
                        break;
                    }
                }
            }
            if capture.method != SaeCommitStatus::HashToElementPublicKey {
                self.auto_crack_sae(&auto_crack_capture);
            }
        }
        Ok(result)
    }

    // ----- filesystem ops (the screen goes through these, never touches disk) -----

    /// Delete every file of the AP in the captures directory (each SSID's
    /// captures and .meta, the WPS resume file) and drop the cache entries
    /// backed by them.
    pub fn delete_ap(&mut self, bssid: &str) -> Result<()> {
        let needle = format!("_{}", bssid_to_dashed(bssid));
        let mut paths: BTreeSet<PathBuf> =
            self.persisted(bssid).iter().map(|capture| PathBuf::from(&capture.path)).collect();
        if let Ok(entries) = fs::read_dir(self.captures_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                // The baseline globs directories too; unlinking one would only
                // fail, so this port skips non-files.
                if path.is_file() && ap_glob_matches(&name, &needle) {
                    paths.insert(path);
                }
            }
        }
        paths.insert(self.captures_dir().join(crate::wps_run_state_name(bssid)));
        self.delete_files(bssid, &paths)
    }

    /// Delete every capture file holding the AP's key `key_id` (and any key
    /// held only in those files), with their live checks and Add key marks.
    pub fn delete_key(&mut self, bssid: &str, key_id: (CaptureType, String)) -> Result<()> {
        let state = self.ap_state(bssid);
        let Some(key) = state.keys.iter().find(|key| key.id() == key_id).cloned() else {
            return Ok(());
        };
        let paths: BTreeSet<PathBuf> =
            key.captures.iter().map(|capture| PathBuf::from(&capture.path)).collect();
        let removed: Vec<Key> = state
            .keys
            .iter()
            .filter(|key| {
                key.captures.iter().all(|capture| paths.contains(&PathBuf::from(&capture.path)))
            })
            .cloned()
            .collect();
        let mut first_error = self.delete_files(bssid, &paths).err();
        let gone: Vec<Key> = removed
            .into_iter()
            .filter(|key| key.captures.iter().all(|capture| !Path::new(&capture.path).exists()))
            .collect();
        for gone_key in &gone {
            if let Err(error) = crate::ap_state::forget_key(self.captures_dir(), gone_key) {
                if first_error.is_none() {
                    first_error = Some(Wifit3Error::Io(error));
                }
            }
        }
        if !gone.is_empty() {
            self.notify_changed(Some(bssid));
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Delete `paths`, drop the deleted ones from the index and notify every
    /// BSSID that lost one; returns the first failed delete.
    fn delete_files(&mut self, bssid: &str, paths: &BTreeSet<PathBuf>) -> Result<()> {
        let mut first_error: Option<Wifit3Error> = None;
        for path in paths {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(Wifit3Error::Io(error));
                    }
                }
            }
        }
        let deleted: BTreeSet<PathBuf> =
            paths.iter().filter(|path| !path.exists()).cloned().collect();
        let mut changed: BTreeSet<String> = BTreeSet::from([bssid.to_string()]);
        for (indexed_bssid, captures) in self.index.iter_mut() {
            let remaining: Vec<PersistedCapture> = captures
                .iter()
                .filter(|capture| !deleted.contains(Path::new(&capture.path)))
                .cloned()
                .collect();
            if remaining.len() == captures.len() {
                continue;
            }
            changed.insert(indexed_bssid.clone());
            *captures = remaining;
        }
        self.index.retain(|_, captures| !captures.is_empty());
        for changed_bssid in &changed {
            self.notify_changed(Some(changed_bssid));
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Recover and store the PWE of an old SAE capture saved without one, or
    /// record that its AP is not vulnerable; true when the PWE was recovered.
    pub fn recover_sae_pwe(&mut self, capture: &PersistedCapture) -> Result<bool> {
        let path = Path::new(&capture.path);
        let mut sae_capture = read_sae_capture(path).ok_or_else(|| {
            Wifit3Error::Message(format!(
                "Not a readable SAE capture: {}",
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ))
        })?;
        let state = recover_state(&sae_capture.scalar);
        let mut recovered = false;
        if let Some(state) = state {
            if store_recovered_state(&mut sae_capture, state) {
                write_sae_capture(&sae_capture, path)?;
                recovered = true;
            }
        }
        if !recovered {
            record_exhausted(
                self.captures_dir(),
                sae_capture.ssid.as_deref(),
                &sae_capture.bssid,
                STATE_SEARCH_IDENTITY,
                STATE_SEARCH_NAME,
                &[sae_capture_id(&sae_capture)],
            )?;
        }
        self.notify_changed(Some(&capture.bssid.to_string()));
        Ok(recovered)
    }

    /// Write the .hc49800 of each H&P Commit whose PWE was recovered before
    /// wifit3 wrote them.
    pub fn write_missing_hc49800_files(&self) {
        for captures in self.index.values() {
            for capture in captures {
                if capture.capture_type != CaptureType::Sae {
                    continue;
                }
                let path = Path::new(&capture.path);
                let Some(sae_capture) = read_sae_capture(path) else {
                    continue;
                };
                if hc49800_path(path).exists() {
                    continue;
                }
                // A malformed capture or unwritable file only skips this one.
                let _ = write_hc49800(&sae_capture, path);
            }
        }
    }

    /// Pre-aggregate per-capture .hc22000 files still on disk.
    fn legacy_hc_files(&self) -> Vec<PathBuf> {
        let root = self.captures_dir();
        if !root.is_dir() {
            return Vec::new();
        }
        fs::read_dir(root)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|entry| entry.path())
                    .filter(|path| {
                        path.is_file()
                            && path
                                .file_name()
                                .and_then(|name| name.to_str())
                                .and_then(parse_legacy_capture_filename)
                                .is_some_and(|parsed| parsed.extension == "hc22000")
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Number of legacy per-capture .hc22000 files that could be consolidated.
    pub fn legacy_hc_file_count(&self) -> usize {
        self.legacy_hc_files().len()
    }

    /// Distinct SSID+BSSID the legacy files would collapse into (one each).
    pub fn legacy_hc_unique_count(&self) -> usize {
        let mut keys = BTreeSet::new();
        for path in self.legacy_hc_files() {
            if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                if let Some(parsed) = parse_legacy_capture_filename(name) {
                    keys.insert(format!(
                        "{}_{}",
                        safe_ssid(Some(&parsed.ssid)),
                        bssid_to_dashed(&parsed.bssid)
                    ));
                }
            }
        }
        keys.len()
    }

    /// Merge legacy per-capture .hc22000 files into one per AP, then refresh
    /// the cache. Returns (migrated AP count, deleted file count).
    pub fn consolidate_legacy_hc_files(&mut self) -> Result<(usize, usize)> {
        let counts = consolidate_hc_files(self.captures_dir())?;
        let config = self.config.clone();
        self.refresh(&config);
        Ok(counts)
    }

    /// Once, when the config has no `[nicknames]` table: move each AP's
    /// nickname from the .meta of its newest capture's SSID into the config,
    /// save it, then drop the .meta key.
    pub fn move_nicknames_to_config(
        &mut self,
        config: &mut Config,
        config_path: &Path,
    ) -> Result<()> {
        if config.nicknames.is_some() {
            return Ok(());
        }
        config.nicknames = Some(BTreeMap::new());
        let mut nickname_paths = Vec::new();
        for bssid in self.index.keys() {
            let meta = crate::meta_path(self.captures_dir(), self.ssid(bssid).as_deref(), bssid);
            let stored = read_meta_unlocked(&meta);
            if let Some(nickname) =
                stored.get("nickname").and_then(Value::as_str).filter(|value| !value.is_empty())
            {
                config.set_nickname(bssid, nickname);
                nickname_paths.push(meta);
            }
        }
        config.save_path(config_path).map_err(|error| Wifit3Error::Message(error.to_string()))?;
        for path in &nickname_paths {
            // A failed removal only leaves a stale .meta key behind.
            let _ = MetaStore::new(self.captures_dir())
                .update_meta_file(path, MetaFields::new().remove("nickname"));
        }
        Ok(())
    }

    /// Zip the given captures' files (deduped) into `save_as`, defaulting to a
    /// timestamped archive beside the captures directory. None if none of the
    /// files exist. Entries are STORED (the baseline deflates; a hand-written
    /// compressor is out of scope and stored entries are valid ZIPs).
    pub fn zip_captures(
        &self,
        captures: &[PersistedCapture],
        save_as: Option<&Path>,
    ) -> Result<Option<PathBuf>> {
        let mut candidates: Vec<PathBuf> =
            captures.iter().map(|capture| PathBuf::from(&capture.path)).collect();
        candidates.extend(captures.iter().map(|capture| {
            crate::meta_path(
                self.captures_dir(),
                capture.ssid.as_deref(),
                &capture.bssid.to_string(),
            )
        }));
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut paths = Vec::new();
        for path in candidates {
            if path.is_file() && seen.insert(path.to_string_lossy().into_owned()) {
                paths.push(path);
            }
        }
        if paths.is_empty() {
            return Ok(None);
        }
        let save_as = save_as.map(Path::to_path_buf).unwrap_or_else(|| {
            let parent = self.captures_dir().parent().unwrap_or(self.captures_dir());
            parent.join(format!("wifit3_captures_{}.zip", epoch_now()))
        });
        let mut files = Vec::new();
        for path in &paths {
            let name = path
                .file_name()
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_default();
            files.push((name, fs::read(path).map_err(Wifit3Error::Io)?));
        }
        crate::zip::write_stored_zip(&save_as, &files).map_err(Wifit3Error::Io)?;
        Ok(Some(save_as))
    }

    /// Reveal the captures directory in the OS file manager.
    pub fn open_directory(&self) -> Result<()> {
        let captures_dir = self.captures_dir();
        if !captures_dir.is_dir() {
            return Err(Wifit3Error::Message(format!(
                "No captures dir: {}",
                captures_dir.display()
            )));
        }
        let command = file_manager_command(captures_dir);
        Command::new(&command[0]).args(&command[1..]).spawn().map_err(Wifit3Error::Io)?;
        Ok(())
    }
}

/// The slice of [`Vault`] the job manager and its tools drive, mirrored from
/// the baseline's `Vault` surface so a test or alternate owner can stand in
/// without constructing a full on-disk index.
pub trait VaultAccess {
    fn all_captures(&self) -> Vec<PersistedCapture>;
    fn ap_state(&mut self, bssid: &str) -> ApState;
    fn save_wpa_psk(
        &mut self,
        ssid: Option<&str>,
        bssid: &str,
        psk: &str,
        manual: bool,
        ssid_bytes: Option<&[u8]>,
    ) -> Result<Option<SaveResult>>;
    fn propagate_verified_psk(
        &mut self,
        source_bssid: &str,
        source_ssid: Option<&str>,
        psk: &str,
    ) -> Result<Vec<String>>;
    fn notify_changed(&mut self, bssid: Option<&str>);
}

impl VaultAccess for Vault {
    fn all_captures(&self) -> Vec<PersistedCapture> {
        Vault::all_captures(self)
    }

    fn ap_state(&mut self, bssid: &str) -> ApState {
        Vault::ap_state(self, bssid)
    }

    fn save_wpa_psk(
        &mut self,
        ssid: Option<&str>,
        bssid: &str,
        psk: &str,
        manual: bool,
        ssid_bytes: Option<&[u8]>,
    ) -> Result<Option<SaveResult>> {
        Vault::save_wpa_psk(self, ssid, bssid, psk, manual, ssid_bytes)
    }

    fn propagate_verified_psk(
        &mut self,
        source_bssid: &str,
        source_ssid: Option<&str>,
        psk: &str,
    ) -> Result<Vec<String>> {
        Vault::propagate_verified_psk(self, source_bssid, source_ssid, psk)
    }

    fn notify_changed(&mut self, bssid: Option<&str>) {
        Vault::notify_changed(self, bssid)
    }
}

/// The file manager command for `dir` (the baseline's `_open_in_file_manager`;
/// Windows opens the directory with Explorer instead of `os.startfile`).
pub fn file_manager_command(dir: &Path) -> Vec<String> {
    let path = dir.to_string_lossy().into_owned();
    if cfg!(windows) {
        vec!["explorer".to_string(), path]
    } else if cfg!(target_os = "macos") {
        vec!["open".to_string(), path]
    } else {
        vec!["xdg-open".to_string(), path]
    }
}

/// The captures-directory glob `*_{dashed}[._]*`: the dashed BSSID followed by
/// a `.` or `_` separator (or the name end).
fn ap_glob_matches(name: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(index) = name[start..].find(needle) {
        let rest = &name[index + needle.len()..];
        if rest.starts_with('.') || rest.starts_with('_') {
            return true;
        }
        start = index + 1;
    }
    false
}

fn has_value(capture: &PersistedCapture) -> bool {
    capture.value.as_deref().is_some_and(|value| !value.is_empty())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::rc::Rc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde_json::json;
    use wifit3_crypto::hc22000_format::hashline_id;
    use wifit3_protocol::eapol::{LLC_SNAP_EAPOL, data_header, eapol_key, set_mic};
    use wifit3_protocol::mac::{BROADCAST_MAC, mac_header, str_to_mac};
    use wifit3_protocol::wpa::{KCK_LEN, derive_pmk, derive_ptk, eapol_mic, eapol_mic_hmac_md5};
    use wifit3_types::dot11::SaeCommitStatus;
    use wifit3_types::models::{EapolHandshake, HandshakeMessage};
    use wifit3_types::newtypes::MacAddress;

    use crate::exhaustion::ExhaustedWordlist;
    use crate::pcap::write_pcap;
    use crate::zip::ZipArchive;

    const AP_BSSID: &str = "aa:bb:cc:dd:ee:ff";

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).expect("time").as_nanos();
        let mut path = std::env::temp_dir();
        path.push(format!("wifit3_batch9_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&path).expect("temp dir");
        path
    }

    fn cleanup(path: &Path) {
        let _ = fs::remove_dir_all(path);
    }

    fn config_for(dir: &Path) -> Config {
        let mut config = Config::default();
        config.captures_dir = dir.to_string_lossy().into_owned();
        config
    }

    fn vault_for(dir: &Path) -> Vault {
        Vault::new(&config_for(dir))
    }

    fn ap(bssid: &str, ssid: Option<&str>) -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse(bssid).expect("bssid"));
        ap.ssid = ssid.map(str::to_string);
        if let Some(ssid) = ssid {
            ap.ssid_bytes = Some(SsidBytes::new(ssid.as_bytes()));
            ap.finalize_ssid();
        }
        ap
    }

    fn write_wps_pbc(dir: &Path, bssid_dashed: &str, ssid: &str, epoch: i64, psk: &str) {
        let body = format!("SSID: {ssid}\nBSSID: x\nPSK: {psk}\n");
        fs::write(dir.join(format!("{ssid}_{bssid_dashed}_{epoch}_wps_pbc.txt")), body)
            .expect("write");
    }

    fn write_wpa_psk(dir: &Path, bssid_dashed: &str, ssid: &str, epoch: i64, psk: &str) {
        let body = format!("SSID: {ssid}\nBSSID: x\nPSK: {psk}\n");
        fs::write(dir.join(format!("{ssid}_{bssid_dashed}_{epoch}_wpa_psk.txt")), body)
            .expect("write");
    }

    // ----- startup / refresh -----

    #[test]
    fn startup_loads_existing_captures() {
        let dir = temp_dir("startup");
        write_wps_pbc(&dir, "00-11-22-33-44-88", "Net", 1700000000, "hunter2");
        let vault = vault_for(&dir);
        let caps = vault.persisted("00:11:22:33:44:88");
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].capture_type, CaptureType::WpsPbc);
        assert_eq!(caps[0].value.as_deref(), Some("hunter2"));
        assert_eq!(vault.summary().as_deref(), Some("1 PSK"));
        cleanup(&dir);
    }

    #[test]
    fn persisted_unknown_bssid_is_empty() {
        let dir = temp_dir("unknown");
        let vault = vault_for(&dir);
        assert!(vault.persisted(AP_BSSID).is_empty());
        cleanup(&dir);
    }

    #[test]
    fn summary_is_none_when_empty() {
        let dir = temp_dir("empty_summary");
        let vault = vault_for(&dir);
        assert!(vault.summary().is_none());
        cleanup(&dir);
    }

    #[test]
    fn refresh_rescans_current_config_dir() {
        let dir = temp_dir("refresh");
        let other = dir.join("other");
        fs::create_dir_all(&other).expect("other");
        write_wps_pbc(&other, "00-11-22-33-44-99", "Net", 1700000000, "diskpsk");
        let mut vault = vault_for(&dir);
        assert!(vault.summary().is_none());
        vault.refresh(&config_for(&other));
        assert_eq!(vault.summary().as_deref(), Some("1 PSK"));
        cleanup(&dir);
    }

    // ----- cache / revision / notify -----

    #[test]
    fn a_change_moves_only_that_aps_revision_and_a_refresh_moves_every_aps() {
        let dir = temp_dir("revision");
        let mut vault = vault_for(&dir);
        let other = "aa:bb:cc:dd:ee:01";
        let (home_before, other_before) = (vault.revision(AP_BSSID), vault.revision(other));

        vault.notify_changed(Some(AP_BSSID));
        assert_ne!(vault.revision(AP_BSSID), home_before);
        assert_eq!(vault.revision(other), other_before);

        let home_changed = vault.revision(AP_BSSID);
        vault.refresh(&config_for(&dir));
        assert_ne!(vault.revision(AP_BSSID), home_changed);
        assert_ne!(vault.revision(other), other_before);
        cleanup(&dir);
    }

    #[test]
    fn pcap_handshakes_is_dropped_on_notify_changed() {
        // The baseline asserts object identity (`is not`); a Rust clone makes
        // identity unobservable, so this asserts the recompute is value-stable
        // across cache drops.
        let dir = temp_dir("pcap_handshakes");
        let pmk = derive_pmk("correct horse", b"HomeNet");
        let mut records = vec![(pcap_beacon(), 999.0)];
        records.extend_from_slice(&pcap_m1_m2(1, 1000.0, &pmk));
        write_pcap(&dir.join("HomeNet_02-00-00-00-00-01_1700000000_handshake.pcap"), &records)
            .expect("write");
        let bssid = "02:00:00:00:00:01";
        let mut vault = vault_for(&dir);
        let handshakes = vault.pcap_handshakes(bssid);
        assert_eq!(handshakes.len(), 1);
        assert_eq!(vault.pcap_handshakes(bssid), handshakes);
        vault.notify_changed(Some(bssid));
        assert_eq!(vault.pcap_handshakes(bssid), handshakes);
        vault.notify_changed(None);
        assert_eq!(vault.pcap_handshakes(bssid), handshakes);
        cleanup(&dir);
    }

    // ----- known_psk / has_psk -----

    #[test]
    fn known_psk_from_session_fields() {
        let dir = temp_dir("session_psk");
        let mut vault = vault_for(&dir);
        let mut first_ap = ap("00:11:22:33:44:55", None);
        assert!(!vault.has_psk(&first_ap));
        assert!(vault.known_psk(&first_ap).is_none());

        first_ap.wps_pbc_psk = Some("hunter2pbc".to_string());
        assert!(vault.has_psk(&first_ap));
        assert_eq!(vault.known_psk(&first_ap).as_deref(), Some("hunter2pbc"));

        let mut second_ap = ap("00:11:22:33:44:66", None);
        second_ap.wps_pin_psk = Some("hunter2pin".to_string());
        assert_eq!(vault.known_psk(&second_ap).as_deref(), Some("hunter2pin"));

        // A bare PIN with no recovered PSK does NOT count.
        let mut third_ap = ap("00:11:22:33:44:77", None);
        third_ap.wps_pin = Some("12345670".to_string());
        assert!(!vault.has_psk(&third_ap));
        assert!(vault.known_psk(&third_ap).is_none());
        cleanup(&dir);
    }

    #[test]
    fn known_psk_from_prior_session_wps_file() {
        let dir = temp_dir("prior_wps");
        write_wps_pbc(&dir, "00-11-22-33-44-88", "Net", 1700000000, "diskpsk");
        let mut vault = vault_for(&dir);
        let ap = ap("00:11:22:33:44:88", None);
        assert!(vault.has_psk(&ap));
        assert_eq!(vault.known_psk(&ap).as_deref(), Some("diskpsk"));
        cleanup(&dir);
    }

    #[test]
    fn known_psk_from_cracked_wpa_psk_file() {
        let dir = temp_dir("cracked_psk");
        write_wpa_psk(&dir, "00-11-22-33-44-aa", "Net", 1700000001, "crackedpw");
        let mut vault = vault_for(&dir);
        let ap = ap("00:11:22:33:44:aa", None);
        assert!(vault.has_psk(&ap));
        assert_eq!(vault.known_psk(&ap).as_deref(), Some("crackedpw"));
        cleanup(&dir);
    }

    #[test]
    fn wpa_psk_has_a_kind_label() {
        assert!(KIND_LABELS.iter().any(|(kind, _)| *kind == CaptureType::WpaPsk));
    }

    // ----- simple writes -----

    #[test]
    fn save_wep_caches_key_and_dedupes() {
        let dir = temp_dir("wep_dedupe");
        let mut vault = vault_for(&dir);
        let ap = ap(AP_BSSID, Some("HomeNet"));
        let first = vault.save_wep_key(&ap, b"abcde", false).expect("save").expect("result");
        assert!(first.was_new);
        let caps = vault.persisted(AP_BSSID);
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].capture_type, CaptureType::Wep);
        assert_eq!(caps[0].value.as_deref(), Some("6162636465"));
        // A dedupe hit (was_new false) must not add a second cache entry.
        let again = vault.save_wep_key(&ap, b"abcde", false).expect("save").expect("result");
        assert!(!again.was_new);
        assert_eq!(vault.persisted(AP_BSSID).len(), 1);
        cleanup(&dir);
    }

    #[test]
    fn save_wep_key_writes_a_different_key_and_skips_an_empty_one() {
        let dir = temp_dir("wep_second");
        let mut vault = vault_for(&dir);
        let ap = ap(AP_BSSID, Some("HomeNet"));
        vault.save_wep_key(&ap, b"abcde", false).expect("save");
        assert!(vault.save_wep_key(&ap, b"fghij", false).expect("save").expect("result").was_new);
        assert!(vault.save_wep_key(&ap, b"", false).expect("save").is_none());
        cleanup(&dir);
    }

    #[test]
    fn save_wps_pin_dedupes_on_pin_and_psk() {
        let dir = temp_dir("wps_pin");
        let mut vault = vault_for(&dir);
        let ap = ap(AP_BSSID, Some("HomeNet"));
        let first = vault
            .save_wps_pin(&ap, "12345670", Some("abcdefgh"), false)
            .expect("save")
            .expect("result");
        let again = vault
            .save_wps_pin(&ap, "12345670", Some("abcdefgh"), false)
            .expect("save")
            .expect("result");
        assert!(first.was_new && !again.was_new && again.path == first.path);
        assert!(
            vault
                .save_wps_pin(&ap, "12345670", Some("rotated"), false)
                .expect("save")
                .expect("result")
                .was_new
        );
        let pin_only =
            vault.save_wps_pin(&ap, "12345670", None, false).expect("save").expect("result");
        assert!(pin_only.was_new);
        assert!(
            !vault
                .save_wps_pin(&ap, "12345670", None, false)
                .expect("save")
                .expect("result")
                .was_new
        );
        let empty_pin =
            vault.save_wps_pin(&ap, "", Some("psk"), false).expect("save").expect("result");
        assert!(empty_pin.was_new);
        assert!(
            !vault
                .save_wps_pin(&ap, "", Some("psk"), false)
                .expect("save")
                .expect("result")
                .was_new
        );
        assert!(vault.save_wps_pin(&ap, "12345670", Some(""), false).expect("save").is_none());
        cleanup(&dir);
    }

    #[test]
    fn save_wps_pin_dedupes_against_legacy_empty_pin_label() {
        let dir = temp_dir("legacy_pin");
        let existing = dir.join("HomeNet_aa-bb-cc-dd-ee-ff_1700000000_wps_pin.txt");
        fs::write(&existing, "SSID: HomeNet\nBSSID: aa:bb:cc:dd:ee:ff\nPSK: psk\nPIN: <empty>\n")
            .expect("write");
        let mut vault = vault_for(&dir);
        let result = vault
            .save_wps_pin(&ap(AP_BSSID, Some("HomeNet")), "", Some("psk"), false)
            .expect("save")
            .expect("result");
        assert!(!result.was_new);
        assert_eq!(result.path, existing);
        cleanup(&dir);
    }

    #[test]
    fn save_wps_pbc_dedupes_on_psk() {
        let dir = temp_dir("wps_pbc");
        let mut vault = vault_for(&dir);
        let ap = ap(AP_BSSID, Some("HomeNet"));
        let first = vault.save_wps_pbc(&ap, "abcdefgh").expect("save").expect("result");
        let again = vault.save_wps_pbc(&ap, "abcdefgh").expect("save").expect("result");
        assert!(first.was_new && !again.was_new && again.path == first.path);
        assert!(vault.save_wps_pbc(&ap, "other").expect("save").expect("result").was_new);
        assert!(vault.save_wps_pbc(&ap, "").expect("save").is_none());
        cleanup(&dir);
    }

    #[test]
    fn save_wpa_psk_dedupes_on_bssid_and_psk_but_not_wps_file() {
        let dir = temp_dir("wpa_psk");
        let mut vault = vault_for(&dir);
        let first = vault
            .save_wpa_psk(Some("Cafe WiFi"), AP_BSSID, "hashcat!", false, None)
            .expect("save")
            .expect("result");
        let again = vault
            .save_wpa_psk(Some("Cafe WiFi"), AP_BSSID, "hashcat!", false, None)
            .expect("save")
            .expect("result");
        assert!(first.was_new && !again.was_new && again.path == first.path);
        assert!(
            vault
                .save_wpa_psk(Some("Cafe WiFi"), AP_BSSID, "hashcat?", false, None)
                .expect("save")
                .expect("result")
                .was_new
        );
        assert!(
            vault
                .save_wpa_psk(Some("Cafe WiFi"), "11:22:33:44:55:66", "hashcat!", false, None)
                .expect("save")
                .expect("result")
                .was_new
        );
        vault.save_wps_pbc(&ap("66:55:44:33:22:11", Some("Cafe WiFi")), "hashcat!").expect("save");
        assert!(
            vault
                .save_wpa_psk(Some("Cafe WiFi"), "66:55:44:33:22:11", "hashcat!", false, None)
                .expect("save")
                .expect("result")
                .was_new
        );
        assert!(
            vault
                .save_wpa_psk(Some("Cafe WiFi"), AP_BSSID, "", false, None)
                .expect("save")
                .is_none()
        );
        cleanup(&dir);
    }

    #[test]
    fn save_wps_pbc_and_pin_cache_their_psks() {
        let dir = temp_dir("wps_cache");
        let mut vault = vault_for(&dir);
        let ap = ap(AP_BSSID, Some("HomeNet"));
        vault.save_wps_pbc(&ap, "pbcpsk").expect("save");
        vault.save_wps_pin(&ap, "12345670", Some("pinpsk"), false).expect("save");
        let values: BTreeSet<String> = vault
            .persisted(AP_BSSID)
            .iter()
            .filter(|capture| {
                matches!(capture.capture_type, CaptureType::WpsPin | CaptureType::WpsPbc)
            })
            .filter_map(|capture| capture.value.clone())
            .collect();
        assert_eq!(values, BTreeSet::from(["pbcpsk".to_string(), "pinpsk".to_string()]));
        cleanup(&dir);
    }

    #[test]
    fn all_captures_flat_across_aps() {
        let dir = temp_dir("all_captures");
        let mut vault = vault_for(&dir);
        vault.save_wep_key(&ap("00:11:22:33:44:01", Some("A")), b"abcde", false).expect("save");
        vault.save_wps_pbc(&ap("00:11:22:33:44:02", Some("B")), "pbcpsk").expect("save");
        let caps = vault.all_captures();
        assert_eq!(caps.len(), 2);
        let bssids: BTreeSet<String> =
            caps.iter().map(|capture| capture.bssid.to_string()).collect();
        assert_eq!(
            bssids,
            BTreeSet::from(["00:11:22:33:44:01".to_string(), "00:11:22:33:44:02".to_string()])
        );
        cleanup(&dir);
    }

    #[test]
    fn vault_records_live_check_when_ap_gives_up_saved_key_again() {
        // The baseline listener also snapshots `vault.revision(bssid)`; the
        // revision assertions live in the dedicated revision test because a
        // Rust listener cannot borrow the Vault.
        let dir = temp_dir("live_check");
        let mut vault = vault_for(&dir);
        let changes = Rc::new(RefCell::new(Vec::new()));
        let recorder = Rc::clone(&changes);
        vault.subscribe(move |bssid| recorder.borrow_mut().push(bssid.map(str::to_string)));
        let ap = ap(AP_BSSID, Some("HomeNet"));

        vault.save_wep_key(&ap, b"abcde", false).expect("save");
        vault.save_wep_key(&ap, b"abcde", false).expect("save");
        vault.save_wep_key(&ap, b"abcde", true).expect("save");

        let recorded = changes.borrow();
        assert_eq!(recorded.len(), 2);
        assert!(recorded.iter().all(|item| item.as_deref() == Some(AP_BSSID)));
        let key = &vault.ap_state(AP_BSSID).keys[0];
        assert_eq!(
            key.live_verifications.iter().map(|item| item.correct).collect::<Vec<_>>(),
            vec![true]
        );
        cleanup(&dir);
    }

    #[test]
    fn pin_only_capture_is_not_a_psk() {
        let dir = temp_dir("pin_only");
        let mut vault = vault_for(&dir);
        let ap = ap("00:11:22:33:44:99", Some("Net"));
        vault.save_wps_pin(&ap, "12345670", None, false).expect("save");
        let mut fresh = vault_for(&dir);
        let caps = fresh.persisted("00:11:22:33:44:99");
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].pin.as_deref(), Some("12345670"));
        assert!(caps[0].value.is_none());
        assert!(!fresh.has_psk(&ap));
        assert!(!fresh.has_wps_psk(&ap));
        assert!(fresh.summary().is_none());
        cleanup(&dir);
    }

    #[test]
    fn non_wps_persisted_is_not_a_psk() {
        // The baseline also saves a handshake here; the hashline save path
        // lands with the manager batch.
        let dir = temp_dir("wep_not_psk");
        let mut vault = vault_for(&dir);
        let ap = ap("00:11:22:33:44:99", Some("Net"));
        vault.save_wep_key(&ap, b"abcde", false).expect("save");
        assert!(!vault.has_psk(&ap));
        assert!(vault.known_psk(&ap).is_none());
        cleanup(&dir);
    }

    #[test]
    fn capture_payload_value_then_file() {
        let dir = temp_dir("payload");
        let mut vault = vault_for(&dir);
        let ap = ap(AP_BSSID, Some("HomeNet"));
        vault.save_wep_key(&ap, b"abcde", false).expect("save");
        let wep_cap = vault
            .persisted(AP_BSSID)
            .iter()
            .find(|capture| capture.capture_type == CaptureType::Wep)
            .cloned()
            .expect("wep capture");
        assert_eq!(vault.capture_payload(&wep_cap), "6162636465");
        // A value-less capture falls back to its file's contents.
        let file_path = dir.join("fake.hc22000");
        fs::write(&file_path, "WPA*02*deadbeef\n").expect("write");
        let file_cap = PersistedCapture {
            capture_type: CaptureType::Hs,
            timestamp: Timestamp::new(1),
            path: file_path.to_string_lossy().into_owned(),
            bssid: Bssid::parse(AP_BSSID).expect("bssid"),
            value: None,
            ssid: None,
            pin: None,
            ssid_bytes: None,
        };
        assert_eq!(vault.capture_payload(&file_cap), "WPA*02*deadbeef");
        cleanup(&dir);
    }

    // ----- auto-crack thresholds (pure) -----

    fn line(kind: u8, message_pair: &str) -> Hc22000Line {
        Hc22000Line {
            kind,
            pmkid_or_mic: "00".to_string(),
            mac_ap: "aabbccddeeff".to_string(),
            mac_sta: "112233445566".to_string(),
            essid: "4e6574".to_string(),
            anonce: String::new(),
            eapol: String::new(),
            message_pair: message_pair.to_string(),
            mdid: String::new(),
            r0khid: String::new(),
            r1khid: String::new(),
        }
    }

    #[test]
    fn threshold_first_line_for_an_ap() {
        assert!(crosses_auto_crack_threshold(&[], &[line(2, "00")]));
        assert!(crosses_auto_crack_threshold(&[], &[line(1, "")]));
        assert!(!crosses_auto_crack_threshold(&[], &[]));
    }

    #[test]
    fn threshold_first_authorized_eapol_after_m1m2() {
        assert!(crosses_auto_crack_threshold(&[line(2, "00")], &[line(2, "00"), line(2, "02")]));
        assert!(crosses_auto_crack_threshold(&[line(2, "80")], &[line(2, "80"), line(2, "05")]));
    }

    #[test]
    fn threshold_first_pmkid_after_m1m2() {
        assert!(crosses_auto_crack_threshold(&[line(2, "00")], &[line(2, "00"), line(1, "")]));
    }

    #[test]
    fn threshold_repeated_handshakes_do_not_cross() {
        assert!(!crosses_auto_crack_threshold(&[line(2, "00")], &[line(2, "00"), line(2, "80")]));
        assert!(!crosses_auto_crack_threshold(
            &[line(2, "00"), line(2, "02")],
            &[line(2, "00"), line(2, "02"), line(2, "05")]
        ));
    }

    #[test]
    fn threshold_prior_authorized_line_never_crosses() {
        assert!(!crosses_auto_crack_threshold(&[line(2, "02")], &[line(2, "02"), line(1, "")]));
        assert!(!crosses_auto_crack_threshold(&[line(1, "")], &[line(1, ""), line(2, "02")]));
    }

    // ----- SSID-family / sibling helpers (the baseline tests these through
    // propagation; pinned directly here because propagation lands later) -----

    #[test]
    fn ssid_family_normalizes_case_and_strips_suffixes() {
        assert_eq!(ssid_family("MyNet-Guest 5G"), "mynet");
        assert_eq!(ssid_family("HomeNet"), "homenet");
        assert_eq!(ssid_family("  Spaced  "), "spaced");
    }

    #[test]
    fn related_ssids_match_families_prefixed_variants_and_reject_short_names() {
        assert!(related_ssids("HomeNet", "HomeNet"));
        assert!(related_ssids("HomeNet", "HomeNet_5G"));
        assert!(related_ssids("HomeNet", "HomeNet Guest"));
        assert!(related_ssids("Home", "Home_Net"));
        assert!(!related_ssids("HomeNet", "OtherNet"));
        assert!(!related_ssids("ab", "ab_cd"));
        assert!(!related_ssids("", "HomeNet"));
    }

    #[test]
    fn sibling_bssids_use_the_sink_heuristic() {
        assert!(sibling_bssids("aa:bb:cc:dd:ee:00", "aa:bb:cc:dd:ee:02"));
        assert!(!sibling_bssids("aa:bb:cc:dd:ee:00", "aa:bb:cc:dd:e9:03"));
        assert!(!sibling_bssids("bogus", "aa:bb:cc:dd:ee:00"));
    }

    // ----- pcap builders for the pcap_handshakes test -----

    const RSN_IE_PSK: [u8; 22] = [
        0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01,
        0x00, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x00,
    ];

    fn aa() -> [u8; 6] {
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]
    }

    fn spa() -> [u8; 6] {
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x02]
    }

    fn hex(value: &str) -> Vec<u8> {
        (0..value.len() / 2)
            .map(|index| u8::from_str_radix(&value[2 * index..2 * index + 2], 16).expect("hex"))
            .collect()
    }

    fn pcap_beacon() -> Vec<u8> {
        let mut frame = mac_header([0x80, 0x00], &BROADCAST_MAC, &aa(), &aa(), [0, 0]);
        frame.extend_from_slice(&[0u8; 8]);
        frame.extend_from_slice(&hex("64001104"));
        frame.extend_from_slice(b"\x00\x07HomeNet");
        frame.extend_from_slice(&[0x01, 0x01, 0x82]);
        frame.extend_from_slice(&RSN_IE_PSK);
        frame
    }

    fn prefixed(index: u64, prefix: u8) -> Vec<u8> {
        let mut value = vec![prefix];
        value.resize(32, 0);
        value[1..9].copy_from_slice(&index.to_be_bytes());
        value
    }

    fn pcap_m1_m2(index: u64, timestamp: f64, pmk: &[u8]) -> Vec<(Vec<u8>, f64)> {
        let anonce = prefixed(index, 0xa0);
        let snonce = prefixed(index, 0x5b);
        let m1 = eapol_key(0x008a, 16, index, &anonce, &[], &[0u8; 16]).expect("m1");
        let m2_body = eapol_key(0x010a, 0, index, &snonce, &RSN_IE_PSK, &[0u8; 16]).expect("m2");
        let ptk = derive_ptk(pmk, &aa(), &spa(), &anonce, &snonce, KCK_LEN);
        let mic = eapol_mic(&ptk, &m2_body);
        let m2 = set_mic(&m2_body, &mic).expect("set_mic");
        let mut first = data_header(false, &aa(), &spa());
        first.extend_from_slice(&LLC_SNAP_EAPOL);
        first.extend_from_slice(&m1);
        let mut second = data_header(true, &aa(), &spa());
        second.extend_from_slice(&LLC_SNAP_EAPOL);
        second.extend_from_slice(&m2);
        vec![(first, timestamp), (second, timestamp + 0.005)]
    }

    // ----- batch 9b fixtures (the baseline test_vault.py helpers) -----

    const CLIENT: &str = "11:22:33:44:55:66";
    const STA: &str = "112233445566";

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn mac_hex(mac: &str) -> Vec<u8> {
        hex(&mac.replace(':', ""))
    }

    fn eapol_payload(mic: &[u8; 16], key_data_len: usize) -> Vec<u8> {
        let mut payload = vec![0u8; 99 + key_data_len];
        payload[0] = 0x02;
        payload[1] = 0x03;
        payload[2..4]
            .copy_from_slice(&u16::try_from(95 + key_data_len).expect("len").to_be_bytes());
        payload[4] = 0x02;
        payload[5..7].copy_from_slice(&0x008au16.to_be_bytes());
        payload[81..97].copy_from_slice(mic);
        payload[97..99].copy_from_slice(&u16::try_from(key_data_len).expect("len").to_be_bytes());
        payload
    }

    fn ef(
        msg_num: u8,
        nonce: Vec<u8>,
        key_data_len: usize,
        payload_mic: Option<&[u8; 16]>,
    ) -> HandshakeMessage {
        let mic = [0xaa; 16];
        HandshakeMessage {
            raw: vec![0u8; 24],
            msg_num,
            replay_hex: to_hex(&(5u64).to_be_bytes()),
            nonce,
            mic: mic.to_vec(),
            eapol_payload: eapol_payload(payload_mic.unwrap_or(&mic), key_data_len),
            timestamp: 0.0,
            akm: None,
            akm_selection_rejected: false,
            mdid: Vec::new(),
            r0khid: Vec::new(),
            r1khid: Vec::new(),
        }
    }

    fn nonce_fixed(prefix: u8) -> Vec<u8> {
        let mut value = vec![prefix];
        value.resize(32, 0);
        value
    }

    fn ap_with_hs(
        bssid: &str,
        ssid: &str,
        client_mac: &str,
        pmkid: Option<Vec<u8>>,
    ) -> AccessPoint {
        let mut access_point = ap(bssid, Some(ssid));
        let client = MacAddress::parse(client_mac).expect("client");
        let mut hs = EapolHandshake::with_beacon(access_point.bssid, client, b"BEACON".to_vec());
        hs.pmkid = pmkid;
        // The baseline `extend`s the message list, bypassing add_message's dedupe.
        hs.messages.push(ef(1, nonce_fixed(0xa0), 0, Some(&[0u8; 16])));
        hs.messages.push(ef(2, nonce_fixed(0xb0), 22, None));
        access_point.handshakes.insert(client, hs);
        access_point
    }

    fn ap_with_pmkid_for(psk: &str, client_mac: &str) -> AccessPoint {
        ap_with_pmkid_ssid(psk, client_mac, "HomeNet")
    }

    fn pmkid_fn(pmk: &[u8], aa: &[u8], spa: &[u8]) -> Vec<u8> {
        wifit3_protocol::wpa_psk::pmkid(pmk, aa, spa)
    }

    fn write_pmkid_line(dir: &Path, ssid: &str, bssid: &str, pmk: &[u8]) {
        let mac_ap: String = bssid.chars().filter(|character| *character != ':').collect();
        let line = format!(
            "WPA*01*{}*{}*{}*{}***\n",
            to_hex(&pmkid_fn(pmk, &mac_hex(&mac_ap), &mac_hex(STA))),
            mac_ap,
            STA,
            to_hex(ssid.as_bytes())
        );
        fs::write(dir.join(format!("{ssid}_{}.hc22000", bssid_to_dashed(bssid))), line)
            .expect("write");
    }

    fn write_m1m2_line(dir: &Path, ssid: &str, bssid: &str, psk: &str) {
        let mac_ap: String = bssid.chars().filter(|character| *character != ':').collect();
        let aa = mac_hex(&mac_ap);
        let spa = mac_hex(STA);
        let anonce = vec![0xa0; 32];
        let snonce = vec![0x5b; 32];
        let eapol = eapol_key(
            0x0109,
            0,
            1,
            &snonce,
            &hex("30140100000fac040100000fac040100000fac060000"),
            &[0u8; 16],
        )
        .expect("eapol");
        let ptk =
            derive_ptk(&derive_pmk(psk, ssid.as_bytes()), &aa, &spa, &anonce, &snonce, KCK_LEN);
        let mic = eapol_mic_hmac_md5(&ptk, &eapol);
        let line = format!(
            "WPA*02*{}*{}*{}*{}*{}*{}*00\n",
            to_hex(&mic),
            to_hex(&aa),
            to_hex(&spa),
            to_hex(ssid.as_bytes()),
            to_hex(&anonce),
            to_hex(&eapol)
        );
        fs::write(dir.join(format!("{ssid}_{}.hc22000", bssid_to_dashed(bssid))), line)
            .expect("write");
    }

    fn append_eapol_line(dir: &Path, ssid: &str, bssid: &str, message_pair: &str) {
        let mac_ap: String = bssid.chars().filter(|character| *character != ':').collect();
        let line = format!(
            "WPA*02*{}*{}*{}*{}*{}*{}*{}\n",
            "00".repeat(16),
            mac_ap,
            STA,
            to_hex(ssid.as_bytes()),
            "11".repeat(32),
            to_hex(&eapol_payload(&[0u8; 16], 0)),
            message_pair
        );
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(dir.join(format!("{ssid}_{}.hc22000", bssid_to_dashed(bssid))))
            .expect("open");
        file.write_all(line.as_bytes()).expect("write");
    }

    fn write_hashline_dates(dir: &Path, ssid: &str, bssid: &str, epochs: &[(String, i64)]) {
        let mut hashlines = serde_json::Map::new();
        for (raw, epoch) in epochs {
            hashlines.insert(hashline_id(raw), json!({ "captured": [epoch] }));
        }
        MetaStore::new(dir)
            .update_meta(
                Some(ssid),
                bssid,
                None,
                MetaFields::new().set("hashlines", Value::Object(hashlines)),
            )
            .expect("update meta");
    }

    // ----- hashline saves -----

    #[test]
    fn save_handshake_and_pmkid_cached_and_summarized() {
        let dir = temp_dir("hs_summarized");
        let mut vault = vault_for(&dir);
        let access_point = ap_with_hs("aa:bb:cc:dd:ee:ff", "HomeNet", CLIENT, Some(vec![0x11; 16]));
        assert!(
            vault.save_handshake(&access_point, CLIENT).expect("save").expect("result").was_new
        );
        assert!(vault.save_pmkid(&access_point, CLIENT).expect("save").expect("result").was_new);
        let types: BTreeSet<CaptureType> = vault
            .persisted("aa:bb:cc:dd:ee:ff")
            .iter()
            .map(|capture| capture.capture_type)
            .collect();
        assert_eq!(types, BTreeSet::from([CaptureType::Hs, CaptureType::Pmkid]));
        assert_eq!(vault.summary().as_deref(), Some("1 handshake, 1 PMKID"));
        cleanup(&dir);
    }

    #[test]
    fn save_handshake_writes_a_pcap_only_when_save_pcap_is_on() {
        let dir = temp_dir("save_pcap_toggle");
        let captures = dir.join("captures");
        fs::create_dir_all(&captures).expect("captures");
        let mut config = config_for(&captures);
        config.save_pcap = false;
        let mut vault = Vault::new(&config);
        let access_point = ap_with_hs("aa:bb:cc:dd:ee:ff", "HomeNet", CLIENT, None);
        vault.save_handshake(&access_point, CLIENT).expect("save");
        assert!(handshake_pcap_names(&captures).is_empty());
        config.save_pcap = true;
        vault.refresh(&config);
        vault.save_handshake(&access_point, CLIENT).expect("save");
        assert_eq!(handshake_pcap_names(&captures).len(), 1);
        cleanup(&dir);
    }

    #[test]
    fn save_handshake_indexes_its_new_pcap() {
        let dir = temp_dir("index_pcap");
        let mut vault = vault_for(&dir);
        let access_point = ap_with_hs("aa:bb:cc:dd:ee:ff", "HomeNet", CLIENT, None);
        vault.save_handshake(&access_point, CLIENT).expect("save");
        let paths: Vec<String> = vault
            .persisted("aa:bb:cc:dd:ee:ff")
            .iter()
            .map(|capture| capture.path.clone())
            .collect();
        assert!(paths.iter().any(|path| path.ends_with("_handshake.pcap")));
        cleanup(&dir);
    }

    #[test]
    fn save_does_not_submit_when_a_known_psk_matches_the_capture() {
        // The baseline also asserts `submit_job` was not called: a matching
        // saved PSK skips the auto-crack call entirely, so no request flows.
        let dir = temp_dir("known_psk_matches");
        let mut vault = vault_for(&dir);
        let (tx, rx) = mpsc::channel();
        vault.set_auto_crack_sink(tx);
        let mut access_point = ap_with_pmkid_for("knownpsk", CLIENT);
        access_point.wps_pbc_psk = Some("knownpsk".to_string());
        let result = vault.save_pmkid(&access_point, CLIENT).expect("save").expect("result");
        assert_eq!(result.matches_saved_psk, Some(true));
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        cleanup(&dir);
    }

    #[test]
    fn a_capture_a_related_aps_key_cracks_gets_that_key() {
        let dir = temp_dir("related_key_cracks");
        write_wpa_psk(&dir, "02-00-00-00-00-10", "HomeNet_5G", 1700000001, "knownpsk");
        let mut vault = vault_for(&dir);
        let result = vault
            .save_pmkid(&ap_with_pmkid_for("knownpsk", CLIENT), CLIENT)
            .expect("save")
            .expect("result");
        assert_eq!(result.matches_saved_psk, Some(true));
        let keys: BTreeSet<String> =
            vault.ap_state("aa:bb:cc:dd:ee:ff").keys.iter().map(|key| key.value.clone()).collect();
        assert!(keys.contains("knownpsk"));
        cleanup(&dir);
    }

    #[test]
    fn save_submits_when_no_known_psk_matches_the_capture() {
        let dir = temp_dir("no_known_psk");
        let mut vault = vault_for(&dir);
        let mut access_point = ap_with_pmkid_for("newpsk", CLIENT);
        access_point.wps_pbc_psk = Some("oldpsk".to_string());
        let result = vault.save_pmkid(&access_point, CLIENT).expect("save").expect("result");
        assert_eq!(result.matches_saved_psk, Some(false));
        cleanup(&dir);
    }

    #[test]
    fn an_unmatched_m1m2_capture_is_neither_a_match_nor_a_mismatch() {
        let dir = temp_dir("unmatched_m1m2");
        let mut vault = vault_for(&dir);
        let mut access_point = ap_with_hs("aa:bb:cc:dd:ee:ff", "HomeNet", CLIENT, None);
        access_point.wps_pbc_psk = Some("oldpsk".to_string());
        let result = vault.save_handshake(&access_point, CLIENT).expect("save").expect("result");
        assert_eq!(result.matches_saved_psk, None);
        cleanup(&dir);
    }

    #[test]
    fn an_m1m2_capture_a_saved_pbc_psk_does_not_crack_changes_nothing() {
        let dir = temp_dir("m1m2_pbc_nothing");
        let mut vault = vault_for(&dir);
        vault.save_wps_pbc(&ap("aa:bb:cc:dd:ee:ff", Some("HomeNet")), "pbcpsk").expect("save");
        let result = vault
            .save_handshake(&ap_with_hs("aa:bb:cc:dd:ee:ff", "HomeNet", CLIENT, None), CLIENT)
            .expect("save")
            .expect("result");
        assert_eq!(result.matches_saved_psk, None);
        let state = vault.ap_state("aa:bb:cc:dd:ee:ff");
        assert!(state.hashlines.iter().all(|hashline| !hashline.line.authorized()));
        assert_eq!(state.status, PasswordStatus::Current);
        assert_eq!(state.status_key.map(|key| key.value).as_deref(), Some("pbcpsk"));
        cleanup(&dir);
    }

    #[test]
    fn a_saved_psk_blocks_auto_crack_only_while_it_is_current() {
        for (verifications, status) in [
            (vec![], PasswordStatus::NotVerified),
            (vec![(1_700_000_002, true)], PasswordStatus::Current),
            (vec![(1_700_000_002, true), (1_700_000_003, false)], PasswordStatus::Stale),
        ] {
            let dir = temp_dir("psk_current_window");
            write_wpa_psk(&dir, "aa-bb-cc-dd-ee-ff", "HomeNet", 1700000001, "oldpsk");
            let mut fields = MetaFields::new();
            let records: Vec<Value> = verifications
                .iter()
                .map(|(at, correct)| {
                    json!({ "kind": "WPA_PSK", "key": "oldpsk", "at": at, "correct": correct })
                })
                .collect();
            fields = fields.set("live_verifications", Value::Array(records));
            MetaStore::new(&dir)
                .update_meta(Some("HomeNet"), "aa:bb:cc:dd:ee:ff", None, fields)
                .expect("update meta");
            let mut vault = vault_for(&dir);
            assert_eq!(vault.ap_state("aa:bb:cc:dd:ee:ff").status, status);
            vault
                .save_handshake(&ap_with_hs("aa:bb:cc:dd:ee:ff", "HomeNet", CLIENT, None), CLIENT)
                .expect("save");
            cleanup(&dir);
        }
    }

    #[test]
    fn a_psk_a_newer_capture_refutes_is_not_held() {
        let dir = temp_dir("refuted_psk");
        write_wpa_psk(&dir, "aa-bb-cc-dd-ee-ff", "HomeNet", 1700000001, "oldpsk");
        let mut vault = vault_for(&dir);
        let access_point = ap("aa:bb:cc:dd:ee:ff", Some("HomeNet"));
        assert_eq!(vault.known_psk(&access_point).as_deref(), Some("oldpsk"));
        let result = vault
            .save_pmkid(&ap_with_pmkid_for("newpsk", CLIENT), CLIENT)
            .expect("save")
            .expect("result");
        assert_eq!(result.matches_saved_psk, Some(false));
        assert!(vault.known_psk(&access_point).is_none());
        assert!(!vault.has_psk(&access_point));
        cleanup(&dir);
    }

    #[test]
    fn save_dates_its_new_hashlines_in_the_meta() {
        let dir = temp_dir("save_dates");
        let mut vault = vault_for(&dir);
        vault
            .save_handshake(&ap_with_hs("aa:bb:cc:dd:ee:ff", "HomeNet", CLIENT, None), CLIENT)
            .expect("save");
        let meta =
            read_meta_unlocked(&crate::meta_path(&dir, Some("HomeNet"), "aa:bb:cc:dd:ee:ff"));
        let hashlines = meta.get("hashlines").and_then(Value::as_object).expect("hashlines");
        assert_eq!(hashlines.len(), 1);
        let captured = hashlines
            .values()
            .next()
            .expect("record")
            .get("captured")
            .and_then(Value::as_array)
            .expect("captured");
        assert_eq!(captured.len(), 1);
        cleanup(&dir);
    }

    #[test]
    fn every_save_writes_the_meta() {
        let dir = temp_dir("meta_all_saves");
        let mut vault = vault_for(&dir);
        let access_point = ap_with_hs("aa:bb:cc:dd:ee:ff", "HomeNet", CLIENT, Some(vec![0x11; 16]));
        vault.save_handshake(&access_point, CLIENT).expect("save");
        vault.save_pmkid(&access_point, CLIENT).expect("save");
        vault
            .save_wps_pin(
                &ap("00:11:22:33:44:02", Some("Pin")),
                "12345670",
                Some("pw123456"),
                false,
            )
            .expect("save");
        vault.save_wps_pbc(&ap("00:11:22:33:44:03", Some("Pbc")), "pw123456").expect("save");
        vault
            .save_wpa_psk(Some("Psk"), "00:11:22:33:44:04", "pw123456", false, None)
            .expect("save");
        vault.save_wep_key(&ap("00:11:22:33:44:05", Some("Wep")), b"abcde", false).expect("save");
        let mut metas: Vec<String> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".meta"))
            .collect();
        metas.sort();
        assert_eq!(
            metas,
            vec![
                "HomeNet_aa-bb-cc-dd-ee-ff.meta".to_string(),
                "Pbc_00-11-22-33-44-03.meta".to_string(),
                "Pin_00-11-22-33-44-02.meta".to_string(),
                "Psk_00-11-22-33-44-04.meta".to_string(),
                "Wep_00-11-22-33-44-05.meta".to_string(),
            ]
        );
        cleanup(&dir);
    }

    // ----- PSK verification -----

    #[test]
    fn verify_wpa_psk_true_false_none_and_raw_pmk() {
        let dir = temp_dir("verify_psk");
        let pmk = derive_pmk("correct horse", b"HomeNet");
        write_pmkid_line(&dir, "HomeNet", "aa:bb:cc:dd:ee:01", &pmk);
        let vault = vault_for(&dir);
        assert_eq!(vault.verify_wpa_psk("aa:bb:cc:dd:ee:01", "correct horse"), Some(true));
        assert_eq!(vault.verify_wpa_psk("aa:bb:cc:dd:ee:01", "wrong horse"), Some(false));
        assert_eq!(
            vault.verify_wpa_psk("aa:bb:cc:dd:ee:01", &to_hex(&pmk).to_uppercase()),
            Some(true)
        );
        assert_eq!(vault.verify_wpa_psk("aa:bb:cc:dd:ee:99", "correct horse"), None);
        cleanup(&dir);
    }

    #[test]
    fn verify_wpa_psk_m1m2_lines_cannot_reject() {
        let dir = temp_dir("verify_m1m2");
        append_eapol_line(&dir, "HomeNet", "02:00:00:00:00:01", "00");
        append_eapol_line(&dir, "HomeNet", "02:00:00:00:00:01", "80");
        let vault = vault_for(&dir);
        assert_eq!(vault.verify_wpa_psk("02:00:00:00:00:01", "wrong horse"), None);
        append_eapol_line(&dir, "HomeNet", "02:00:00:00:00:01", "02");
        let vault = vault_for(&dir);
        assert_eq!(vault.verify_wpa_psk("02:00:00:00:00:01", "wrong horse"), Some(false));
        cleanup(&dir);
    }

    #[test]
    fn verify_wpa_psk_matches_beside_m1m2_lines() {
        let dir = temp_dir("verify_beside");
        let pmk = derive_pmk("correct horse", b"HomeNet");
        write_pmkid_line(&dir, "HomeNet", "02:00:00:00:00:01", &pmk);
        append_eapol_line(&dir, "HomeNet", "02:00:00:00:00:01", "00");
        let vault = vault_for(&dir);
        assert_eq!(vault.verify_wpa_psk("02:00:00:00:00:01", &to_hex(&pmk)), Some(true));
        assert_eq!(vault.verify_wpa_psk("02:00:00:00:00:01", &"f".repeat(64)), Some(false));
        cleanup(&dir);
    }

    #[test]
    fn dates_read_from_pcaps_are_saved_so_they_are_read_once() {
        let dir = temp_dir("pcap_dates");
        let bssid = "aa:bb:cc:dd:ee:01";
        let pmk = derive_pmk("correct horse", b"HomeNet");
        write_pmkid_line(&dir, "HomeNet", bssid, &pmk);
        let pmkid = pmkid_fn(&pmk, &mac_hex(bssid), &mac_hex(STA));
        let pcap = dir.join("HomeNet_aa-bb-cc-dd-ee-01_1700000005_pmkid.pcap");
        // The PMKID rides in the M1's key data.
        let mut key_data = vec![0xdd, 0x14, 0x00, 0x0f, 0xac, 0x04];
        key_data.extend_from_slice(&pmkid);
        let m1 = eapol_key(0x008a, 16, 1, &[0u8; 32], &key_data, &[0u8; 16]).expect("m1");
        let mut header = data_header(false, &mac_hex(bssid), &mac_hex(STA));
        header.extend_from_slice(&LLC_SNAP_EAPOL);
        header.extend_from_slice(&m1);
        write_pcap(&pcap, &[(header, 1_700_000_003.5)]).expect("write");
        let mut vault = vault_for(&dir);
        assert_eq!(vault.ap_state(bssid).hashlines[0].captured, vec![1_700_000_003]);
        fs::remove_file(&pcap).expect("remove pcap");
        vault.refresh(&config_for(&dir));
        assert_eq!(vault.ap_state(bssid).hashlines[0].captured, vec![1_700_000_003]);
        cleanup(&dir);
    }

    #[test]
    fn a_typed_psk_a_dated_authorized_capture_refutes_is_stale_and_not_held() {
        let dir = temp_dir("typed_refutes");
        let bssid = "aa:bb:cc:dd:ee:01";
        write_pmkid_line(&dir, "HomeNet", bssid, &derive_pmk("correct horse", b"HomeNet"));
        let mut vault = vault_for(&dir);
        let raw = vault.ap_state(bssid).hashlines[0].raw.clone();
        write_hashline_dates(&dir, "HomeNet", bssid, &[(raw, 1_700_000_000)]);
        vault.notify_changed(Some(bssid));
        assert_eq!(vault.verify_wpa_psk(bssid, "wrong horse"), Some(false));
        vault.save_wpa_psk(Some("HomeNet"), bssid, "wrong horse", false, None).expect("save");
        let state = vault.ap_state(bssid);
        assert_eq!(state.status, PasswordStatus::Stale);
        assert!(state.status_key.is_none());
        assert!(vault.known_psk(&ap(bssid, None)).is_none());
        cleanup(&dir);
    }

    #[test]
    fn a_key_typed_in_is_not_verified_until_a_live_check_accepts_it() {
        for use_wps_pin in [false, true] {
            let dir = temp_dir("typed_key");
            let mut vault = vault_for(&dir);
            let typed = ap("02:00:00:00:00:01", Some("A"));
            let recovered = ap("02:00:00:00:00:02", Some("B"));
            if use_wps_pin {
                vault.save_wps_pin(&typed, "12345670", None, true).expect("save");
                vault.save_wps_pin(&recovered, "12345670", None, false).expect("save");
            } else {
                vault.save_wep_key(&typed, b"abcde", true).expect("save");
                vault.save_wep_key(&recovered, b"abcde", false).expect("save");
            }
            let typed_key = vault.ap_state("02:00:00:00:00:01").keys[0].clone();
            let recovered_key = vault.ap_state("02:00:00:00:00:02").keys[0].clone();
            assert_eq!(
                vault.ap_state("02:00:00:00:00:01").key_statuses.get(&typed_key.id()),
                Some(&PasswordStatus::NotVerified)
            );
            assert_eq!(
                vault.ap_state("02:00:00:00:00:02").key_statuses.get(&recovered_key.id()),
                Some(&PasswordStatus::Current)
            );
            vault.record_live_verification(&typed_key, true).expect("verify");
            assert_eq!(
                vault.ap_state("02:00:00:00:00:01").key_statuses.get(&typed_key.id()),
                Some(&PasswordStatus::Current)
            );
            cleanup(&dir);
        }
    }

    fn handshake_pcap_names(captures: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(captures)
            .expect("read captures")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with("_handshake.pcap"))
            .collect();
        names.sort();
        names
    }

    // ----- cache / notify / exhaustion -----

    #[test]
    fn ap_state_is_cached_until_that_ap_changes() {
        let dir = temp_dir("state_cache");
        let mut vault = vault_for(&dir);
        let home = ap("aa:bb:cc:dd:ee:ff", Some("HomeNet"));
        let other = ap("aa:bb:cc:dd:ee:01", Some("Other"));
        vault.save_wep_key(&home, b"abcde", false).expect("save");
        vault.save_wep_key(&other, b"fghij", false).expect("save");
        let _ = vault.ap_state("aa:bb:cc:dd:ee:ff");
        let _ = vault.ap_state("aa:bb:cc:dd:ee:01");
        assert!(vault.cached_ap_state("aa:bb:cc:dd:ee:ff").is_some());
        assert!(vault.cached_ap_state("aa:bb:cc:dd:ee:01").is_some());

        vault.save_wep_key(&other, b"klmno", false).expect("save");
        // The other AP's own save dropped its state; the home AP's is kept.
        assert!(vault.cached_ap_state("aa:bb:cc:dd:ee:ff").is_some());
        assert!(vault.cached_ap_state("aa:bb:cc:dd:ee:01").is_none());
        assert_eq!(vault.ap_state("aa:bb:cc:dd:ee:01").keys.len(), 2);

        vault.refresh(&config_for(&dir));
        assert!(vault.cached_ap_state("aa:bb:cc:dd:ee:ff").is_none());
        cleanup(&dir);
    }

    #[test]
    fn each_write_notifies_its_ap_and_a_refresh_every_ap() {
        let dir = temp_dir("notify_all");
        let mut vault = vault_for(&dir);
        let changes = Rc::new(RefCell::new(Vec::new()));
        let recorder = Rc::clone(&changes);
        vault.subscribe(move |bssid| recorder.borrow_mut().push(bssid.map(str::to_string)));
        let access_point = ap(AP_BSSID, Some("HomeNet"));
        vault.save_wep_key(&access_point, b"abcde", false).expect("save");
        let key = vault.ap_state(AP_BSSID).keys[0].clone();
        vault.record_live_verification(&key, true).expect("verify");
        vault.delete_ap(AP_BSSID).expect("delete");
        vault.refresh(&config_for(&dir));
        let recorded = changes.borrow();
        assert_eq!(recorded.len(), 4);
        assert!(recorded[..3].iter().all(|item| item.as_deref() == Some(AP_BSSID)));
        assert!(recorded[3].is_none());
        cleanup(&dir);
    }

    #[test]
    fn ap_state_lists_the_wordlists_that_ran_out_on_its_uncracked_lines() {
        let dir = temp_dir("exhausted_lines");
        let mut vault = vault_for(&dir);
        let access_point = ap_with_hs("aa:bb:cc:dd:ee:ff", "HomeNet", CLIENT, Some(vec![0x11; 16]));
        vault.save_pmkid(&access_point, CLIENT).expect("save");
        let uncracked = vault.ap_state("aa:bb:cc:dd:ee:ff").uncracked.clone();
        assert_eq!(uncracked.len(), 1);
        assert!(vault.ap_state("aa:bb:cc:dd:ee:ff").exhausted_wordlists.is_empty());
        record_exhausted(
            &dir,
            Some("HomeNet"),
            "aa:bb:cc:dd:ee:ff",
            "9:100",
            "a.txt",
            &[uncracked[0].id.clone()],
        )
        .expect("record");
        vault.notify_changed(Some("aa:bb:cc:dd:ee:ff"));
        let wordlists = vault.ap_state("aa:bb:cc:dd:ee:ff").exhausted_wordlists;
        let expected: BTreeSet<ExhaustedWordlist> = BTreeSet::from([ExhaustedWordlist {
            identity: "9:100".to_string(),
            names: vec!["a.txt".to_string()],
        }]);
        assert_eq!(wordlists.get(&uncracked[0].id), Some(&expected));
        cleanup(&dir);
    }

    // ----- delete -----

    #[test]
    fn delete_ap_removes_every_ssids_files_and_cache_entries() {
        let dir = temp_dir("delete_ap");
        let mut vault = vault_for(&dir);
        let a = vault
            .save_wep_key(&ap("00:11:22:33:44:01", Some("A")), b"abcde", false)
            .expect("save")
            .expect("result");
        let b = vault
            .save_wep_key(&ap("00:11:22:33:44:01", Some("B")), b"fghij", false)
            .expect("save")
            .expect("result");
        let other = vault
            .save_wep_key(&ap("00:11:22:33:44:02", Some("A")), b"klmno", false)
            .expect("save")
            .expect("result");
        fs::write(dir.join("wps_00-11-22-33-44-01.run"), "{}").expect("run file");
        let potfile = Path::new(&a.path).with_extension("potfile");
        fs::write(&potfile, "").expect("potfile");

        vault.delete_ap("00:11:22:33:44:01").expect("delete");

        assert!(vault.persisted("00:11:22:33:44:01").is_empty());
        for path in [
            Path::new(&a.path),
            Path::new(&b.path),
            dir.join("wps_00-11-22-33-44-01.run").as_path(),
            potfile.as_path(),
            dir.join("A_00-11-22-33-44-01.meta").as_path(),
            dir.join("B_00-11-22-33-44-01.meta").as_path(),
        ] {
            assert!(!path.exists(), "{} still exists", path.display());
        }
        assert!(Path::new(&other.path).exists());
        assert!(dir.join("A_00-11-22-33-44-02.meta").exists());
        assert_eq!(vault.persisted("00:11:22:33:44:02").len(), 1);
        cleanup(&dir);
    }

    #[test]
    fn delete_key_removes_every_file_holding_it_and_the_keys_held_only_there() {
        let dir = temp_dir("delete_key");
        let mut vault = vault_for(&dir);
        let access_point = ap("00:11:22:33:44:01", Some("A"));
        let typed = vault
            .save_wpa_psk(Some("A"), "00:11:22:33:44:01", "hunter22", false, None)
            .expect("save")
            .expect("result");
        let wps = vault
            .save_wps_pin(&access_point, "12345670", Some("hunter22"), false)
            .expect("save")
            .expect("result");
        let kept =
            vault.save_wep_key(&access_point, b"abcde", false).expect("save").expect("result");

        vault
            .delete_key("00:11:22:33:44:01", (CaptureType::WpaPsk, "hunter22".to_string()))
            .expect("delete");

        assert!(!Path::new(&typed.path).exists());
        assert!(!Path::new(&wps.path).exists());
        assert!(Path::new(&kept.path).exists());
        let keys: Vec<CaptureType> =
            vault.ap_state("00:11:22:33:44:01").keys.iter().map(|key| key.key_type).collect();
        assert_eq!(keys, vec![CaptureType::Wep]);
        cleanup(&dir);
    }

    #[test]
    fn delete_key_keeps_the_captures_and_meta_and_forgets_its_live_checks_and_add_key_mark() {
        let dir = temp_dir("delete_key_meta");
        let bssid = "02:00:00:00:00:01";
        write_pmkid_line(&dir, "HomeNet", bssid, &derive_pmk("correct horse", b"HomeNet"));
        fs::write(dir.join("HomeNet_02-00-00-00-00-01_1000_handshake.pcap"), b"").expect("pcap");
        let mut vault = vault_for(&dir);
        let access_point = ap(bssid, Some("HomeNet"));
        vault.save_wpa_psk(Some("HomeNet"), bssid, "correct horse", false, None).expect("save");
        vault.save_wep_key(&access_point, b"abcde", true).expect("save");
        let psk = vault
            .ap_state(bssid)
            .keys
            .iter()
            .find(|key| key.key_type == CaptureType::WpaPsk)
            .cloned()
            .expect("psk key");
        vault.record_live_verification(&psk, true).expect("verify");
        let hashlines = vault.ap_state(bssid).hashlines.clone();
        let meta = dir.join("HomeNet_02-00-00-00-00-01.meta");

        vault.delete_key(bssid, psk.id()).expect("delete psk");
        vault.delete_key(bssid, (CaptureType::Wep, "6162636465".to_string())).expect("delete wep");

        assert!(dir.join("HomeNet_02-00-00-00-00-01.hc22000").exists());
        assert!(dir.join("HomeNet_02-00-00-00-00-01_1000_handshake.pcap").exists());
        assert!(meta.exists());
        assert_eq!(vault.ap_state(bssid).hashlines, hashlines);
        assert!(vault.ap_state(bssid).keys.is_empty());
        let stored = read_meta_unlocked(&meta);
        assert!(stored.get("live_verifications").is_none());
        assert!(stored.get("manual_captures").is_none());
        cleanup(&dir);
    }

    #[test]
    fn delete_ap_drops_the_hs_and_pmkid_entries_of_one_aggregate() {
        let dir = temp_dir("delete_aggregate");
        let lines = format!(
            "WPA*01*{}*001122334403*aabbccddeeff*4e6574***\nWPA*02*{}*001122334403*aabbccddeeff*4e6574*{}*{}*02\n",
            "00".repeat(16),
            "00".repeat(16),
            "a".repeat(64),
            "00".repeat(99)
        );
        fs::write(dir.join("Net_00-11-22-33-44-03.hc22000"), lines).expect("write");
        let mut vault = vault_for(&dir);
        let types: BTreeSet<CaptureType> = vault
            .persisted("00:11:22:33:44:03")
            .iter()
            .map(|capture| capture.capture_type)
            .collect();
        assert_eq!(types, BTreeSet::from([CaptureType::Hs, CaptureType::Pmkid]));
        vault.delete_ap("00:11:22:33:44:03").expect("delete");
        assert!(vault.persisted("00:11:22:33:44:03").is_empty());
        assert!(!dir.join("Net_00-11-22-33-44-03.hc22000").exists());
        cleanup(&dir);
    }

    #[test]
    fn delete_ap_removes_the_meta_of_a_loaded_capture_with_a_real_ssid() {
        let dir = temp_dir("delete_meta_ssid");
        fs::write(
            dir.join("Caf__02-00-00-00-00-40_1700000001_wpa_psk.txt"),
            "SSID: Café\nBSSID: x\nPSK: pw\n",
        )
        .expect("write");
        let meta = MetaStore::new(&dir)
            .update_meta(
                Some("Café"),
                "02:00:00:00:00:40",
                None,
                MetaFields::new().set("nickname", "kitchen"),
            )
            .expect("meta");
        let mut vault = vault_for(&dir);
        assert_eq!(meta, dir.join("Caf__02-00-00-00-00-40.meta"));
        vault.delete_ap("02:00:00:00:00:40").expect("delete");
        assert!(!meta.exists());
        cleanup(&dir);
    }

    // ----- SSID resolution -----

    #[test]
    fn ssid_prefers_a_capture_holding_the_real_ssid_over_a_newer_pcap() {
        let dir = temp_dir("ssid_prefers");
        fs::write(
            dir.join("Caf__02-00-00-00-00-50_1700000001_wpa_psk.txt"),
            "SSID: Café\nBSSID: x\nPSK: pw\n",
        )
        .expect("write");
        fs::write(dir.join("Caf__02-00-00-00-00-50_1700000009_handshake.pcap"), b"").expect("pcap");
        let vault = vault_for(&dir);
        assert!(vault.persisted("02:00:00:00:00:50")[0].path.ends_with(".pcap"));
        assert_eq!(vault.ssid("02:00:00:00:00:50").as_deref(), Some("Café"));
        assert!(vault.ssid("02:00:00:00:00:99").is_none());
        cleanup(&dir);
    }

    #[test]
    fn ssid_ignores_a_psk_cracked_later_under_an_older_ssid() {
        let dir = temp_dir("ssid_ignores");
        for (ssid, captured) in [("Old", 1_700_000_001i64), ("New", 1_700_000_005)] {
            write_pmkid_line(&dir, ssid, "02:00:00:00:00:50", &derive_pmk("pw", ssid.as_bytes()));
            let path = dir.join(format!("{ssid}_02-00-00-00-00-50.hc22000"));
            std::fs::File::options()
                .write(true)
                .open(&path)
                .expect("open")
                .set_modified(
                    std::time::UNIX_EPOCH
                        + std::time::Duration::from_secs(
                            u64::try_from(captured).expect("positive"),
                        ),
                )
                .expect("set mtime");
        }
        write_wpa_psk(&dir, "02-00-00-00-00-50", "Old", 1_700_000_009, "pw");
        let vault = vault_for(&dir);
        assert_eq!(vault.persisted("02:00:00:00:00:50")[0].capture_type, CaptureType::WpaPsk);
        assert_eq!(vault.ssid("02:00:00:00:00:50").as_deref(), Some("New"));
        cleanup(&dir);
    }

    // ----- zip export / file manager -----

    #[test]
    fn zip_captures_bundles_beside_dir() {
        let dir = temp_dir("zip_bundle");
        let captures = dir.join("captures");
        fs::create_dir_all(&captures).expect("captures");
        let mut vault = vault_for(&captures);
        vault.save_wep_key(&ap("00:11:22:33:44:01", Some("A")), b"abcde", false).expect("save");
        let out = vault.zip_captures(&vault.all_captures(), None).expect("zip").expect("path");
        assert_eq!(out.parent(), Some(dir.as_path()));
        let archive = ZipArchive::parse(fs::read(&out).expect("read")).expect("parse");
        let names: Vec<String> = archive.entries().iter().map(|entry| entry.name.clone()).collect();
        assert_eq!(names.len(), 2);
        assert!(names.iter().any(|name| name == "A_00-11-22-33-44-01.meta"));
        cleanup(&dir);
    }

    #[test]
    fn zip_captures_none_when_empty() {
        let dir = temp_dir("zip_empty");
        let vault = vault_for(&dir);
        assert!(vault.zip_captures(&[], None).expect("zip").is_none());
        cleanup(&dir);
    }

    #[test]
    fn zip_captures_dedupes_shared_path() {
        let dir = temp_dir("zip_dedupe");
        let lines = format!("WPA*01*{}*001122334403*aabbccddeeff*4e6574***\n", "00".repeat(16));
        fs::write(dir.join("Net_00-11-22-33-44-03.hc22000"), lines).expect("write");
        let vault = vault_for(&dir);
        let out = vault
            .zip_captures(vault.persisted("00:11:22:33:44:03"), None)
            .expect("zip")
            .expect("path");
        let archive = ZipArchive::parse(fs::read(&out).expect("read")).expect("parse");
        let names: Vec<String> = archive.entries().iter().map(|entry| entry.name.clone()).collect();
        assert_eq!(names, vec!["Net_00-11-22-33-44-03.hc22000".to_string()]);
        cleanup(&dir);
    }

    #[test]
    fn open_directory_raises_when_the_captures_dir_is_missing() {
        let dir = temp_dir("open_dir");
        let mut config = config_for(&dir);
        config.captures_dir = dir.join("missing").to_string_lossy().into_owned();
        let vault = Vault::new(&config);
        assert!(vault.open_directory().is_err());
        cleanup(&dir);
    }

    #[test]
    fn file_manager_command_targets_the_platform_launcher() {
        let command = file_manager_command(Path::new("/tmp/captures"));
        if cfg!(windows) {
            assert_eq!(command, vec!["explorer".to_string(), "/tmp/captures".to_string()]);
        } else if cfg!(target_os = "macos") {
            assert_eq!(command, vec!["open".to_string(), "/tmp/captures".to_string()]);
        } else {
            assert_eq!(command, vec!["xdg-open".to_string(), "/tmp/captures".to_string()]);
        }
    }

    // ----- propagation -----

    #[test]
    fn propagate_saves_only_related_aps_whose_lines_it_cracks() {
        let dir = temp_dir("propagate");
        let psk = "correct horse";
        write_pmkid_line(&dir, "HomeNet", "aa:bb:cc:dd:ee:01", &derive_pmk(psk, b"HomeNet"));
        write_pmkid_line(&dir, "HomeNet_5G", "02:00:00:00:00:10", &derive_pmk(psk, b"HomeNet_5G"));
        write_pmkid_line(&dir, "Guest", "aa:bb:cc:dd:ee:03", &derive_pmk(psk, b"Guest"));
        write_pmkid_line(
            &dir,
            "HomeNet-Ext",
            "02:00:00:00:00:20",
            &derive_pmk("other pass", b"HomeNet-Ext"),
        );
        write_pmkid_line(&dir, "Office", "02:00:00:00:00:30", &derive_pmk(psk, b"Office"));
        write_wpa_psk(&dir, "02-00-00-00-00-40", "HomeNet", 1700000001, "kept");
        let mut vault = vault_for(&dir);

        let mut matched = vault
            .propagate_verified_psk("aa:bb:cc:dd:ee:01", Some("HomeNet"), psk)
            .expect("propagate");
        matched.sort();
        assert_eq!(matched, vec!["02:00:00:00:00:10".to_string(), "aa:bb:cc:dd:ee:03".to_string()]);
        assert_eq!(vault.known_psk(&ap("02:00:00:00:00:10", None)).as_deref(), Some(psk));
        assert!(vault.known_psk(&ap("02:00:00:00:00:20", None)).is_none());
        assert!(vault.known_psk(&ap("02:00:00:00:00:30", None)).is_none());
        assert_eq!(vault.known_psk(&ap("02:00:00:00:00:40", None)).as_deref(), Some("kept"));
        cleanup(&dir);
    }

    #[test]
    fn propagate_saves_on_a_related_ap_whose_key_is_not_current_when_it_cracks_a_line() {
        for stale in [false, true] {
            let dir = temp_dir("propagate_not_current");
            let psk = "correct horse";
            let bssid = "02:00:00:00:00:10";
            write_pmkid_line(&dir, "HomeNet", "aa:bb:cc:dd:ee:01", &derive_pmk(psk, b"HomeNet"));
            if stale {
                write_pmkid_line(&dir, "HomeNet_5G", bssid, &derive_pmk(psk, b"HomeNet_5G"));
            } else {
                write_m1m2_line(&dir, "HomeNet_5G", bssid, psk);
            }
            write_wpa_psk(&dir, "02-00-00-00-00-10", "HomeNet_5G", 1700000001, "oldpsk");
            let mut vault = vault_for(&dir);
            let expected = if stale { PasswordStatus::Stale } else { PasswordStatus::NotVerified };
            assert_eq!(vault.ap_state(bssid).status, expected);
            let matched = vault
                .propagate_verified_psk("aa:bb:cc:dd:ee:01", Some("HomeNet"), psk)
                .expect("propagate");
            assert_eq!(matched, vec![bssid.to_string()]);
            let keys: BTreeSet<String> =
                vault.ap_state(bssid).keys.iter().map(|key| key.value.clone()).collect();
            assert!(keys.contains(psk));
            cleanup(&dir);
        }
    }

    fn hunting_and_pecking_commit(bssid: &str, ssid: &str, psk: &str) -> SaeCapture {
        let client = "02:00:00:00:00:11";
        let pwe = wifit3_crypto::sae::derive_pwe_hunting_and_pecking(
            psk.as_bytes(),
            &str_to_mac(bssid).expect("mac"),
            &str_to_mac(client).expect("mac"),
        )
        .expect("pwe");
        SaeCapture {
            bssid: bssid.to_string(),
            ssid: Some(ssid.to_string()),
            ssid_bytes: Some(ssid.as_bytes().to_vec()),
            client_mac: client.to_string(),
            method: SaeCommitStatus::HuntAndPeck,
            group: 19,
            captured_at: 1_765_900_000,
            scalar: vec![1],
            element_x: vec![2],
            element_y: vec![3],
            lfsr_state: Some(vec![10]),
            mask: Some(vec![7]),
            pwe_x: Some(pwe.x),
            pwe_y: Some(pwe.y),
        }
    }

    #[test]
    fn propagate_saves_on_a_related_ap_whose_sae_commit_it_cracks() {
        let dir = temp_dir("propagate_sae");
        let psk = "correct horse";
        let bssid = "02:00:00:00:00:10";
        write_pmkid_line(&dir, "HomeNet", "aa:bb:cc:dd:ee:01", &derive_pmk(psk, b"HomeNet"));
        let mut vault = vault_for(&dir);
        vault.save_sae_commit(&hunting_and_pecking_commit(bssid, "HomeNet_5G", psk)).expect("save");
        let matched = vault
            .propagate_verified_psk("aa:bb:cc:dd:ee:01", Some("HomeNet"), psk)
            .expect("propagate");
        assert_eq!(matched, vec![bssid.to_string()]);
        assert_eq!(vault.known_psk(&ap(bssid, None)).as_deref(), Some(psk));
        cleanup(&dir);
    }

    #[test]
    fn a_new_sae_commit_takes_a_related_aps_psk() {
        // The baseline also asserts no auto-crack job was submitted: the related
        // AP's key cracks the Commit, making the status CURRENT, which gates
        // `_auto_crack_sae` out.
        let dir = temp_dir("sae_takes_psk");
        let psk = "correct horse";
        let bssid = "02:00:00:00:00:10";
        write_wpa_psk(&dir, "aa-bb-cc-dd-ee-01", "HomeNet", 1700000001, psk);
        let mut vault = vault_for(&dir);
        let (tx, rx) = mpsc::channel();
        vault.set_auto_crack_sink(tx);
        vault.save_sae_commit(&hunting_and_pecking_commit(bssid, "HomeNet_5G", psk)).expect("save");
        assert_eq!(vault.known_psk(&ap(bssid, None)).as_deref(), Some(psk));
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        cleanup(&dir);
    }

    // ----- legacy nicknames -----

    const NICKNAME_BSSID: &str = "02:00:00:00:00:60";

    fn nickname_fixture(dir: &Path) -> PathBuf {
        fs::write(
            dir.join("Den_02-00-00-00-00-60_1700000001_wpa_psk.txt"),
            "SSID: Den\nBSSID: x\nPSK: pw\n",
        )
        .expect("write");
        MetaStore::new(dir)
            .update_meta(
                Some("Den"),
                NICKNAME_BSSID,
                None,
                MetaFields::new().set("nickname", "kitchen"),
            )
            .expect("meta")
    }

    #[test]
    fn move_nicknames_to_config_saves_the_nickname_and_drops_the_meta_key() {
        let dir = temp_dir("nick_move");
        let meta = nickname_fixture(&dir);
        let config_path = dir.join("config.toml");
        let mut config = Config::default();
        let mut vault = vault_for(&dir);
        vault.move_nicknames_to_config(&mut config, &config_path).expect("move");
        assert_eq!(config.nickname(NICKNAME_BSSID), Some("kitchen"));
        let rendered = fs::read_to_string(&config_path).expect("config");
        assert!(rendered.contains("[nicknames]"));
        assert!(rendered.contains("kitchen"));
        assert!(read_meta_unlocked(&meta).get("nickname").is_none());
        cleanup(&dir);
    }

    #[test]
    fn move_nicknames_to_config_saves_an_empty_table_when_there_are_none() {
        let dir = temp_dir("nick_empty");
        let meta = nickname_fixture(&dir);
        MetaStore::new(&dir)
            .update_meta(Some("Den"), NICKNAME_BSSID, None, MetaFields::new().remove("nickname"))
            .expect("meta");
        let config_path = dir.join("config.toml");
        let mut config = Config::default();
        let mut vault = vault_for(&dir);
        vault.move_nicknames_to_config(&mut config, &config_path).expect("move");
        assert_eq!(config.nicknames, Some(BTreeMap::new()));
        assert!(fs::read_to_string(&config_path).expect("config").contains("[nicknames]"));
        assert!(read_meta_unlocked(&meta).get("nickname").is_none());
        cleanup(&dir);
    }

    #[test]
    fn move_nicknames_to_config_keeps_the_meta_key_when_config_fails_to_save() {
        let dir = temp_dir("nick_save_fails");
        let meta = nickname_fixture(&dir);
        let blocker = dir.join("blocker");
        fs::write(&blocker, "x").expect("blocker");
        let mut config = Config::default();
        let mut vault = vault_for(&dir);
        assert!(vault.move_nicknames_to_config(&mut config, &blocker.join("config.toml")).is_err());
        assert_eq!(
            read_meta_unlocked(&meta).get("nickname").and_then(Value::as_str),
            Some("kitchen")
        );
        cleanup(&dir);
    }

    #[test]
    fn move_nicknames_to_config_does_nothing_once_config_has_the_table() {
        let dir = temp_dir("nick_exists");
        let meta = nickname_fixture(&dir);
        let config_path = dir.join("config.toml");
        let mut config = Config::default();
        config.nicknames = Some(BTreeMap::new());
        let mut vault = vault_for(&dir);
        vault.move_nicknames_to_config(&mut config, &config_path).expect("move");
        assert_eq!(config.nicknames, Some(BTreeMap::new()));
        assert!(!config_path.exists());
        assert_eq!(
            read_meta_unlocked(&meta).get("nickname").and_then(Value::as_str),
            Some("kitchen")
        );
        cleanup(&dir);
    }

    // ----- WPS vault (tests/persist/test_vault_wps.py) -----

    fn ap_with_pmkid_ssid(psk: &str, client_mac: &str, ssid: &str) -> AccessPoint {
        let pmk = derive_pmk(psk, ssid.as_bytes());
        let pmkid = pmkid_fn(&pmk, &mac_hex("aabbccddeeff"), &mac_hex(client_mac));
        ap_with_hs("aa:bb:cc:dd:ee:ff", ssid, client_mac, Some(pmkid))
    }

    #[test]
    fn a_pbc_psk_is_the_current_password() {
        let dir = temp_dir("pbc_current");
        let mut vault = vault_for(&dir);
        let mut access_point = ap("aa:bb:cc:dd:ee:ff", Some("HomeNet"));
        access_point.wps_pbc_psk = Some("hunter22".to_string());
        assert!(
            vault.save_wps_pbc(&access_point, "hunter22").expect("save").expect("result").was_new
        );

        let state = vault.ap_state("aa:bb:cc:dd:ee:ff");
        assert_eq!(state.keys.len(), 1);
        let key = &state.keys[0];
        assert_eq!(key.key_type, CaptureType::WpaPsk);
        assert_eq!(key.value, "hunter22");
        assert!(key.ap_recovered_at().is_some());
        assert_eq!(state.status, PasswordStatus::Current);
        assert_eq!(
            state.status_key.map(|key| (key.key_type, key.value)),
            Some((CaptureType::WpaPsk, "hunter22".to_string()))
        );
        let later = ap("aa:bb:cc:dd:ee:ff", Some("HomeNet"));
        assert_eq!(vault.known_psk(&later).as_deref(), Some("hunter22"));
        assert!(vault.has_psk(&later));
        cleanup(&dir);
    }

    #[test]
    fn a_capture_the_pbc_psk_cracks_keeps_it_current() {
        // The baseline also asserts no job was submitted: the pbc PSK cracks the
        // capture, so `_auto_crack` is never called.
        let dir = temp_dir("pbc_cracks");
        let mut vault = vault_for(&dir);
        let (tx, rx) = mpsc::channel();
        vault.set_auto_crack_sink(tx);
        vault.save_wps_pbc(&ap("aa:bb:cc:dd:ee:ff", Some("HomeNet")), "hunter22").expect("save");
        let result = vault
            .save_pmkid(
                &ap_with_pmkid_ssid("hunter22", "11:22:33:44:55:01", "HomeNet"),
                "11:22:33:44:55:01",
            )
            .expect("save")
            .expect("result");
        assert_eq!(result.matches_saved_psk, Some(true));
        let state = vault.ap_state("aa:bb:cc:dd:ee:ff");
        assert_eq!(state.status, PasswordStatus::Current);
        assert!(state.uncracked.is_empty());
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        cleanup(&dir);
    }

    #[test]
    fn a_capture_refuting_a_current_pbc_psk_makes_it_stale() {
        // The baseline also asserts one auto-crack job was submitted: the key
        // went STALE, so the request carries the AP's uncracked hashlines.
        let dir = temp_dir("pbc_stale");
        write_wps_pbc(&dir, "aa-bb-cc-dd-ee-ff", "HomeNet", 1_700_000_000, "hunter22");
        let mut vault = vault_for(&dir);
        let (tx, rx) = mpsc::channel();
        vault.set_auto_crack_sink(tx);
        vault
            .save_pmkid(
                &ap_with_pmkid_ssid("hunter22", "11:22:33:44:55:01", "HomeNet"),
                "11:22:33:44:55:01",
            )
            .expect("save");
        let raw = vault.ap_state("aa:bb:cc:dd:ee:ff").hashlines[0].raw.clone();
        write_hashline_dates(&dir, "HomeNet", "aa:bb:cc:dd:ee:ff", &[(raw, 1_700_000_100)]);
        vault.notify_changed(Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(vault.ap_state("aa:bb:cc:dd:ee:ff").status, PasswordStatus::Current);

        let result = vault
            .save_pmkid(
                &ap_with_pmkid_ssid("changedpw", "11:22:33:44:55:02", "HomeNet"),
                "11:22:33:44:55:02",
            )
            .expect("save")
            .expect("result");
        assert_eq!(result.matches_saved_psk, Some(false));

        let state = vault.ap_state("aa:bb:cc:dd:ee:ff");
        assert_eq!(state.status, PasswordStatus::Stale);
        assert_eq!(state.status_key.map(|key| key.value).as_deref(), Some("hunter22"));
        assert!(vault.known_psk(&ap("aa:bb:cc:dd:ee:ff", Some("HomeNet"))).is_none());

        let request = rx.try_recv().expect("one auto-crack request");
        assert_eq!(request.tool_name, "cpu_crack");
        assert!(!request.sae);
        assert_eq!(request.hashlines, vec![state.uncracked[0].raw.clone()]);
        assert_eq!(request.capture.bssid.to_string(), "aa:bb:cc:dd:ee:ff");
        assert!(request.extra_passwords.is_empty());
        cleanup(&dir);
    }

    #[test]
    fn add_probed_ssids_adds_the_session_ssids_when_asked() {
        let dir = temp_dir("add_probed_ssids");
        let mut vault = vault_for(&dir);
        vault.set_probed_ssids_source(|| vec!["Zed".to_string(), "Alpha".to_string()]);
        assert_eq!(vault.probed_ssids(), vec!["Alpha".to_string(), "Zed".to_string()]);

        let mut config = BTreeMap::new();
        config.insert("probed_ssid_passwords".to_string(), JobValue::Bool(true));
        let with = vault.add_probed_ssids(&config);
        assert_eq!(
            with.get("extra_passwords"),
            Some(&JobValue::Array(vec![
                JobValue::String("Alpha".to_string()),
                JobValue::String("Zed".to_string()),
            ]))
        );

        // Not asked for: the config comes back unchanged.
        let mut plain = BTreeMap::new();
        plain.insert("wordlists".to_string(), JobValue::Array(Vec::new()));
        assert_eq!(vault.add_probed_ssids(&plain), plain);
        cleanup(&dir);
    }

    #[test]
    fn a_new_pmkid_submits_an_auto_crack_request() {
        let dir = temp_dir("auto_crack_request");
        let mut vault = vault_for(&dir);
        vault.set_probed_ssids_source(|| vec!["CafeGuest".to_string()]);
        let (tx, rx) = mpsc::channel();
        vault.set_auto_crack_sink(tx);

        vault.save_pmkid(&ap_with_pmkid_for("newpass1", CLIENT), CLIENT).expect("save");

        let request = rx.try_recv().expect("auto-crack request");
        assert_eq!(request.tool_name, "cpu_crack"); // Config::default().auto_crack
        assert!(!request.sae);
        assert_eq!(request.extra_passwords, vec!["CafeGuest".to_string()]);
        assert_eq!(request.capture.bssid.to_string(), "aa:bb:cc:dd:ee:ff");
        assert_eq!(request.capture.capture_type, CaptureType::Pmkid);
        assert_eq!(request.hashlines.len(), 1);
        assert!(parse_hc22000_in_tests(&request.hashlines[0]).is_some());
        cleanup(&dir);
    }

    #[test]
    fn a_sae_commit_submits_an_auto_crack_request() {
        let dir = temp_dir("sae_auto_crack_request");
        let mut vault = vault_for(&dir);
        let (tx, rx) = mpsc::channel();
        vault.set_auto_crack_sink(tx);

        vault
            .save_sae_commit(&hunting_and_pecking_commit(
                "02:00:00:00:00:10",
                "HomeNet_5G",
                "correct horse",
            ))
            .expect("save");

        let request = rx.try_recv().expect("auto-crack request");
        assert_eq!(request.tool_name, "sae_cpu_crack"); // always the SAE tool
        assert!(request.sae);
        assert!(request.hashlines.is_empty());
        assert_eq!(request.capture.capture_type, CaptureType::Sae);
        assert_eq!(request.capture.bssid.to_string(), "02:00:00:00:00:10");
        cleanup(&dir);
    }

    #[test]
    fn a_public_key_commit_is_not_auto_cracked() {
        let dir = temp_dir("sae_public_key_gate");
        let mut vault = vault_for(&dir);
        let (tx, rx) = mpsc::channel();
        vault.set_auto_crack_sink(tx);
        let mut commit =
            hunting_and_pecking_commit("02:00:00:00:00:10", "HomeNet_5G", "correct horse");
        commit.method = SaeCommitStatus::HashToElementPublicKey;

        vault.save_sae_commit(&commit).expect("save");

        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        cleanup(&dir);
    }

    fn parse_hc22000_in_tests(raw: &str) -> Option<Hc22000Line> {
        wifit3_crypto::hc22000_format::parse_hc22000(raw)
    }

    #[test]
    fn a_wps_pin_recovery_shows_its_psk_and_a_rejected_pin_check_changes_nothing() {
        let dir = temp_dir("wps_pin_status");
        let mut vault = vault_for(&dir);
        vault
            .save_wps_pin(
                &ap("aa:bb:cc:dd:ee:ff", Some("HomeNet")),
                "12345670",
                Some("hunter22"),
                false,
            )
            .expect("save");
        let state = vault.ap_state("aa:bb:cc:dd:ee:ff");
        let keys: BTreeSet<(CaptureType, String)> =
            state.keys.iter().map(|key| (key.key_type, key.value.clone())).collect();
        assert!(keys.contains(&(CaptureType::WpaPsk, "hunter22".to_string())));
        assert!(keys.contains(&(CaptureType::WpsPin, "12345670".to_string())));
        assert_eq!(keys.len(), 2);
        assert_eq!(state.status, PasswordStatus::Current);

        let pin_key = state
            .keys
            .iter()
            .find(|key| key.key_type == CaptureType::WpsPin)
            .cloned()
            .expect("pin key");
        vault.record_live_verification(&pin_key, false).expect("verify");

        let state = vault.ap_state("aa:bb:cc:dd:ee:ff");
        assert_eq!(state.status, PasswordStatus::Current);
        let verifications: Vec<bool> = state
            .keys
            .iter()
            .filter(|key| key.key_type == CaptureType::WpsPin)
            .flat_map(|key| key.live_verifications.iter().map(|item| item.correct))
            .collect();
        assert_eq!(verifications, vec![false]);
        cleanup(&dir);
    }

    #[test]
    fn a_pbc_psk_stays_current_after_the_ap_is_renamed() {
        let dir = temp_dir("pbc_rename");
        let mut vault = vault_for(&dir);
        vault.save_wps_pbc(&ap("aa:bb:cc:dd:ee:ff", Some("HomeNet")), "hunter22").expect("save");
        let result = vault
            .save_pmkid(
                &ap_with_pmkid_ssid("hunter22", "11:22:33:44:55:01", "HomeNet_Renamed"),
                "11:22:33:44:55:01",
            )
            .expect("save")
            .expect("result");
        assert_eq!(result.matches_saved_psk, Some(true));
        let state = vault.ap_state("aa:bb:cc:dd:ee:ff");
        assert_eq!(state.status, PasswordStatus::Current);
        let ssids: BTreeSet<String> = state.ssids.iter().map(|ssid| ssid.ssid.clone()).collect();
        assert_eq!(ssids, BTreeSet::from(["HomeNet".to_string(), "HomeNet_Renamed".to_string()]));
        cleanup(&dir);
    }
}
