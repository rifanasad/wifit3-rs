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

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use wifit3_crypto::hc22000_format::Hc22000Line;
use wifit3_fingerprint::strip_suffix;
use wifit3_protocol::wpa_psk::{is_raw_pmk, psk_matches, psk_verdict};
use wifit3_types::Result;
use wifit3_types::models::{AccessPoint, CaptureType, PersistedCapture, WPS_CAPTURE_TYPES};
use wifit3_types::newtypes::{Bssid, SsidBytes, Timestamp};
use wifit3_types::text::displayable_ssid;

use crate::ap_state::{
    ApState, Key, PasswordStatus, load_ap_state, read_hashlines, record_hashline_dates,
};
use crate::capture_history::{load_capture_index, summarize};
use crate::config::Config;
use crate::meta::{MetaFields, MetaStore};
use crate::pcap_analysis::read_handshakes;
use crate::sae_recovery::passphrase_matches;
use crate::save::{SaveResult, write_wep_key, write_wpa_psk, write_wps_pbc, write_wps_pin};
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
    refresh_count: u64,
    change_counts: BTreeMap<String, u64>,
    /// Surfaced as toasts by the app on mount. The ported index load is
    /// infallible, so this stays empty until a fallible path lands.
    pub errors: Vec<String>,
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
            refresh_count: 0,
            change_counts: BTreeMap::new(),
            errors: Vec::new(),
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

    use wifit3_protocol::eapol::{LLC_SNAP_EAPOL, data_header, eapol_key, set_mic};
    use wifit3_protocol::mac::{BROADCAST_MAC, mac_header};
    use wifit3_protocol::wpa::{KCK_LEN, derive_pmk, derive_ptk, eapol_mic};

    use crate::pcap::write_pcap;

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
    fn every_save_writes_the_meta() {
        let dir = temp_dir("meta_writes");
        let mut vault = vault_for(&dir);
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
                "Pbc_00-11-22-33-44-03.meta".to_string(),
                "Pin_00-11-22-33-44-02.meta".to_string(),
                "Psk_00-11-22-33-44-04.meta".to_string(),
                "Wep_00-11-22-33-44-05.meta".to_string(),
            ]
        );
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
}
