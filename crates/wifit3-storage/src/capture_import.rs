//! Import of capture files, directories and zips into the captures directory
//! (`persist/capture_import.py`).
//!
//! The baseline inherits from `Hc22000Import`; this port composes it. ZIPs go
//! through the hand-written reader in [`crate::zip`] (plan §25.4): entry-count
//! and decompressed-byte caps, CRC verification, and skipping of `..`/absolute
//! member names and symlink entries — hardening the baseline's `zipfile` usage
//! does not have. `save_psks` (which needs the Vault) lands with
//! `wifit3-storage::vault`; the potfile/key-file PSK lists it consumes are
//! collected here.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde_json::Value;
use wifit3_crypto::hc22000_format::{Hc22000Line, hex_to_bytes, parse_hc22000, pmkid_hashline};
use wifit3_protocol::wpa_psk::{hashcat_plain, pmk_matches};
use wifit3_types::Result;
use wifit3_types::bssid_to_colon;
use wifit3_types::models::{CaptureType, CrackablePair, EapolHandshake, hc22000_line};
use wifit3_types::newtypes::{Bssid, MacAddress};
use wifit3_types::text::ssid_text;

use crate::ap_state::{HASHLINES_KEY, LIVE_VERIFICATIONS_KEY, MANUAL_CAPTURES_KEY};
use crate::capture_history::{body_ssid, read_wep_key, read_wps_psk};
use crate::common::parse_legacy_capture_filename;
use crate::config::Config;
use crate::exhaustion::{EXHAUSTED_KEY, WORDLISTS_KEY};
use crate::hc22000::Hc22000Import;
use crate::meta::{MetaFields, read_meta_unlocked, write_meta_unlocked};
use crate::pcap::pcap_frames;
use crate::pcap_analysis::{FourWayHandshake, read_access_points, read_handshakes};
use crate::vault::Vault;
use crate::zip::{ZipArchive, ZipError};
use crate::{fresh_capture_path, is_importable_extension};

/// Capture-file extensions imported as pcaps.
pub const PCAP_EXTENSIONS: [&str; 3] = [".cap", ".pcap", ".pcapng"];

/// `.meta` keys merged on import; any other existing value is kept.
const MERGED_META_KEYS: [&str; 8] = [
    "bssid",
    "ssid",
    "ssid_hex",
    HASHLINES_KEY,
    LIVE_VERIFICATIONS_KEY,
    MANUAL_CAPTURES_KEY,
    EXHAUSTED_KEY,
    WORDLISTS_KEY,
];

/// One import: the selected files and directories (recursive) and zips read
/// in memory; other file types and anything under the captures directory are
/// skipped.
#[derive(Debug, Clone)]
pub struct CaptureImport {
    /// The hashline importer this import feeds (the baseline inherits it).
    pub import: Hc22000Import,
    pub files: usize,
    pub keys: usize,
    pub nicknames: usize,
    /// `(BSSID, client, ANonce)` -> the most complete 4-way seen, kept for
    /// [`CaptureImport::write_pcaps`].
    pub four_ways: BTreeMap<(Bssid, MacAddress, Vec<u8>), FourWayHandshake>,
    /// Key-file PSKs: `(name, SSID, BSSID, PSK)`.
    pub psks: Vec<(String, String, String, String)>,
    /// hashcat potfile PSKs: `(name, PMK, ESSID, PSK)`.
    pub hashcat_psks: Vec<(String, Vec<u8>, Vec<u8>, String)>,
    /// wpa-sec potfile PSKs: `(name, BSSID, ESSID bytes, PSK)`.
    pub wpa_sec_psks: Vec<(String, String, Vec<u8>, String)>,
    save_pcap: bool,
}

impl CaptureImport {
    /// `save_pcap` mirrors `Config.save_pcap` at construction.
    pub fn new(captures_dir: impl Into<PathBuf>, save_pcap: bool) -> Self {
        Self {
            import: Hc22000Import::new(captures_dir),
            files: 0,
            keys: 0,
            nicknames: 0,
            four_ways: BTreeMap::new(),
            psks: Vec::new(),
            hashcat_psks: Vec::new(),
            wpa_sec_psks: Vec::new(),
            save_pcap,
        }
    }

    /// Import each path: directories are walked recursively, zips are read in
    /// memory, and anything under the captures directory is skipped. `config`
    /// supplies nickname lookup/setting for imported `.meta` files; the caller
    /// persists the config file when it changed.
    pub fn add_paths(&mut self, paths: &[PathBuf], config: &mut Config) -> io::Result<()> {
        let resolved_captures = fs::canonicalize(&self.import.captures_dir).ok();
        for path in paths {
            let file_paths = if path.is_dir() {
                let mut files = Vec::new();
                collect_files(path, &mut files);
                files.sort();
                files
            } else {
                vec![path.clone()]
            };
            for file_path in &file_paths {
                if let (Ok(file_resolved), Some(captures_dir)) =
                    (fs::canonicalize(file_path), resolved_captures.as_ref())
                {
                    if file_resolved.starts_with(captures_dir) {
                        continue;
                    }
                }
                let name = relative_name(path, file_path);
                if file_path
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("zip"))
                {
                    self.add_zip(&name, file_path, config);
                    continue;
                }
                let file_name = file_path
                    .file_name()
                    .map(|value| value.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if !is_import_file(&file_name) {
                    continue;
                }
                let (data, date) = match (fs::read(file_path), modified_epoch(file_path)) {
                    (Ok(data), Ok(date)) => (data, date),
                    _ => {
                        self.import.problems.push((name, "unreadable".to_string()));
                        continue;
                    }
                };
                self.add_file(&name, &data, date, config)?;
            }
        }
        if self.save_pcap {
            self.write_pcaps()?;
        }
        self.import.write_files()
    }

    fn add_zip(&mut self, name: &str, path: &Path, config: &mut Config) {
        let data = match fs::read(path) {
            Ok(data) => data,
            Err(_) => {
                self.import.problems.push((name.to_string(), "unreadable".to_string()));
                return;
            }
        };
        let archive = match ZipArchive::parse(data) {
            Ok(archive) => archive,
            Err(error) => {
                let message = match error {
                    ZipError::EntryLimitExceeded | ZipError::EntryTooLarge => {
                        "zip exceeds import limits, skipped"
                    }
                    _ => "corrupt zip",
                };
                self.import.problems.push((name.to_string(), message.to_string()));
                return;
            }
        };
        for index in 0..archive.entries().len() {
            let entry = &archive.entries()[index];
            if entry.is_dir {
                continue;
            }
            let entry_name = format!("{name}/{}", entry.name);
            if entry.name.to_ascii_lowercase().ends_with(".zip") {
                self.import.problems.push((entry_name, "zip inside zip, skipped".to_string()));
                continue;
            }
            if !is_import_file(&entry.name) {
                continue;
            }
            // Plan §25.4: member names never become paths, and symlink members
            // are not imported at all.
            if entry.is_symlink {
                self.import.problems.push((entry_name, "symlink entry, skipped".to_string()));
                continue;
            }
            if unsafe_member_name(&entry.name) {
                self.import.problems.push((entry_name, "unsafe member name, skipped".to_string()));
                continue;
            }
            match archive.read(index) {
                Ok(data) => {
                    let date = entry.epoch_seconds();
                    if let Err(error) = self.add_file(&entry_name, &data, date, config) {
                        self.import.problems.push((name.to_string(), error.to_string()));
                    }
                }
                Err(_) => {
                    // The baseline's BadZipFile aborts the whole archive.
                    self.import.problems.push((name.to_string(), "corrupt zip".to_string()));
                    return;
                }
            }
        }
    }

    fn add_file(
        &mut self,
        name: &str,
        data: &[u8],
        date: i64,
        config: &mut Config,
    ) -> io::Result<()> {
        self.files += 1;
        let extension = suffix_lower(name);
        if extension == ".hc22000" {
            self.import.add_file(name, &String::from_utf8_lossy(data), date);
        } else if PCAP_EXTENSIONS.contains(&extension.as_str()) {
            self.add_pcap(name, data);
        } else if extension == ".txt" {
            self.add_key_file(name, data)?;
        } else if extension == ".potfile" {
            self.add_potfile(name, data);
        } else {
            self.add_meta(name, data, config)?;
        }
        Ok(())
    }

    /// Merge a `.meta` into the captures directory's file of the same name,
    /// keeping existing values on conflict; a nickname goes to the config when
    /// the BSSID has none.
    fn add_meta(&mut self, name: &str, data: &[u8], config: &mut Config) -> io::Result<()> {
        let imported: Value = match serde_json::from_slice(data) {
            Ok(value) => value,
            Err(_) => {
                self.import.problems.push((name.to_string(), "unreadable .meta".to_string()));
                return Ok(());
            }
        };
        let Some(object) = imported.as_object() else {
            self.import.problems.push((name.to_string(), "unreadable .meta".to_string()));
            return Ok(());
        };
        let Some(bssid) = object.get("bssid").and_then(Value::as_str) else {
            self.import.problems.push((name.to_string(), "unreadable .meta".to_string()));
            return Ok(());
        };
        let filename = file_name_of(name);
        let expected_suffix = format!("_{}.meta", wifit3_types::bssid_to_dashed(bssid));
        if !filename.to_lowercase().ends_with(&expected_suffix) {
            self.import.problems.push((name.to_string(), "not a wifit3 .meta".to_string()));
            return Ok(());
        }
        let path = self.import.captures_dir.join(&filename);
        let existing = read_meta_unlocked(&path);
        let mut fields = MetaFields::new();
        for key in MERGED_META_KEYS {
            if let Some(imported_value) = object.get(key) {
                let merged = merge_values(existing.get(key), imported_value);
                fields = fields.set(key, merged);
            }
        }
        write_meta_unlocked(&path, existing, fields)?;
        if let Some(nickname) = object.get("nickname").and_then(Value::as_str) {
            if !nickname.is_empty() && config.nickname(bssid).is_none() {
                config.set_nickname(bssid, nickname);
                self.nicknames += 1;
            }
        }
        Ok(())
    }

    /// Copy a WEP key or WPS PIN file in under its own name; keep a WPA or WPS
    /// PBC PSK for `save_psks`.
    fn add_key_file(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        let filename = file_name_of(name);
        let Some(parsed) = parse_legacy_capture_filename(&filename) else {
            self.import.problems.push((name.to_string(), "not a wifit3 key file name".to_string()));
            return Ok(());
        };
        let text = String::from_utf8_lossy(data);
        let ssid = body_ssid(&text, &parsed.ssid);
        let bssid = bssid_to_colon(&parsed.bssid);
        match parsed.kind.as_str() {
            "wpa_psk" | "wps_pbc" => match read_wps_psk(&text) {
                None => self.import.problems.push((name.to_string(), "no PSK found".to_string())),
                Some(psk) => self.psks.push((name.to_string(), ssid, bssid, psk)),
            },
            "wep_key" => {
                if read_wep_key(&text).is_none() {
                    self.import.problems.push((name.to_string(), "no WEP key found".to_string()));
                } else {
                    self.copy_key_file(&filename, data, &bssid)?;
                }
            }
            "wps_pin" => self.copy_key_file(&filename, data, &bssid)?,
            _ => {}
        }
        Ok(())
    }

    fn copy_key_file(&mut self, filename: &str, data: &[u8], bssid: &str) -> io::Result<()> {
        let path = self.import.captures_dir.join(filename);
        if path.exists() {
            self.import.duplicates += 1;
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, data)?;
        self.keys += 1;
        self.import.bssids.insert(bssid.to_string());
        Ok(())
    }

    /// Keep each hashcat-22000 or wpa-sec founds PSK for `save_psks`.
    fn add_potfile(&mut self, name: &str, data: &[u8]) {
        let mut colons = 0usize;
        let mut unrecognized = 0usize;
        for line in split_lines(data) {
            if line.iter().all(|byte| byte.is_ascii_whitespace() || *byte == 0x0b) {
                continue;
            }
            if let Some((pmk, essid, plain)) = match_hashcat_potfile_line(line) {
                let psk = hashcat_plain(&String::from_utf8_lossy(plain));
                self.hashcat_psks.push((
                    name.to_string(),
                    hex_to_bytes(&String::from_utf8_lossy(pmk)).unwrap_or_default(),
                    // The ESSID field is hex text; the baseline decodes it.
                    hex_to_bytes(&String::from_utf8_lossy(essid)).unwrap_or_default(),
                    psk,
                ));
            } else if let Some(rest) = match_wpa_sec_potfile_line(line) {
                if rest.iter().filter(|byte| **byte == b':').count() == 1 {
                    let mut parts = rest.split(|byte| *byte == b':');
                    let ssid_bytes = parts.next().unwrap_or_default().to_vec();
                    let psk = parts.next().unwrap_or_default().to_vec();
                    let bssid = colon_mac(&line[..12]);
                    self.wpa_sec_psks.push((
                        name.to_string(),
                        bssid,
                        ssid_bytes,
                        String::from_utf8_lossy(&psk).into_owned(),
                    ));
                } else {
                    colons += 1;
                }
            } else {
                unrecognized += 1;
            }
        }
        if colons > 0 {
            self.import.problems.push((
                name.to_string(),
                format!("{colons} wpa-sec lines skipped: ESSID or PSK contains ':'"),
            ));
        }
        if unrecognized > 0 {
            self.import.problems.push((
                name.to_string(),
                format!("{unrecognized} lines not hashcat 22000 or wpa-sec"),
            ));
        }
    }

    /// Each 4-way's and PMKID's hashline, dated by its frame; the 4-ways are
    /// kept for [`CaptureImport::write_pcaps`].
    fn add_pcap(&mut self, name: &str, data: &[u8]) {
        let mut found = false;
        let mut ssid_missing = false;
        for ap in read_access_points(name, pcap_frames(data)) {
            let mut pairs_by_client: BTreeMap<MacAddress, BTreeMap<Vec<u8>, CrackablePair>> =
                BTreeMap::new();
            for handshake in ap.handshakes.values() {
                pairs_by_client.insert(handshake.client_mac, handshake.valid_pairs_by_instance());
            }
            let crackable: Vec<&EapolHandshake> = ap
                .handshakes
                .values()
                .filter(|handshake| {
                    let has_pairs = pairs_by_client
                        .get(&handshake.client_mac)
                        .is_some_and(|pairs| !pairs.is_empty());
                    has_pairs || handshake.pmkid.is_some()
                })
                .collect();
            if crackable.is_empty() {
                continue;
            }
            found = true;
            let Some(ssid_bytes) =
                ap.ssid_bytes.as_ref().filter(|bytes| !bytes.as_bytes().is_empty())
            else {
                ssid_missing = true;
                continue;
            };
            let ssid = ap.ssid.clone().unwrap_or_default();
            for handshake in &crackable {
                let Some(pairs) = pairs_by_client.get(&handshake.client_mac) else {
                    continue;
                };
                for (anonce, pair) in pairs {
                    let hashline = hc22000_line(ssid_bytes.as_bytes(), handshake, pair);
                    match parse_hc22000(&hashline) {
                        None => self
                            .import
                            .problems
                            .push((name.to_string(), format!("unparseable hashline {hashline}"))),
                        Some(entry) => self.import.add_hashline(
                            &hashline,
                            &entry,
                            pair.mic_frame.timestamp as i64,
                        ),
                    }
                    let handshake_capture = FourWayHandshake::from_pair(
                        handshake,
                        pair,
                        &ssid,
                        ssid_bytes.as_bytes(),
                        ap.decloak_reveal_frame.as_deref(),
                    );
                    let key = (ap.bssid, handshake.client_mac, anonce.clone());
                    let replace = match self.four_ways.get(&key) {
                        None => true,
                        Some(existing) => {
                            handshake_capture.messages.len() > existing.messages.len()
                        }
                    };
                    if replace {
                        self.four_ways.insert(key, handshake_capture);
                    }
                }
                if let (Some(pmkid_line), Some(pmkid)) =
                    (pmkid_hashline(ssid_bytes.as_bytes(), handshake), handshake.pmkid.as_ref())
                {
                    let date = handshake
                        .messages
                        .iter()
                        .filter(|message| {
                            message
                                .raw
                                .windows(pmkid.len())
                                .any(|window| window == pmkid.as_slice())
                        })
                        .map(|message| message.timestamp)
                        .fold(None, |best: Option<f64>, value| {
                            Some(best.map_or(value, |current: f64| current.min(value)))
                        })
                        .unwrap_or(ap.last_seen);
                    match parse_hc22000(&pmkid_line) {
                        None => self
                            .import
                            .problems
                            .push((name.to_string(), format!("unparseable hashline {pmkid_line}"))),
                        Some(entry) => self.import.add_hashline(&pmkid_line, &entry, date as i64),
                    }
                }
            }
        }
        if !found {
            self.import
                .problems
                .push((name.to_string(), "no handshakes or PMKIDs found".to_string()));
        }
        if ssid_missing {
            self.import.problems.push((
                name.to_string(),
                "SSID not found in beacon/probe/assoc frames".to_string(),
            ));
        }
    }

    /// Save each PSK: a key file's for an AP the Vault has a handshake or
    /// PMKID of, a hashcat potfile's for each AP with a hashline its PMK
    /// matches, a wpa-sec potfile's for its AP; then for related APs.
    pub fn save_psks(&mut self, vault: &mut Vault) -> Result<()> {
        let psks = self.psks.clone();
        for (name, ssid, bssid, psk) in &psks {
            let has_evidence = vault.persisted(bssid).iter().any(|capture| {
                matches!(capture.capture_type, CaptureType::Hs | CaptureType::Pmkid)
            });
            if !has_evidence {
                self.import.problems.push((
                    name.clone(),
                    "no handshake or PMKID of this AP, PSK skipped".to_string(),
                ));
                continue;
            }
            self.save_psk(vault, ssid, bssid, psk, None, true)?;
        }
        let wpa_sec_psks = self.wpa_sec_psks.clone();
        for (_name, bssid, ssid_bytes, psk) in &wpa_sec_psks {
            self.save_psk(vault, &ssid_text(ssid_bytes), bssid, psk, Some(ssid_bytes), true)?;
        }
        let hashcat_psks = self.hashcat_psks.clone();
        let mut hashlines_by_ssid: BTreeMap<Vec<u8>, Vec<(String, Hc22000Line)>> = BTreeMap::new();
        if !hashcat_psks.is_empty() {
            let bssids: BTreeSet<String> =
                vault.all_captures().iter().map(|capture| capture.bssid.to_string()).collect();
            for bssid in bssids {
                let state = vault.ap_state(&bssid);
                for hashline in &state.hashlines {
                    if let Some(essid) = hex_to_bytes(&hashline.line.essid) {
                        hashlines_by_ssid
                            .entry(essid)
                            .or_default()
                            .push((bssid.clone(), hashline.line.clone()));
                    }
                }
            }
        }
        let mut unmatched: BTreeMap<String, usize> = BTreeMap::new();
        for (name, pmk, ssid_bytes, psk) in &hashcat_psks {
            let mut bssids: Vec<String> = hashlines_by_ssid
                .get(ssid_bytes)
                .map(|lines| {
                    lines
                        .iter()
                        .filter(|(_, line)| pmk_matches(pmk, line))
                        .map(|(bssid, _)| bssid.clone())
                        .collect()
                })
                .unwrap_or_default();
            bssids.sort();
            bssids.dedup();
            if bssids.is_empty() {
                *unmatched.entry(name.clone()).or_insert(0) += 1;
            }
            for bssid in bssids {
                self.save_psk(vault, &ssid_text(ssid_bytes), &bssid, psk, Some(ssid_bytes), false)?;
            }
        }
        for (name, count) in unmatched {
            self.import
                .problems
                .push((name, format!("{count} hashcat lines match no hashline in the Vault")));
        }
        Ok(())
    }

    fn save_psk(
        &mut self,
        vault: &mut Vault,
        ssid: &str,
        bssid: &str,
        psk: &str,
        ssid_bytes: Option<&[u8]>,
        manual: bool,
    ) -> Result<()> {
        let result = vault.save_wpa_psk(Some(ssid), bssid, psk, manual, ssid_bytes)?;
        if result.as_ref().is_none_or(|result| !result.was_new) {
            self.import.duplicates += 1;
            return Ok(());
        }
        self.keys += 1;
        self.import.bssids.insert(bssid.to_string());
        // The baseline fires this on a background thread and ignores the result.
        let _ = vault.propagate_verified_psk(bssid, Some(ssid), psk);
        Ok(())
    }

    /// Each 4-way the AP has no pcap of, in its own pcap named by its first
    /// frame's time.
    pub fn write_pcaps(&mut self) -> io::Result<()> {
        let mut saved_by_bssid: BTreeMap<String, BTreeSet<(String, Vec<u8>)>> = BTreeMap::new();
        for ((bssid, client_mac, anonce), handshake) in &self.four_ways {
            let bssid_string = bssid.to_string();
            let seen = saved_by_bssid.entry(bssid_string.clone()).or_insert_with(|| {
                let paths = self.import.saved_paths(&bssid_string, ".pcap");
                let saved = read_handshakes(&bssid_string, Some(&handshake.ssid), &paths);
                let mut seen = BTreeSet::new();
                for entry in saved {
                    if let Some(line) = &entry.hashline {
                        if let Some(anonce_bytes) = hex_to_bytes(&line.anonce) {
                            seen.insert((entry.client_mac.to_string(), anonce_bytes));
                        }
                    }
                }
                seen
            });
            if seen.contains(&(client_mac.to_string(), anonce.clone())) {
                continue;
            }
            let path = fresh_capture_path(
                &self.import.captures_dir,
                Some(&handshake.ssid),
                &bssid.to_string(),
                "_handshake.pcap",
                handshake.first_seen() as i64,
            );
            handshake.write(&path)?;
        }
        Ok(())
    }
}

/// An importable extension; a `.txt` only when wifit3 named it (a key file).
fn is_import_file(filename: &str) -> bool {
    let extension = suffix_lower(filename);
    if extension == ".txt" {
        return parse_legacy_capture_filename(filename).is_some();
    }
    is_importable_extension(extension.trim_start_matches('.'))
}

/// The lowercase suffix of a POSIX-style name (`PurePosixPath.suffix`).
fn suffix_lower(name: &str) -> String {
    Path::new(name).extension().map_or_else(String::new, |extension| {
        format!(".{}", extension.to_string_lossy().to_lowercase())
    })
}

/// The basename of a POSIX-style name (`PurePosixPath.name`).
fn file_name_of(name: &str) -> String {
    Path::new(name)
        .file_name()
        .map_or_else(String::new, |value| value.to_string_lossy().into_owned())
}

/// `file_path.relative_to(path.parent).as_posix()` for the given import path.
fn relative_name(given_path: &Path, file_path: &Path) -> String {
    let base = given_path.parent().unwrap_or(given_path);
    file_path.strip_prefix(base).map_or_else(
        |_| file_path.to_string_lossy().into_owned(),
        |relative| relative.to_string_lossy().into_owned(),
    )
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    let mut children: Vec<PathBuf> =
        entries.filter_map(|entry| entry.ok()).map(|entry| entry.path()).collect();
    children.sort();
    for child in children {
        if child.is_dir() {
            collect_files(&child, out);
        } else if child.is_file() {
            out.push(child);
        }
    }
}

fn modified_epoch(path: &Path) -> io::Result<i64> {
    let modified = fs::metadata(path)?.modified()?;
    Ok(modified.duration_since(UNIX_EPOCH).map(|duration| duration.as_secs() as i64).unwrap_or(0))
}

/// `..` components or an absolute member name (plan §25.4 traversal defense).
fn unsafe_member_name(name: &str) -> bool {
    name.starts_with('/')
        || name.starts_with('\\')
        || Path::new(name)
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::Prefix(_)))
}

fn colon_mac(hex_mac: &[u8]) -> String {
    hex_mac
        .chunks(2)
        .map(|pair| {
            format!(
                "{:02x}",
                u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16,).unwrap_or(0)
            )
        })
        .collect::<Vec<_>>()
        .join(":")
}

/// Python `bytes.splitlines()` line boundaries.
fn split_lines(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < data.len() {
        let byte = data[index];
        let boundary = matches!(byte, b'\n' | b'\r' | 0x0b | 0x0c | 0x1c..=0x1e);
        if boundary {
            if byte == b'\r' && data.get(index + 1) == Some(&b'\n') {
                lines.push(&data[start..index]);
                index += 2;
                start = index;
                continue;
            }
            lines.push(&data[start..index]);
            index += 1;
            start = index;
            continue;
        }
        index += 1;
    }
    if start < data.len() {
        lines.push(&data[start..]);
    }
    lines
}

/// `([0-9a-f]{64})\*((?:[0-9a-f]{2}){1,32}):(.+)` — PMK*ESSID hex:PSK.
fn match_hashcat_potfile_line(line: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    if line.len() < 68 {
        return None;
    }
    let pmk = &line[..64];
    if !pmk.iter().all(u8::is_ascii_hexdigit) || line[64] != b'*' {
        return None;
    }
    let mut essid_len = 0;
    while essid_len < 64 && line.get(65 + essid_len).is_some_and(|byte| byte.is_ascii_hexdigit()) {
        essid_len += 1;
    }
    if essid_len == 0 || essid_len % 2 != 0 || essid_len > 64 {
        return None;
    }
    let essid = &line[65..65 + essid_len];
    if line.get(65 + essid_len) != Some(&b':') {
        return None;
    }
    let psk = &line[66 + essid_len..];
    if psk.is_empty() {
        return None;
    }
    Some((pmk, essid, psk))
}

/// `([0-9a-f]{12}):[0-9a-f]{12}:(.+)` — returns the part after the second colon.
fn match_wpa_sec_potfile_line(line: &[u8]) -> Option<&[u8]> {
    if line.len() < 27 {
        return None;
    }
    if !line[..12].iter().all(u8::is_ascii_hexdigit) || line[12] != b':' {
        return None;
    }
    if !line[13..25].iter().all(u8::is_ascii_hexdigit) || line[25] != b':' {
        return None;
    }
    let rest = &line[26..];
    if rest.is_empty() {
        return None;
    }
    Some(rest)
}

/// ``imported`` added to ``existing``: dicts merged by key, lists unioned; any
/// other existing value is kept.
fn merge_values(existing: Option<&Value>, imported: &Value) -> Value {
    let Some(existing) = existing else {
        return imported.clone();
    };
    match (existing, imported) {
        (Value::Object(existing_map), Value::Object(imported_map)) => {
            let mut merged = existing_map.clone();
            for (key, value) in imported_map {
                let merged_value = merge_values(existing_map.get(key), value);
                merged.insert(key.clone(), merged_value);
            }
            Value::Object(merged)
        }
        (Value::Array(existing_list), Value::Array(imported_list)) => {
            let mut merged = existing_list.clone();
            for item in imported_list {
                if !existing_list.contains(item) {
                    merged.push(item.clone());
                }
            }
            Value::Array(merged)
        }
        _ => existing.clone(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde_json::json;
    use wifit3_crypto::crc32;
    use wifit3_protocol::eapol::{LLC_SNAP_EAPOL, data_header, eapol_key, set_mic};
    use wifit3_protocol::mac::{BROADCAST_MAC, mac_header};
    use wifit3_protocol::wpa::{KCK_LEN, derive_pmk, derive_ptk, eapol_mic};
    use wifit3_protocol::wpa_psk::pmkid;

    use crate::config::Config;
    use crate::meta::read_meta_unlocked;
    use crate::pcap::write_pcap;
    use crate::zip::{TestZipEntry, build_zip};

    const PMKID: &str =
        "WPA*01*33333333333333333333333333333333*aabbccddeeff*112233445566*5465737431***";
    const OTHER_PMKID: &str =
        "WPA*01*44444444444444444444444444444444*aabbccddeeff*112233445566*5465737431***";
    const AP_BSSID: &str = "02:00:00:00:00:01";
    const SSID: &str = "HomeNet";
    const PSK: &str = "correct horse";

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

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).expect("time").as_nanos();
        let mut path = std::env::temp_dir();
        path.push(format!("wifit3_batch8_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&path).expect("temp dir");
        path
    }

    fn cleanup(path: &Path) {
        let _ = fs::remove_dir_all(path);
    }

    // ----- pcap frame builders (the baseline persist/test_pcap.py helpers) -----

    fn beacon_frame() -> Vec<u8> {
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

    fn m1_m2(index: u64, timestamp: f64, pmk: &[u8]) -> Vec<(Vec<u8>, f64)> {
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

    fn pmkid_m1_frame(pmkid: &[u8]) -> Vec<u8> {
        let mut key_data = vec![0xdd, 0x14, 0x00, 0x0f, 0xac, 0x04];
        key_data.extend_from_slice(pmkid);
        let m1 = eapol_key(0x008a, 16, 1, &[0xa0; 32], &key_data, &[0u8; 16]).expect("m1");
        let mut frame = data_header(false, &aa(), &spa());
        frame.extend_from_slice(&LLC_SNAP_EAPOL);
        frame.extend_from_slice(&m1);
        frame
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

    fn captured_dates(captures: &Path, ssid: &str, bssid: &str) -> Vec<Vec<i64>> {
        let meta = read_meta_unlocked(&crate::meta_path(captures, Some(ssid), bssid));
        let Some(Value::Object(hashlines)) = meta.get("hashlines") else {
            return Vec::new();
        };
        hashlines
            .values()
            .filter_map(|record| {
                record
                    .get("captured")
                    .and_then(Value::as_array)
                    .map(|list| list.iter().filter_map(Value::as_i64).collect())
            })
            .collect()
    }

    fn imported(result: &CaptureImport) -> (usize, usize, usize, usize, BTreeSet<String>) {
        (
            result.files,
            result.import.handshakes,
            result.import.pmkids,
            result.import.duplicates,
            result.import.bssids.clone(),
        )
    }

    // ----- directory walk -----

    #[test]
    fn directory_walked_recursively_other_types_skipped() {
        let dir = temp_dir("walk");
        let selected = dir.join("old");
        fs::create_dir_all(selected.join("sub")).expect("sub");
        fs::write(selected.join("sub/a.HC22000"), format!("{PMKID}\n")).expect("write");
        fs::write(selected.join("b.meta"), b"").expect("write");
        fs::write(selected.join("c.jpg"), b"").expect("write");
        fs::write(selected.join("wordlist.txt"), b"").expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(dir.join("captures"), true);
        result.add_paths(&[selected], &mut config).expect("import");
        assert_eq!((result.files, result.import.pmkids), (2, 1));
        assert_eq!(
            result.import.problems,
            vec![("old/b.meta".to_string(), "unreadable .meta".to_string())]
        );
        cleanup(&dir);
    }

    #[test]
    fn zip_read_with_subdirectories_inner_zip_skipped() {
        let dir = temp_dir("zip");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let pmkid_bytes = format!("{PMKID}\n").into_bytes();
        let other_bytes = format!("{OTHER_PMKID}\n").into_bytes();
        let zip = build_zip(&[
            TestZipEntry {
                name: "a.hc22000".to_string(),
                data: pmkid_bytes.clone(),
                compressed: pmkid_bytes.clone(),
                method: 0,
                crc: crc32(&pmkid_bytes),
                external_attributes: 0,
            },
            TestZipEntry {
                name: "sub/b.hc22000".to_string(),
                data: other_bytes.clone(),
                compressed: other_bytes.clone(),
                method: 0,
                crc: crc32(&other_bytes),
                external_attributes: 0,
            },
            TestZipEntry {
                name: "inner.zip".to_string(),
                data: Vec::new(),
                compressed: Vec::new(),
                method: 0,
                crc: 0,
                external_attributes: 0,
            },
            TestZipEntry {
                name: "readme.md".to_string(),
                data: Vec::new(),
                compressed: Vec::new(),
                method: 0,
                crc: 0,
                external_attributes: 0,
            },
        ]);
        fs::write(selected.join("export.zip"), &zip).expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(dir.join("captures"), true);
        result.add_paths(&[selected.join("export.zip")], &mut config).expect("import");
        assert_eq!((result.files, result.import.pmkids), (2, 2));
        assert_eq!(
            result.import.problems,
            vec![("export.zip/inner.zip".to_string(), "zip inside zip, skipped".to_string())]
        );
        cleanup(&dir);
    }

    #[test]
    fn corrupt_zip_is_a_problem() {
        let dir = temp_dir("corrupt");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        fs::write(selected.join("broken.zip"), b"not a zip").expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(dir.join("captures"), true);
        result.add_paths(&[selected.join("broken.zip")], &mut config).expect("import");
        assert_eq!(
            result.import.problems,
            vec![("broken.zip".to_string(), "corrupt zip".to_string())]
        );
        cleanup(&dir);
    }

    #[test]
    fn traversal_and_symlink_members_are_skipped() {
        let dir = temp_dir("unsafe_zip");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let pmkid_bytes = format!("{PMKID}\n").into_bytes();
        let pmkid_crc = crc32(&pmkid_bytes);
        let zip = build_zip(&[
            TestZipEntry {
                name: "../escape.hc22000".to_string(),
                data: pmkid_bytes.clone(),
                compressed: pmkid_bytes.clone(),
                method: 0,
                crc: pmkid_crc,
                external_attributes: 0,
            },
            TestZipEntry {
                name: "link.hc22000".to_string(),
                data: pmkid_bytes.clone(),
                compressed: pmkid_bytes,
                method: 0,
                crc: pmkid_crc,
                external_attributes: 0xA1FF_0000,
            },
        ]);
        fs::write(selected.join("sneaky.zip"), &zip).expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(dir.join("captures"), true);
        result.add_paths(&[selected.join("sneaky.zip")], &mut config).expect("import");
        assert_eq!(result.files, 0);
        assert_eq!(
            result.import.problems,
            vec![
                (
                    "sneaky.zip/../escape.hc22000".to_string(),
                    "unsafe member name, skipped".to_string()
                ),
                ("sneaky.zip/link.hc22000".to_string(), "symlink entry, skipped".to_string()),
            ]
        );
        cleanup(&dir);
    }

    #[test]
    fn files_in_captures_directory_skipped() {
        let dir = temp_dir("skip_captures");
        let captures = dir.join("captures");
        fs::create_dir_all(&captures).expect("captures");
        fs::write(captures.join("Test1_aa-bb-cc-dd-ee-ff.hc22000"), format!("{PMKID}\n"))
            .expect("write");
        fs::create_dir_all(dir.join("old")).expect("old");
        let mut config = Config::default();
        let mut result = CaptureImport::new(captures.as_path(), true);
        result.add_paths(std::slice::from_ref(&dir), &mut config).expect("import");
        assert_eq!(imported(&result), (0, 0, 0, 0, BTreeSet::new()));
        assert!(result.import.problems.is_empty());
        cleanup(&dir);
    }

    #[test]
    fn import_counts_what_was_imported() {
        let dir = temp_dir("counts");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        fs::write(selected.join("a.hc22000"), format!("{PMKID}\n")).expect("write");
        fs::write(selected.join("b.hc22000"), format!("{PMKID}\n{OTHER_PMKID}\n")).expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(dir.join("captures"), true);
        result.add_paths(&[selected], &mut config).expect("import");
        assert_eq!(
            imported(&result),
            (2, 0, 2, 1, BTreeSet::from(["aa:bb:cc:dd:ee:ff".to_string()]))
        );
        cleanup(&dir);
    }

    // ----- pcaps -----

    #[test]
    fn pcap_4way_becomes_hashline_and_pcap_dated_by_frames() {
        let dir = temp_dir("pcap_4way");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let captures = dir.join("captures");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let mut records = vec![(beacon_frame(), 999.0)];
        records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
        write_pcap(&selected.join("a.pcap"), &records).expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(captures.as_path(), true);
        result.add_paths(&[selected.join("a.pcap")], &mut config).expect("import");
        assert_eq!(result.import.handshakes, 1);
        assert_eq!(result.import.bssids, BTreeSet::from([AP_BSSID.to_string()]));
        assert!(result.import.problems.is_empty());
        assert_eq!(
            handshake_pcap_names(&captures),
            vec!["HomeNet_02-00-00-00-00-01_1000_handshake.pcap".to_string()]
        );
        assert_eq!(captured_dates(&captures, SSID, AP_BSSID), vec![vec![1000]]);
        cleanup(&dir);
    }

    #[test]
    fn pcap_pmkid_becomes_hashline_dated_by_m1() {
        let dir = temp_dir("pcap_pmkid");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let captures = dir.join("captures");
        let pmkid: Vec<u8> = (0..16u8).collect();
        let records = vec![(beacon_frame(), 999.0), (pmkid_m1_frame(&pmkid), 1000.0)];
        write_pcap(&selected.join("a.pcap"), &records).expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(captures.as_path(), true);
        result.add_paths(&[selected.join("a.pcap")], &mut config).expect("import");
        assert_eq!(result.import.pmkids, 1);
        assert_eq!(result.import.bssids, BTreeSet::from([AP_BSSID.to_string()]));
        assert!(result.import.problems.is_empty());
        assert_eq!(captured_dates(&captures, SSID, AP_BSSID), vec![vec![1000]]);
        cleanup(&dir);
    }

    #[test]
    fn no_pcap_written_when_save_pcap_is_off() {
        let dir = temp_dir("save_pcap_off");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let captures = dir.join("captures");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let mut records = vec![(beacon_frame(), 999.0)];
        records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
        write_pcap(&selected.join("a.pcap"), &records).expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(captures.as_path(), false);
        result.add_paths(&[selected.join("a.pcap")], &mut config).expect("import");
        assert_eq!(result.import.handshakes, 1);
        assert!(handshake_pcap_names(&captures).is_empty());
        cleanup(&dir);
    }

    #[test]
    fn cumulative_pcaps_write_each_4way_once() {
        let dir = temp_dir("cumulative");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let captures = dir.join("captures");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let first = m1_m2(1, 1000.0, &pmk);
        let second = m1_m2(2, 1060.0, &pmk);
        let mut old_records = vec![(beacon_frame(), 999.0)];
        old_records.extend_from_slice(&first);
        write_pcap(&selected.join("old.pcap"), &old_records).expect("write");
        let mut new_records = vec![(beacon_frame(), 999.0)];
        new_records.extend_from_slice(&first);
        new_records.extend_from_slice(&second);
        write_pcap(&selected.join("new.pcap"), &new_records).expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(captures.as_path(), true);
        result.add_paths(&[selected], &mut config).expect("import");
        assert_eq!(result.import.handshakes, 2);
        assert_eq!(result.import.duplicates, 1);
        assert_eq!(
            handshake_pcap_names(&captures),
            vec![
                "HomeNet_02-00-00-00-00-01_1000_handshake.pcap".to_string(),
                "HomeNet_02-00-00-00-00-01_1060_handshake.pcap".to_string(),
            ]
        );
        cleanup(&dir);
    }

    #[test]
    fn reimporting_a_pcap_writes_no_second_pcap() {
        let dir = temp_dir("reimport");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let captures = dir.join("captures");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let mut records = vec![(beacon_frame(), 999.0)];
        records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
        write_pcap(&selected.join("a.pcap"), &records).expect("write");
        let mut config = Config::default();
        let mut first = CaptureImport::new(captures.as_path(), true);
        first.add_paths(&[selected.join("a.pcap")], &mut config).expect("import");
        let mut result = CaptureImport::new(captures.as_path(), true);
        result.add_paths(&[selected.join("a.pcap")], &mut config).expect("import");
        assert_eq!(result.import.handshakes, 0);
        assert_eq!(result.import.duplicates, 1);
        assert_eq!(handshake_pcap_names(&captures).len(), 1);
        cleanup(&dir);
    }

    #[test]
    fn ap_without_ssid_and_nothing_crackable_are_problems() {
        let dir = temp_dir("pcap_problems");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let captures = dir.join("captures");
        let pmk = derive_pmk(PSK, SSID.as_bytes());
        let mut hidden_beacon = beacon_frame();
        // Replace the whole 9-byte SSID IE (tag, length, "HomeNet") with a
        // zero-length one, exactly like the baseline's `.replace(...)` helper.
        hidden_beacon.splice(36..45, b"\x00\x00".iter().copied());
        let mut hidden_records = vec![(hidden_beacon, 999.0)];
        hidden_records.extend_from_slice(&m1_m2(1, 1000.0, &pmk));
        write_pcap(&selected.join("hidden.pcap"), &hidden_records).expect("write");
        write_pcap(&selected.join("beacon.pcap"), &[(beacon_frame(), 999.0)]).expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(captures.as_path(), true);
        result.add_paths(&[selected], &mut config).expect("import");
        assert_eq!(
            result.import.problems,
            vec![
                ("old/beacon.pcap".to_string(), "no handshakes or PMKIDs found".to_string()),
                (
                    "old/hidden.pcap".to_string(),
                    "SSID not found in beacon/probe/assoc frames".to_string()
                ),
            ]
        );
        cleanup(&dir);
    }

    // ----- key files and potfiles -----

    const WEP_KEY_FILE: &str = "HomeNet_aa-bb-cc-dd-ee-ff_1700000000_wep_key.txt";
    const WEP_KEY_TEXT: &str =
        "SSID: HomeNet\nBSSID: aa:bb:cc:dd:ee:ff\nWEP key (hex):   6162636465\n";

    #[test]
    fn wep_key_file_copied_under_its_own_name_once() {
        let dir = temp_dir("wep_key");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let captures = dir.join("captures");
        fs::write(selected.join(WEP_KEY_FILE), WEP_KEY_TEXT).expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(captures.as_path(), true);
        result.add_paths(&[selected.join(WEP_KEY_FILE)], &mut config).expect("import");
        assert_eq!(result.keys, 1);
        assert_eq!(result.import.bssids, BTreeSet::from(["aa:bb:cc:dd:ee:ff".to_string()]));
        assert_eq!(fs::read_to_string(captures.join(WEP_KEY_FILE)).expect("read"), WEP_KEY_TEXT);
        let mut result = CaptureImport::new(captures.as_path(), true);
        result.add_paths(&[selected.join(WEP_KEY_FILE)], &mut config).expect("import");
        assert_eq!(result.keys, 0);
        assert_eq!(result.import.duplicates, 1);
        cleanup(&dir);
    }

    #[test]
    fn wpa_sec_potfile_lines_parse_and_extra_colons_are_reported() {
        let dir = temp_dir("wpa_sec");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let mut data = b"aabbccddeeff:112233445566:WPA2-WPA3-PMKID:password\n".to_vec();
        data.extend_from_slice(b"aabbccddee01:112233445566:wifit3-gbk-\xc4\xe3:password\n");
        data.extend_from_slice(b"aabbccddee02:112233445566:wifit3:col:on:password\n");
        data.extend_from_slice(b"aabbccddee02:112233445566:wifit3:col:on:pass:word\n");
        fs::write(selected.join("wpa-sec.founds.potfile"), &data).expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(dir.join("captures"), true);
        result.add_paths(&[selected], &mut config).expect("import");
        assert_eq!(result.wpa_sec_psks.len(), 2);
        assert_eq!(
            result.wpa_sec_psks[0],
            (
                "old/wpa-sec.founds.potfile".to_string(),
                "aa:bb:cc:dd:ee:ff".to_string(),
                b"WPA2-WPA3-PMKID".to_vec(),
                "password".to_string()
            )
        );
        assert_eq!(result.wpa_sec_psks[1].2, b"wifit3-gbk-\xc4\xe3".to_vec());
        assert_eq!(
            result.import.problems,
            vec![(
                "old/wpa-sec.founds.potfile".to_string(),
                "2 wpa-sec lines skipped: ESSID or PSK contains ':'".to_string()
            )]
        );
        cleanup(&dir);
    }

    #[test]
    fn hashcat_potfile_lines_parse_and_unrecognized_are_reported() {
        let dir = temp_dir("hashcat_pot");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let pmk_right = derive_pmk("rightpass", b"Test1");
        let pmk_word = derive_pmk("pass:word", b"Test2");
        let pmk_wrong = derive_pmk("wrongpass", b"Test1");
        let to_hex =
            |value: &[u8]| value.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let pmkid_line = |pmk: &[u8], mac_ap: &str, ssid: &[u8]| {
            format!(
                "WPA*01*{}*{}*112233445566*{}***",
                to_hex(&pmkid(pmk, &hex(mac_ap), &hex("112233445566"))),
                mac_ap,
                to_hex(ssid)
            )
        };
        fs::write(
            selected.join("a.hc22000"),
            format!(
                "{}\n{}\n",
                pmkid_line(&pmk_right, "aabbccddeeff", b"Test1"),
                pmkid_line(&pmk_word, "aabbccddee01", b"Test2")
            ),
        )
        .expect("write");
        fs::write(
            selected.join("hashcat.potfile"),
            format!(
                "{}*{}:rightpass\n{}*{}:$HEX[{}]\n{}*{}:wrongpass\nnot a potfile line\n",
                to_hex(&pmk_right),
                to_hex(b"Test1"),
                to_hex(&pmk_word),
                to_hex(b"Test2"),
                to_hex(b"pass:word"),
                to_hex(&pmk_wrong),
                to_hex(b"Test1")
            ),
        )
        .expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(dir.join("captures"), true);
        result.add_paths(&[selected], &mut config).expect("import");
        assert_eq!(result.hashcat_psks.len(), 3);
        assert_eq!(result.hashcat_psks[0].3, "rightpass");
        assert_eq!(result.hashcat_psks[1].3, "pass:word");
        assert_eq!(result.hashcat_psks[2].3, "wrongpass");
        assert!(result.import.problems.contains(&(
            "old/hashcat.potfile".to_string(),
            "1 lines not hashcat 22000 or wpa-sec".to_string()
        )));
        cleanup(&dir);
    }

    // ----- .meta merge and nicknames -----

    const META_FILE: &str = "Test1_aa-bb-cc-dd-ee-ff.meta";

    #[test]
    fn meta_merged_keeping_existing_values() {
        let dir = temp_dir("meta_merge");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let captures = dir.join("captures");
        fs::create_dir_all(&captures).expect("captures");
        let existing = json!({
            "bssid": "aa:bb:cc:dd:ee:ff",
            "ssid": "Test1",
            "hashlines": {"h1": {"captured": [1]}},
            "manual_captures": ["a.txt"],
            "exhausted": {"w": {"h1": 5}},
        });
        let imported = json!({
            "bssid": "aa:bb:cc:dd:ee:ff",
            "ssid": "Other",
            "hashlines": {"h1": {"captured": [2]}, "h2": {"captured": [3]}},
            "manual_captures": ["b.txt"],
            "exhausted": {"w": {"h1": 9, "h2": 7}},
            "unknown": 1,
        });
        fs::write(captures.join(META_FILE), serde_json::to_vec(&existing).expect("json"))
            .expect("write");
        fs::write(selected.join(META_FILE), serde_json::to_vec(&imported).expect("json"))
            .expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(captures.as_path(), true);
        result.add_paths(&[selected], &mut config).expect("import");
        let expected = json!({
            "bssid": "aa:bb:cc:dd:ee:ff",
            "ssid": "Test1",
            "hashlines": {"h1": {"captured": [1, 2]}, "h2": {"captured": [3]}},
            "manual_captures": ["a.txt", "b.txt"],
            "exhausted": {"w": {"h1": 5, "h2": 7}},
        });
        assert_eq!(Value::Object(read_meta_unlocked(&captures.join(META_FILE))), expected);
        cleanup(&dir);
    }

    #[test]
    fn meta_nickname_goes_to_config_only_when_the_bssid_has_none() {
        let dir = temp_dir("nickname");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let mut config = Config::default();
        config.nicknames =
            Some(BTreeMap::from([("11:22:33:44:55:66".to_string(), "Kept".to_string())]));
        fs::write(
            selected.join(META_FILE),
            serde_json::to_vec(&json!({"bssid": "aa:bb:cc:dd:ee:ff", "nickname": "Lab"}))
                .expect("json"),
        )
        .expect("write");
        fs::write(
            selected.join("Other_11-22-33-44-55-66.meta"),
            serde_json::to_vec(&json!({"bssid": "11:22:33:44:55:66", "nickname": "Replaced"}))
                .expect("json"),
        )
        .expect("write");
        let mut result = CaptureImport::new(dir.join("captures"), true);
        result.add_paths(&[selected], &mut config).expect("import");
        assert_eq!(result.nicknames, 1);
        assert_eq!(config.nickname("aa:bb:cc:dd:ee:ff"), Some("Lab"));
        assert_eq!(config.nickname("11:22:33:44:55:66"), Some("Kept"));
        cleanup(&dir);
    }

    #[test]
    fn invalid_meta_and_meta_named_for_another_bssid_are_problems() {
        let dir = temp_dir("meta_problems");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        fs::write(selected.join("a.meta"), b"{not json").expect("write");
        fs::write(
            selected.join("b_11-22-33-44-55-66.meta"),
            serde_json::to_vec(&json!({"bssid": "aa:bb:cc:dd:ee:ff"})).expect("json"),
        )
        .expect("write");
        let mut config = Config::default();
        let mut result = CaptureImport::new(dir.join("captures"), true);
        result.add_paths(&[selected], &mut config).expect("import");
        assert_eq!(
            result.import.problems,
            vec![
                ("old/a.meta".to_string(), "unreadable .meta".to_string()),
                ("old/b_11-22-33-44-55-66.meta".to_string(), "not a wifit3 .meta".to_string()),
            ]
        );
        cleanup(&dir);
    }

    // ----- save_psks (the Vault-dependent half of the baseline tests) -----

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn config_for_captures(captures: &Path) -> Config {
        let mut config = Config::default();
        config.captures_dir = captures.to_string_lossy().into_owned();
        config
    }

    #[test]
    fn a_psk_is_saved_only_for_an_ap_with_a_handshake_or_pmkid() {
        let dir = temp_dir("ci_psk");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        fs::write(selected.join("a.hc22000"), format!("{PMKID}\n")).expect("write");
        let psk_text = "SSID: Test1\nBSSID: aa:bb:cc:dd:ee:ff\nPSK: rightpass\n";
        fs::write(selected.join("Test1_aa-bb-cc-dd-ee-ff_1700000000_wpa_psk.txt"), psk_text)
            .expect("write");
        fs::write(selected.join("Other_11-22-33-44-55-66_1700000000_wpa_psk.txt"), psk_text)
            .expect("write");
        let captures = dir.join("captures");
        let mut config = config_for_captures(&captures);
        let mut result = CaptureImport::new(captures.as_path(), true);
        result.add_paths(&[selected], &mut config).expect("import");
        let mut vault = Vault::new(&config);
        result.save_psks(&mut vault).expect("save psks");
        assert_eq!(result.keys, 1);
        let keys: Vec<String> =
            vault.ap_state("aa:bb:cc:dd:ee:ff").keys.iter().map(|key| key.value.clone()).collect();
        assert_eq!(keys, vec!["rightpass".to_string()]);
        assert!(result.import.problems.contains(&(
            "old/Other_11-22-33-44-55-66_1700000000_wpa_psk.txt".to_string(),
            "no handshake or PMKID of this AP, PSK skipped".to_string()
        )));
        cleanup(&dir);
    }

    #[test]
    fn a_wpa_sec_potfile_saves_each_psk_for_its_ap_and_skips_extra_colons() {
        let dir = temp_dir("ci_wpa_sec");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let mut data = b"aabbccddeeff:112233445566:WPA2-WPA3-PMKID:password\n".to_vec();
        data.extend_from_slice(b"aabbccddee01:112233445566:wifit3-gbk-\xc4\xe3:password\n");
        data.extend_from_slice(b"aabbccddee02:112233445566:wifit3:col:on:password\n");
        data.extend_from_slice(b"aabbccddee02:112233445566:wifit3:col:on:pass:word\n");
        fs::write(selected.join("wpa-sec.founds.potfile"), &data).expect("write");
        let captures = dir.join("captures");
        let mut config = config_for_captures(&captures);
        let mut result = CaptureImport::new(captures.as_path(), true);
        result.add_paths(&[selected], &mut config).expect("import");
        let mut vault = Vault::new(&config);
        result.save_psks(&mut vault).expect("save psks");
        assert_eq!(result.keys, 2);
        let keys: Vec<String> =
            vault.ap_state("aa:bb:cc:dd:ee:ff").keys.iter().map(|key| key.value.clone()).collect();
        assert_eq!(keys, vec!["password".to_string()]);
        let state = vault.ap_state("aa:bb:cc:dd:ee:01");
        assert_eq!(state.ssid_bytes.as_deref(), Some(&b"wifit3-gbk-\xc4\xe3"[..]));
        assert!(vault.ap_state("aa:bb:cc:dd:ee:02").keys.is_empty());
        assert!(result.import.problems.contains(&(
            "old/wpa-sec.founds.potfile".to_string(),
            "2 wpa-sec lines skipped: ESSID or PSK contains ':'".to_string()
        )));
        cleanup(&dir);
    }

    #[test]
    fn a_hashcat_potfile_saves_each_psk_for_the_aps_whose_hashline_its_pmk_matches() {
        let dir = temp_dir("ci_hashcat");
        let selected = dir.join("old");
        fs::create_dir_all(&selected).expect("selected");
        let pmk_right = derive_pmk("rightpass", b"Test1");
        let pmk_word = derive_pmk("pass:word", b"Test2");
        let pmk_wrong = derive_pmk("wrongpass", b"Test1");
        let pmkid_line = |pmk: &[u8], mac_ap: &str, ssid: &[u8]| {
            format!(
                "WPA*01*{}*{}*112233445566*{}***\n",
                to_hex(&wifit3_protocol::wpa_psk::pmkid(pmk, &hex(mac_ap), &hex("112233445566"))),
                mac_ap,
                to_hex(ssid)
            )
        };
        fs::write(
            selected.join("a.hc22000"),
            format!(
                "{}{}",
                pmkid_line(&pmk_right, "aabbccddeeff", b"Test1"),
                pmkid_line(&pmk_word, "aabbccddee01", b"Test2")
            ),
        )
        .expect("write");
        fs::write(
            selected.join("hashcat.potfile"),
            format!(
                "{}*{}:rightpass\n{}*{}:$HEX[{}]\n{}*{}:wrongpass\nnot a potfile line\n",
                to_hex(&pmk_right),
                to_hex(b"Test1"),
                to_hex(&pmk_word),
                to_hex(b"Test2"),
                to_hex(b"pass:word"),
                to_hex(&pmk_wrong),
                to_hex(b"Test1")
            ),
        )
        .expect("write");
        let captures = dir.join("captures");
        let mut config = config_for_captures(&captures);
        let mut result = CaptureImport::new(captures.as_path(), true);
        result.add_paths(&[selected], &mut config).expect("import");
        let mut vault = Vault::new(&config);
        result.save_psks(&mut vault).expect("save psks");
        assert_eq!(result.keys, 2);
        let right_keys: Vec<String> =
            vault.ap_state("aa:bb:cc:dd:ee:ff").keys.iter().map(|key| key.value.clone()).collect();
        assert_eq!(right_keys, vec!["rightpass".to_string()]);
        let word_keys: Vec<String> =
            vault.ap_state("aa:bb:cc:dd:ee:01").keys.iter().map(|key| key.value.clone()).collect();
        assert_eq!(word_keys, vec!["pass:word".to_string()]);
        assert!(result.import.problems.contains(&(
            "old/hashcat.potfile".to_string(),
            "1 lines not hashcat 22000 or wpa-sec".to_string()
        )));
        assert!(result.import.problems.contains(&(
            "old/hashcat.potfile".to_string(),
            "1 hashcat lines match no hashline in the Vault".to_string()
        )));
        cleanup(&dir);
    }
}
