//! Import of hashcat mode 22000 hashlines into the captures directory
//! (baseline `persist/hc22000.py`).
//!
//! The baseline relies on the process-global `Config.captures_dir`; this port
//! owns the captures directory explicitly on [`Hc22000Import`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use wifit3_crypto::hc22000_format::{
    Hc22000Line, hashline_id, hex_to_bytes, parse_hc22000, read_hc22000,
};
use wifit3_types::text::ssid_text;

use crate::ap_state::record_hashline_dates;
use crate::meta::{MetaFields, MetaStore};
use crate::save::HcFiles;

type SavedAnonces = BTreeMap<String, bool>;
type SavedPmkids = BTreeSet<String>;
/// `(ESSID hex, BSSID)` -> new `(hashline, file_date)` pairs, in insertion order.
type NewHashlines = Vec<((String, String), Vec<(String, i64)>)>;

/// Hashlines added to the captures directory, and one `(filename, problem)`
/// per line skipped.
#[derive(Debug, Clone)]
pub struct Hc22000Import {
    pub captures_dir: PathBuf,
    pub handshakes: usize,
    pub pmkids: usize,
    pub duplicates: usize,
    pub bssids: BTreeSet<String>,
    pub problems: Vec<(String, String)>,
    pub new_hashlines_by_ap: NewHashlines,
    /// Per aggregate path: (ANonces and whether authorized, PMKIDs).
    pub saved_by_path: BTreeMap<PathBuf, (SavedAnonces, SavedPmkids)>,
    /// The captures dir, listed once, by dashed BSSID.
    pub paths_by_bssid: Option<BTreeMap<String, Vec<PathBuf>>>,
}

impl Hc22000Import {
    pub fn new(captures_dir: impl Into<PathBuf>) -> Self {
        Self {
            captures_dir: captures_dir.into(),
            handshakes: 0,
            pmkids: 0,
            duplicates: 0,
            bssids: BTreeSet::new(),
            problems: Vec::new(),
            new_hashlines_by_ap: Vec::new(),
            saved_by_path: BTreeMap::new(),
            paths_by_bssid: None,
        }
    }

    /// Add each line, dated `file_date`; anything after a tab
    /// (`--add-timestamp`) is dropped.
    pub fn add_file(&mut self, filename: &str, text: &str, file_date: i64) {
        for (index, raw) in text.lines().enumerate() {
            let number = index + 1;
            let stripped = raw.trim();
            let hashline = stripped.split('\t').next().unwrap_or("");
            if hashline.is_empty() {
                continue;
            }
            let Some(entry) = parse_hc22000(hashline) else {
                self.problems.push((format!("{filename}:{number}"), "not a hashline".to_string()));
                continue;
            };
            if entry.essid.is_empty() {
                self.problems.push((format!("{filename}:{number}"), "no SSID".to_string()));
                continue;
            }
            self.add_hashline(hashline, &entry, file_date);
        }
    }

    /// The captures directory's files of the BSSID ending in `suffix`, as listed
    /// at the first call.
    pub fn saved_paths(&mut self, bssid: &str, suffix: &str) -> Vec<PathBuf> {
        if self.paths_by_bssid.is_none() {
            let mut by_bssid: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
            if let Ok(entries) = fs::read_dir(&self.captures_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    let matches = dashed_bssid_matches(&name);
                    if let Some(last) = matches.last() {
                        by_bssid.entry(last.clone()).or_default().push(path);
                    }
                }
            }
            self.paths_by_bssid = Some(by_bssid);
        }
        let dashed = wifit3_types::bssid_to_dashed(bssid);
        self.paths_by_bssid
            .as_ref()
            .and_then(|map| map.get(&dashed))
            .map(|paths| {
                paths
                    .iter()
                    .filter(|path| {
                        path.file_name()
                            .map(|name| name.to_string_lossy().to_ascii_lowercase())
                            .is_some_and(|name| name.ends_with(suffix))
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Queue the hashline for its SSID's `.hc22000` unless that file, the AP's
    /// split files or this import already has its PMKID, or its ANonce at least
    /// as strong (an M1+M2 doesn't count against an M2+M3).
    pub fn add_hashline(&mut self, hashline: &str, entry: &Hc22000Line, date: i64) {
        let ssid = entry.ssid();
        let bssid = entry.bssid();
        let agg_path = HcFiles::new(&self.captures_dir, Some(&ssid), &bssid).agg_path;
        if !self.saved_by_path.contains_key(&agg_path) {
            let mut saved_anonces: SavedAnonces = BTreeMap::new();
            let mut saved_pmkids: SavedPmkids = BTreeSet::new();
            let mut paths: Vec<PathBuf> = Vec::new();
            if agg_path.exists() {
                paths.push(agg_path.clone());
            }
            paths.extend(self.saved_paths(&bssid, "_handshake.hc22000"));
            paths.extend(self.saved_paths(&bssid, "_pmkid.hc22000"));
            for path in paths {
                for (_, line) in read_hc22000(&path) {
                    if line.is_pmkid() {
                        saved_pmkids.insert(line.pmkid_or_mic);
                    } else if !line.anonce.is_empty() {
                        let authorized = saved_anonces.get(&line.anonce).copied().unwrap_or(false)
                            || line.authorized();
                        saved_anonces.insert(line.anonce, authorized);
                    }
                }
            }
            self.saved_by_path.insert(agg_path.clone(), (saved_anonces, saved_pmkids));
        }
        let Some((anonces, pmkids)) = self.saved_by_path.get_mut(&agg_path) else {
            return;
        };
        if entry.is_pmkid() {
            if pmkids.contains(&entry.pmkid_or_mic) {
                self.duplicates += 1;
                return;
            }
            pmkids.insert(entry.pmkid_or_mic.clone());
            self.pmkids += 1;
        } else {
            let saved_authorized = anonces.get(&entry.anonce).copied().unwrap_or(false);
            if anonces.contains_key(&entry.anonce) && (saved_authorized || !entry.authorized()) {
                self.duplicates += 1;
                return;
            }
            let authorized = saved_authorized || entry.authorized();
            anonces.insert(entry.anonce.clone(), authorized);
            self.handshakes += 1;
        }
        self.bssids.insert(bssid.clone());
        let key = (entry.essid.clone(), bssid);
        let index = match self.new_hashlines_by_ap.iter().position(|(ap, _)| *ap == key) {
            Some(index) => index,
            None => {
                self.new_hashlines_by_ap.push((key, Vec::new()));
                self.new_hashlines_by_ap.len() - 1
            }
        };
        self.new_hashlines_by_ap[index].1.push((hashline.to_string(), date));
    }

    /// Append each AP's new hashlines to its `.hc22000`, and record their dates
    /// and its SSID bytes in its `.meta`.
    pub fn write_files(&mut self) -> std::io::Result<()> {
        fs::create_dir_all(&self.captures_dir)?;
        let store = MetaStore::new(&self.captures_dir);
        for ((essid, bssid), new_hashlines) in &self.new_hashlines_by_ap {
            let ssid_bytes = hex_to_bytes(essid).unwrap_or_default();
            let ssid = ssid_text(&ssid_bytes);
            let agg_path = HcFiles::new(&self.captures_dir, Some(&ssid), bssid).agg_path;
            let body: String =
                new_hashlines.iter().map(|(hashline, _)| format!("{hashline}\n")).collect();
            let mut file = fs::OpenOptions::new().create(true).append(true).open(&agg_path)?;
            file.write_all(body.as_bytes())?;
            store.update_meta(Some(&ssid), bssid, Some(&ssid_bytes), MetaFields::new())?;
            let mut dates: BTreeMap<String, Vec<i64>> = BTreeMap::new();
            for (hashline, date) in new_hashlines {
                dates.insert(hashline_id(hashline), vec![*date]);
            }
            let captures_dir: &Path = &self.captures_dir;
            record_hashline_dates(captures_dir, Some(&ssid), bssid, &dates)?;
        }
        Ok(())
    }
}

fn is_hex_at(bytes: &[u8], index: usize) -> bool {
    bytes.get(index).is_some_and(|byte| byte.is_ascii_hexdigit())
}

fn dashed_bssid_matches(name: &str) -> Vec<String> {
    let bytes = name.as_bytes();
    let mut found = Vec::new();
    let mut index = 0;
    while index + 17 <= bytes.len() {
        let mut matches = is_hex_at(bytes, index) && is_hex_at(bytes, index + 1);
        if matches {
            for group in 1..6 {
                let dash = index + group * 3 - 1;
                if bytes[dash] != b'-' || !is_hex_at(bytes, dash + 1) || !is_hex_at(bytes, dash + 2)
                {
                    matches = false;
                    break;
                }
            }
        }
        if matches {
            found.push(name[index..index + 17].to_string());
            index += 17;
        } else {
            index += 1;
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const BSSID: &str = "aa:bb:cc:dd:ee:ff";
    const FILE_DATE: i64 = 1_700_000_000;

    fn handshake_with(mic: &str, message_pair: &str) -> String {
        format!(
            "WPA*02*{mic}*aabbccddeeff*112233445566*5465737431*{}**{message_pair}",
            "11".repeat(32)
        )
    }

    fn handshake() -> String {
        handshake_with(&"01".repeat(16), "02")
    }

    fn pmkid() -> String {
        format!("WPA*01*{}*aabbccddeeff*112233445566*5465737431***", "33".repeat(16))
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wifit3-hc22000-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn imported(dir: &Path, text: &str) -> Hc22000Import {
        let mut result = Hc22000Import::new(dir);
        result.add_file("old.hc22000", text, FILE_DATE);
        result.write_files().expect("write files");
        result
    }

    fn aggregate_lines(dir: &Path) -> Vec<String> {
        fs::read_to_string(dir.join("Test1_aa-bb-cc-dd-ee-ff.hc22000"))
            .expect("aggregate file")
            .lines()
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn import_writes_hashlines_to_the_aps_file_and_dates_them_in_its_meta() {
        let dir = temp_dir("writes");
        let handshake = handshake();
        let pmkid = pmkid();
        let result = imported(&dir, &format!("{handshake}\n{pmkid}\n"));
        assert_eq!((result.handshakes, result.pmkids, result.duplicates), (1, 1, 0));
        assert_eq!(result.bssids, BTreeSet::from([BSSID.to_string()]));
        assert_eq!(aggregate_lines(&dir), vec![handshake.clone(), pmkid.clone()]);
        let store = MetaStore::new(&dir);
        let meta = store.read_meta(&store.meta_path(Some("Test1"), BSSID));
        assert_eq!(meta.get("ssid_hex").and_then(Value::as_str), Some("5465737431"));
        let captured = |line: &str| -> Value {
            meta.get("hashlines")
                .and_then(|stored| stored.get(hashline_id(line)))
                .and_then(|record| record.get("captured"))
                .cloned()
                .unwrap_or(Value::Null)
        };
        assert_eq!(captured(&handshake), json!([FILE_DATE]));
        assert_eq!(captured(&pmkid), json!([FILE_DATE]));
    }

    #[test]
    fn reimport_counts_duplicates_and_writes_nothing() {
        let dir = temp_dir("reimport");
        let handshake = handshake();
        let pmkid = pmkid();
        let text = format!("{handshake}\n{pmkid}\n");
        imported(&dir, &text);
        let result = imported(&dir, &text);
        assert_eq!((result.handshakes, result.pmkids, result.duplicates), (0, 0, 2));
        assert!(result.bssids.is_empty());
        assert_eq!(aggregate_lines(&dir).len(), 2);
    }

    #[test]
    fn add_timestamp_fields_are_dropped() {
        let dir = temp_dir("timestamp");
        let pmkid = pmkid();
        imported(&dir, &format!("{pmkid}\t22.11.2026 19:57:57\n"));
        assert_eq!(aggregate_lines(&dir), vec![pmkid]);
    }

    #[test]
    fn bad_lines_and_lines_without_essid_are_problems_and_blank_lines_are_skipped() {
        let dir = temp_dir("problems");
        let pmkid = pmkid();
        let no_essid = format!("WPA*01*{}*aabbccddeeff*112233445566****", "33".repeat(16));
        let result = imported(&dir, &format!("{pmkid}\n\nnot a hashline\n{no_essid}\n"));
        assert_eq!(result.pmkids, 1);
        assert_eq!(
            result.problems,
            vec![
                ("old.hc22000:3".to_string(), "not a hashline".to_string()),
                ("old.hc22000:4".to_string(), "no SSID".to_string()),
            ]
        );
    }

    #[test]
    fn a_hashline_in_one_of_the_aps_legacy_split_files_is_a_duplicate() {
        let dir = temp_dir("split");
        let pmkid = pmkid();
        fs::write(
            dir.join("Test1_aa-bb-cc-dd-ee-ff_1700000000_pmkid.hc22000"),
            format!("{pmkid}\n"),
        )
        .expect("write split file");
        let result = imported(&dir, &format!("{pmkid}\n"));
        assert_eq!((result.pmkids, result.duplicates), (0, 1));
    }

    #[test]
    fn a_saved_authorized_handshake_duplicates_a_challenge_with_the_same_anonce() {
        let dir = temp_dir("authorized-blocks");
        let saved = handshake();
        fs::write(dir.join("Test1_aa-bb-cc-dd-ee-ff.hc22000"), format!("{saved}\n"))
            .expect("seed aggregate");
        let challenge = handshake_with(&"ff".repeat(16), "80");
        let result = imported(&dir, &format!("{challenge}\n"));
        assert_eq!((result.handshakes, result.duplicates), (0, 1));
    }

    #[test]
    fn a_saved_challenge_does_not_duplicate_an_authorized_handshake_with_the_same_anonce() {
        let dir = temp_dir("challenge-allows");
        let saved = handshake_with(&"ff".repeat(16), "80");
        fs::write(dir.join("Test1_aa-bb-cc-dd-ee-ff.hc22000"), format!("{saved}\n"))
            .expect("seed aggregate");
        let authorized = handshake();
        let result = imported(&dir, &format!("{authorized}\n"));
        assert_eq!((result.handshakes, result.duplicates), (1, 0));
        assert_eq!(aggregate_lines(&dir), vec![saved, authorized]);
    }

    #[test]
    fn saved_paths_scans_filenames_by_their_last_dashed_bssid_once() {
        let dir = temp_dir("scan");
        let pmkid = pmkid();
        let path = dir.join("00-11-22-33-44-55_AA-BB-CC-DD-EE-FF_7_PMKID.HC22000");
        fs::write(&path, format!("{pmkid}\n")).expect("write scan file");
        let mut import = Hc22000Import::new(&dir);
        let found = import.saved_paths(BSSID, "_pmkid.hc22000");
        assert_eq!(found, vec![path]);
        assert!(import.paths_by_bssid.is_some());
    }
}
