//! Per SSID+BSSID `.meta` JSON files in `captures/`.
//!
//! Mirrors `wifit3.persist.meta`: exact JSON formatting, filename suffix scan,
//! merge/remove field semantics and atomic temp+rename writes. The baseline keeps
//! process-global configuration and a module-global path cache; this port stores
//! the captures directory in an explicit [`MetaStore`] so tests and callers can
//! inject paths without global mutable state.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{Map, Value};
use wifit3_types::{bssid_to_colon, bssid_to_dashed};

use crate::{atomic_write, meta_path};

pub type MetaMap = Map<String, Value>;
pub const META_SUFFIX: &str = ".meta";
const META_SUFFIX_LEN: usize = "_aa-bb-cc-dd-ee-ff.meta".len();

/// Field updates passed to `update_meta` / `update_meta_file`.
///
/// `None` removes the key, matching the baseline keyword-argument convention.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MetaFields {
    entries: BTreeMap<String, Option<Value>>,
}

impl MetaFields {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.entries.insert(key.into(), Some(value.into()));
        self
    }

    pub fn remove(mut self, key: impl Into<String>) -> Self {
        self.entries.insert(key.into(), None);
        self
    }

    pub fn insert(&mut self, key: impl Into<String>, value: Option<Value>) {
        self.entries.insert(key.into(), value);
    }

    pub fn entries(&self) -> impl Iterator<Item = (&str, Option<&Value>)> {
        self.entries.iter().map(|(key, value)| (key.as_str(), value.as_ref()))
    }
}

#[derive(Debug, Default)]
struct MetaPaths {
    by_bssid: BTreeMap<String, BTreeSet<PathBuf>>,
    scanned_dir: Option<PathBuf>,
}

/// Captures-directory-scoped meta store with a per-directory scan cache and
/// serialized read-modify-write operations.
#[derive(Debug)]
pub struct MetaStore {
    captures_dir: PathBuf,
    cache: Mutex<MetaPaths>,
    write_lock: Mutex<()>,
}

impl MetaStore {
    pub fn new(captures_dir: impl Into<PathBuf>) -> Self {
        Self {
            captures_dir: captures_dir.into(),
            cache: Mutex::new(MetaPaths::default()),
            write_lock: Mutex::new(()),
        }
    }

    pub fn captures_dir(&self) -> &Path {
        &self.captures_dir
    }

    pub fn meta_path(&self, ssid: Option<&str>, bssid: &str) -> PathBuf {
        meta_path(&self.captures_dir, ssid, bssid)
    }

    /// Every SSID's `.meta` for this BSSID, sorted. The candidate set is a
    /// snapshot taken before existence filtering, matching the baseline.
    pub fn bssid_meta_paths(&self, bssid: &str) -> Vec<PathBuf> {
        let dashed = bssid_to_dashed(bssid);
        let candidates: Vec<PathBuf> = {
            let mut cache = lock_unpoisoned(&self.cache);
            self.ensure_scanned(&mut cache);
            cache.by_bssid.get(&dashed).map(|set| set.iter().cloned().collect()).unwrap_or_default()
        };
        candidates.into_iter().filter(|path| path.exists()).collect()
    }

    pub fn clear_meta_paths_cache(&self) {
        let mut cache = lock_unpoisoned(&self.cache);
        cache.scanned_dir = None;
    }

    pub fn read_meta(&self, path: &Path) -> MetaMap {
        let _guard = lock_unpoisoned(&self.write_lock);
        read_meta_unlocked(path)
    }

    pub fn read_bssid_metas(&self, bssid: &str) -> Vec<MetaMap> {
        self.bssid_meta_paths(bssid).into_iter().map(|path| self.read_meta(&path)).collect()
    }

    /// Merge `fields` into the AP's `.meta` (a `None` value removes that key).
    pub fn update_meta(
        &self,
        ssid: Option<&str>,
        bssid: &str,
        ssid_bytes: Option<&[u8]>,
        fields: MetaFields,
    ) -> io::Result<PathBuf> {
        let path = self.meta_path(ssid, bssid);
        let _guard = lock_unpoisoned(&self.write_lock);
        let mut data = read_meta_unlocked(&path);
        data.insert("bssid".to_string(), Value::String(bssid_to_colon(bssid)));
        if let Some(ssid) = ssid {
            if !ssid.is_empty() {
                data.insert("ssid".to_string(), Value::String(ssid.to_string()));
            }
        }
        if let Some(bytes) = ssid_bytes {
            if !bytes.is_empty() {
                data.insert("ssid_hex".to_string(), Value::String(hex_encode(bytes)));
            }
        }
        write_meta_unlocked(&path, data, fields)?;
        self.add_path(&path);
        Ok(path)
    }

    /// Merge `fields` into the `.meta` at `path` (a `None` value removes that key).
    pub fn update_meta_file(&self, path: &Path, fields: MetaFields) -> io::Result<()> {
        let _guard = lock_unpoisoned(&self.write_lock);
        let data = read_meta_unlocked(path);
        write_meta_unlocked(path, data, fields)?;
        self.add_path(path);
        Ok(())
    }

    fn add_path(&self, path: &Path) {
        let Some(dashed) =
            meta_bssid_from_name(path.file_name().and_then(|n| n.to_str()).unwrap_or(""))
        else {
            return;
        };
        if path.parent() != Some(self.captures_dir.as_path()) {
            return;
        }
        let mut cache = lock_unpoisoned(&self.cache);
        self.ensure_scanned(&mut cache);
        cache.by_bssid.entry(dashed).or_default().insert(path.to_path_buf());
    }

    fn ensure_scanned(&self, cache: &mut MetaPaths) {
        if cache.scanned_dir.as_deref() == Some(self.captures_dir.as_path()) {
            return;
        }
        let mut found: BTreeMap<String, BTreeSet<PathBuf>> = BTreeMap::new();
        if let Ok(entries) = fs::read_dir(&self.captures_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if let Some(dashed) = meta_bssid_from_name(&name) {
                    found.entry(dashed).or_default().insert(self.captures_dir.join(name.as_ref()));
                }
            }
        }
        cache.by_bssid = found;
        cache.scanned_dir = Some(self.captures_dir.clone());
    }
}

/// `_meta_bssid(name)` from the baseline: suffix check and 17-character slice.
pub fn meta_bssid_from_name(name: &str) -> Option<String> {
    let bytes = name.as_bytes();
    if bytes.len() < META_SUFFIX_LEN || !name.ends_with(META_SUFFIX) {
        return None;
    }
    let start = bytes.len() - META_SUFFIX_LEN;
    if bytes[start] != b'_' {
        return None;
    }
    let dashed = &bytes[start + 1..bytes.len() - META_SUFFIX.len()];
    std::str::from_utf8(dashed).ok().map(str::to_string)
}

/// Read a `.meta` JSON object; missing, unreadable, invalid or non-object files
/// return an empty map instead of failing.
pub fn read_meta_unlocked(path: &Path) -> MetaMap {
    let Ok(text) = fs::read_to_string(path) else {
        return MetaMap::new();
    };
    match serde_json::from_str::<Value>(&text) {
        Ok(Value::Object(map)) => map,
        _ => MetaMap::new(),
    }
}

/// Write a `.meta` file with baseline formatting and atomic replacement.
pub fn write_meta_unlocked(path: &Path, mut data: MetaMap, fields: MetaFields) -> io::Result<()> {
    for (key, value) in &fields.entries {
        match value {
            Some(value) => {
                data.insert(key.clone(), value.clone());
            }
            None => {
                data.remove(key);
            }
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let text = render_meta_json(&data);
    atomic_write(path, text.as_bytes())
}

/// Python `json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n"`.
pub fn render_meta_json(data: &MetaMap) -> String {
    let mut text = serde_json::to_string_pretty(data).unwrap_or_else(|_| "{}".to_string());
    text.push('\n');
    text
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wifit3-meta-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn meta_path_sorts_next_to_captures() {
        let dir = Path::new("captures");
        assert_eq!(
            meta_path(dir, Some("Café Net"), "AA:BB:CC:DD:EE:FF"),
            dir.join("Caf__Net_aa-bb-cc-dd-ee-ff.meta")
        );
        assert_eq!(
            meta_path(dir, None, "aa:bb:cc:dd:ee:ff").file_name().unwrap(),
            "hidden_aa-bb-cc-dd-ee-ff.meta"
        );
    }

    #[test]
    fn read_meta_empty_for_missing_invalid_or_non_object() {
        let dir = temp_dir("read");
        let store = MetaStore::new(&dir);
        let path = dir.join("x.meta");
        assert!(store.read_meta(&path).is_empty());
        fs::write(&path, "{not json").unwrap();
        assert!(store.read_meta(&path).is_empty());
        fs::write(&path, "[1, 2]").unwrap();
        assert!(store.read_meta(&path).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_meta_merges_keeps_unknown_and_none_removes() {
        let dir = temp_dir("merge");
        let store = MetaStore::new(&dir);
        let path = store
            .update_meta(
                Some("Café"),
                "AA-BB-CC-DD-EE-FF",
                None,
                MetaFields::new().set("nickname", "Home"),
            )
            .expect("write");
        assert_eq!(path, dir.join("Caf__aa-bb-cc-dd-ee-ff.meta"));
        let expected = "{\n  \"bssid\": \"aa:bb:cc:dd:ee:ff\",\n  \"nickname\": \"Home\",\n  \"ssid\": \"Café\"\n}\n";
        assert_eq!(fs::read_to_string(&path).unwrap(), expected);
        let mut data = store.read_meta(&path);
        data.insert("exhausted".to_string(), json!(["rockyou.txt"]));
        fs::write(&path, render_meta_json(&data)).unwrap();

        store
            .update_meta(Some("Café"), "aa:bb:cc:dd:ee:ff", None, MetaFields::new())
            .expect("update");
        let read = store.read_meta(&path);
        assert_eq!(read.get("nickname"), Some(&json!("Home")));
        assert_eq!(read.get("exhausted"), Some(&json!(["rockyou.txt"])));
        assert!(fs::read_to_string(&path).unwrap().contains("Café"));

        store
            .update_meta(
                Some("Café"),
                "aa:bb:cc:dd:ee:ff",
                None,
                MetaFields::new().remove("nickname"),
            )
            .expect("remove");
        assert!(!store.read_meta(&path).contains_key("nickname"));
        assert!(!dir.join("Caf__aa-bb-cc-dd-ee-ff.meta.tmp").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_meta_omits_hidden_ssid_and_writes_ssid_hex() {
        let dir = temp_dir("hidden");
        let store = MetaStore::new(&dir);
        let path =
            store.update_meta(None, "aa:bb:cc:dd:ee:ff", None, MetaFields::new()).expect("write");
        let data = store.read_meta(&path);
        assert_eq!(data.len(), 1);
        assert_eq!(data.get("bssid"), Some(&json!("aa:bb:cc:dd:ee:ff")));

        let path2 = store
            .update_meta(
                Some("Net"),
                "aa:bb:cc:dd:ee:ff",
                Some(&[0xff, 0x00, b'a']),
                MetaFields::new(),
            )
            .expect("write2");
        let text = fs::read_to_string(&path2).unwrap();
        assert!(text.contains("\"ssid_hex\": \"ff0061\""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bssid_meta_paths_scan_and_cache() {
        let dir = temp_dir("scan");
        let store = MetaStore::new(&dir);
        store.update_meta(Some("NetA"), "aa:bb:cc:dd:ee:ff", None, MetaFields::new()).unwrap();
        store.update_meta(Some("NetB"), "aa:bb:cc:dd:ee:ff", None, MetaFields::new()).unwrap();
        assert_eq!(store.bssid_meta_paths("AA:BB:CC:DD:EE:FF").len(), 2);
        // New file written outside this store is not seen until the cache is cleared.
        fs::write(dir.join("NetC_aa-bb-cc-dd-ee-ff.meta"), "{\"bssid\":\"aa:bb:cc:dd:ee:ff\"}")
            .unwrap();
        assert_eq!(store.bssid_meta_paths("aa:bb:cc:dd:ee:ff").len(), 2);
        store.clear_meta_paths_cache();
        assert_eq!(store.bssid_meta_paths("aa:bb:cc:dd:ee:ff").len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn suffix_parser_matches_baseline() {
        assert_eq!(
            meta_bssid_from_name("Net_aa-bb-cc-dd-ee-ff.meta").as_deref(),
            Some("aa-bb-cc-dd-ee-ff")
        );
        assert!(meta_bssid_from_name("Net_aa-bb-cc-dd-ee-ff.txt").is_none());
        // An empty SSID prefix still parses: the baseline only requires the
        // 23-character `_aa-bb-cc-dd-ee-ff.meta` suffix shape.
        assert_eq!(
            meta_bssid_from_name("_aa-bb-cc-dd-ee-ff.meta").as_deref(),
            Some("aa-bb-cc-dd-ee-ff")
        );
        assert!(meta_bssid_from_name("Net_aa-bb-cc-dd-ee-ff.meta.bak").is_none());
    }

    #[test]
    fn concurrent_reads_and_writes_do_not_fail() {
        use std::sync::Arc;
        let dir = temp_dir("threads");
        let store = Arc::new(MetaStore::new(&dir));
        let mut handles = Vec::new();
        for index in 0..3 {
            let store = Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                for value in 0..25 {
                    let fields = MetaFields::new().set(format!("thread{index}"), value);
                    let path = store
                        .update_meta(Some("HomeNet"), "aa:bb:cc:dd:ee:ff", None, fields)
                        .expect("write");
                    let _ = store.read_meta(&path);
                }
            }));
        }
        for handle in handles {
            handle.join().expect("join");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
