//! Which wordlists ran to the end against which captures, kept in the AP's `.meta`
//! file, mirrored from `wifit3.persist.exhaustion`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use wifit3_crypto::hc22000_format::{hashline_id, read_hc22000};
use wifit3_crypto::passwords::{SSID_VARIANTS_VERSION, expand_wordlists};

use crate::config::Config;
use crate::meta::{MetaFields, MetaMap, MetaStore};
use crate::sae_capture::{SaeCapture, sae_capture_id};

/// Exhaustion identity of the generated SSID-variant wordlist.
pub fn ssid_variants_identity() -> String {
    format!("ssid-variants:v{SSID_VARIANTS_VERSION}")
}

/// Display name of the generated SSID-variant wordlist.
pub const SSID_VARIANTS_NAME: &str = "SSID variants";
/// A Commit with no PWE to recover, not a wordlist.
pub const STATE_SEARCH_IDENTITY: &str = "sae_state_search:v1";
/// Display name of the PRNG state search.
pub const STATE_SEARCH_NAME: &str = "PRNG state search";
/// `.meta` key holding exhaustion records.
pub const EXHAUSTED_KEY: &str = "exhausted";
/// `.meta` key holding recorded wordlist names.
pub const WORDLISTS_KEY: &str = "wordlists";

/// Per-identity hashline→epoch exhaustion records.
type ExhaustedRecords = BTreeMap<String, BTreeMap<String, i64>>;
/// Per-identity recorded wordlist names.
type WordlistNames = BTreeMap<String, Vec<String>>;

/// One wordlist identity that ran out on some of a capture's hashlines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exhaustion {
    pub identity: String,
    pub wordlist_names: Vec<String>,
    pub exhausted_hashlines: usize,
    pub hashlines: usize,
    pub latest: i64,
}

/// A wordlist that ran out on one hashline or Commit id.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExhaustedWordlist {
    pub identity: String,
    pub names: Vec<String>,
}

/// Size and mtime in nanoseconds, so a moved or renamed wordlist keeps its identity.
pub fn wordlist_identity(path: &Path) -> io::Result<String> {
    let metadata = fs::metadata(path)?;
    let size = metadata.len();
    let modified = metadata.modified()?;
    let nanos = match modified.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos(),
        Err(_) => {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "mtime before UNIX epoch"));
        }
    };
    Ok(format!("{size}:{nanos}"))
}

/// `hashline_id` of each hashline in the capture file, deduped in first-seen order.
pub fn capture_hashline_ids(path: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (raw, _) in read_hc22000(path) {
        let id = hashline_id(&raw);
        if !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

fn parse_exhausted(meta: &MetaMap) -> ExhaustedRecords {
    let mut out = BTreeMap::new();
    let Some(Value::Object(stored)) = meta.get(EXHAUSTED_KEY) else {
        return out;
    };
    for (identity, recorded) in stored {
        let Value::Object(recorded) = recorded else { continue };
        let mut clean = BTreeMap::new();
        for (hashline, epoch) in recorded {
            if let Some(epoch) = epoch.as_i64() {
                clean.insert(hashline.clone(), epoch);
            }
        }
        out.insert(identity.clone(), clean);
    }
    out
}

fn parse_wordlist_names(meta: &MetaMap) -> WordlistNames {
    let mut out = BTreeMap::new();
    let Some(Value::Object(stored)) = meta.get(WORDLISTS_KEY) else {
        return out;
    };
    for (identity, names) in stored {
        let Value::Array(names) = names else { continue };
        out.insert(
            identity.clone(),
            names.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        );
    }
    out
}

fn exhausted_to_value(exhausted: &ExhaustedRecords) -> Value {
    let mut outer = Map::new();
    for (identity, recorded) in exhausted {
        let mut inner = Map::new();
        for (hashline, epoch) in recorded {
            inner.insert(hashline.clone(), Value::Number((*epoch).into()));
        }
        outer.insert(identity.clone(), Value::Object(inner));
    }
    Value::Object(outer)
}

fn names_to_value(names: &WordlistNames) -> Value {
    let mut outer = Map::new();
    for (identity, list) in names {
        outer.insert(
            identity.clone(),
            Value::Array(list.iter().map(|name| Value::String(name.clone())).collect()),
        );
    }
    Value::Object(outer)
}

fn now_epoch() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Note in the AP's `.meta` that `identity` (named `wordlist_name`) ran out on these
/// captures, now.
pub fn record_exhausted(
    captures_dir: &Path,
    ssid: Option<&str>,
    bssid: &str,
    identity: &str,
    wordlist_name: &str,
    capture_ids: &[String],
) -> io::Result<()> {
    if capture_ids.is_empty() {
        return Ok(());
    }
    let store = MetaStore::new(captures_dir);
    let path = store.meta_path(ssid, bssid);
    let meta = store.read_meta(&path);
    let mut exhausted = parse_exhausted(&meta);
    let recorded = exhausted.entry(identity.to_string()).or_default();
    let now = now_epoch();
    for capture_id in capture_ids {
        let entry = recorded.entry(capture_id.clone()).or_insert(0);
        *entry = (*entry).max(now);
    }
    let mut names = parse_wordlist_names(&meta);
    if !wordlist_name.is_empty() {
        let list = names.entry(identity.to_string()).or_default();
        if !list.iter().any(|name| name == wordlist_name) {
            list.push(wordlist_name.to_string());
        }
    }
    let saved_ssid = meta.get("ssid").and_then(Value::as_str);
    let fields = MetaFields::new()
        .set(EXHAUSTED_KEY, exhausted_to_value(&exhausted))
        .set(WORDLISTS_KEY, names_to_value(&names));
    store.update_meta(saved_ssid.or(ssid), bssid, None, fields)?;
    Ok(())
}

/// Names for records from before names were stored: the configured wordlists on disk
/// now, plus the generated SSID-variant wordlist.
pub fn configured_wordlist_names(config: &Config) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    names.insert(ssid_variants_identity(), SSID_VARIANTS_NAME.to_string());
    let mut configured: Vec<String> = Vec::new();
    configured.extend(config.hashcat.wordlists.iter().cloned());
    configured.extend(config.cpu_crack.wordlists.iter().cloned());
    for wordlist in expand_wordlists(&configured) {
        if let Ok(identity) = wordlist_identity(&wordlist) {
            if let Some(name) = wordlist.file_name().and_then(|n| n.to_str()) {
                names.entry(identity).or_insert_with(|| name.to_string());
            }
        }
    }
    names
}

fn merged_records(metas: &[MetaMap]) -> (ExhaustedRecords, WordlistNames) {
    let mut exhausted: ExhaustedRecords = BTreeMap::new();
    let mut names: WordlistNames = BTreeMap::new();
    for meta in metas {
        for (identity, recorded) in parse_exhausted(meta) {
            let merged = exhausted.entry(identity).or_default();
            for (hashline, epoch) in recorded {
                let entry = merged.entry(hashline).or_insert(0);
                *entry = (*entry).max(epoch);
            }
        }
        for (identity, stored) in parse_wordlist_names(meta) {
            let list = names.entry(identity).or_default();
            for name in stored {
                if !list.contains(&name) {
                    list.push(name);
                }
            }
        }
    }
    (exhausted, names)
}

fn names_for(identities: &[String], names: &WordlistNames, config: &Config) -> WordlistNames {
    let unnamed: Vec<String> = identities
        .iter()
        .filter(|identity| names.get(*identity).is_none_or(Vec::is_empty))
        .cloned()
        .collect();
    let configured =
        if unnamed.is_empty() { BTreeMap::new() } else { configured_wordlist_names(config) };
    let mut resolved = BTreeMap::new();
    for identity in identities {
        resolved.insert(identity.clone(), names.get(identity).cloned().unwrap_or_default());
    }
    for identity in unnamed {
        if let Some(name) = configured.get(&identity) {
            resolved.insert(identity, vec![name.clone()]);
        }
    }
    resolved
}

fn dedup(ids: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for id in ids {
        if !out.contains(id) {
            out.push(id.clone());
        }
    }
    out
}

/// Per wordlist identity that ran out on any of these hashlines or Commits, from the
/// AP's `.meta` files (every SSID's, see [`MetaStore::read_bssid_metas`]).
pub fn read_exhaustion(
    config: &Config,
    metas: &[MetaMap],
    capture_ids: &[String],
) -> BTreeMap<String, Exhaustion> {
    let (exhausted, names) = merged_records(metas);
    let wanted = dedup(capture_ids);
    let mut epochs_by_identity: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    for (identity, recorded) in &exhausted {
        let epochs: Vec<i64> =
            wanted.iter().filter_map(|capture_id| recorded.get(capture_id).copied()).collect();
        if !epochs.is_empty() {
            epochs_by_identity.insert(identity.clone(), epochs);
        }
    }
    let identities: Vec<String> = epochs_by_identity.keys().cloned().collect();
    let resolved = names_for(&identities, &names, config);
    let mut out = BTreeMap::new();
    for (identity, epochs) in epochs_by_identity {
        let latest = epochs.iter().copied().max().unwrap_or(0);
        let wordlist_names = resolved.get(&identity).cloned().unwrap_or_default();
        out.insert(
            identity.clone(),
            Exhaustion {
                identity,
                wordlist_names,
                exhausted_hashlines: epochs.len(),
                hashlines: wanted.len(),
                latest,
            },
        );
    }
    out
}

/// Per hashline or Commit id, the wordlists that ran out on it; ids with none are left
/// out. The PRNG state search is not a wordlist.
pub fn read_exhausted_wordlists(
    config: &Config,
    metas: &[MetaMap],
    capture_ids: &[String],
) -> BTreeMap<String, Vec<ExhaustedWordlist>> {
    let (exhausted, names) = merged_records(metas);
    let mut identities_by_capture: BTreeMap<String, BTreeMap<String, ()>> = BTreeMap::new();
    for (identity, recorded) in &exhausted {
        if identity == STATE_SEARCH_IDENTITY {
            continue;
        }
        for capture_id in capture_ids {
            if recorded.contains_key(capture_id) {
                identities_by_capture
                    .entry(capture_id.clone())
                    .or_default()
                    .insert(identity.clone(), ());
            }
        }
    }
    let identities = dedup(
        &identities_by_capture.values().flat_map(|set| set.keys().cloned()).collect::<Vec<_>>(),
    );
    let resolved = names_for(&identities, &names, config);
    let mut out = BTreeMap::new();
    for (capture_id, set) in identities_by_capture {
        let wordlists = set
            .keys()
            .map(|identity| ExhaustedWordlist {
                identity: identity.clone(),
                names: resolved.get(identity).cloned().unwrap_or_default(),
            })
            .collect();
        out.insert(capture_id, wordlists);
    }
    out
}

/// True when no PWE could be recovered from this Commit: its AP is not vulnerable.
pub fn state_search_failed(captures_dir: &Path, capture: &SaeCapture) -> io::Result<bool> {
    let store = MetaStore::new(captures_dir);
    let metas = store.read_bssid_metas(&capture.bssid);
    let (exhausted, _) = merged_records(&metas);
    Ok(exhausted
        .get(STATE_SEARCH_IDENTITY)
        .is_some_and(|recorded| recorded.contains_key(&sae_capture_id(capture))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta_path;

    const BSSID: &str = "02:00:00:00:00:01";
    const LINE_A: &str =
        "WPA*01*aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa*020000000001*020000000002*486f6d65***";
    const LINE_B: &str =
        "WPA*01*bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb*020000000001*020000000003*486f6d65***";

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wifit3-exh-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        dir
    }

    fn capture_file(dir: &Path, lines: &[&str]) -> std::path::PathBuf {
        let path = dir.join("Home_Net_02-00-00-00-00-01.hc22000");
        fs::write(&path, lines.iter().map(|line| format!("{line}\n")).collect::<String>())
            .expect("write");
        path
    }

    fn exh_map(entries: &[(&str, &[(&str, i64)])]) -> Value {
        let mut outer = Map::new();
        for (identity, recorded) in entries {
            let mut inner = Map::new();
            for (hashline, epoch) in *recorded {
                inner.insert(hashline.to_string(), Value::Number((*epoch).into()));
            }
            outer.insert(identity.to_string(), Value::Object(inner));
        }
        Value::Object(outer)
    }

    #[test]
    fn wordlist_identity_is_size_and_mtime_ns() {
        let dir = temp_dir("identity");
        let wordlist = dir.join("words.txt");
        fs::write(&wordlist, b"password\n").expect("write");
        let identity = wordlist_identity(&wordlist).expect("identity");
        let (size, nanos) = identity.split_once(':').expect("size:nanos");
        assert_eq!(size, "9");
        assert!(nanos.parse::<u128>().is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hashline_id_dedupes_and_ignores_case() {
        assert_eq!(hashline_id(&format!("  {} \n", LINE_A.to_uppercase())), hashline_id(LINE_A));
        assert_eq!(hashline_id(LINE_A).len(), 16);
        assert_ne!(hashline_id(LINE_A), hashline_id(LINE_B));
        let dir = temp_dir("ids");
        let path = capture_file(&dir, &[LINE_A, "not a hashline", &LINE_A.to_lowercase(), LINE_B]);
        assert_eq!(capture_hashline_ids(&path), vec![hashline_id(LINE_A), hashline_id(LINE_B)]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exhaustion_counts_and_keeps_latest() {
        let dir = temp_dir("counts");
        let path = capture_file(&dir, &[LINE_A, LINE_B]);
        let store = MetaStore::new(&dir);
        let a = hashline_id(LINE_A);
        let b = hashline_id(LINE_B);
        let future = now_epoch() + 1_000_000;
        store
            .update_meta(
                Some("Home Net"),
                BSSID,
                None,
                MetaFields::new().set("nickname", "den").set(
                    EXHAUSTED_KEY,
                    exh_map(&[("9:100", &[(a.as_str(), 1000), (b.as_str(), future)])]),
                ),
            )
            .expect("seed");
        record_exhausted(&dir, Some("Home_Net"), BSSID, "9:100", "a.txt", &[a.clone(), b.clone()])
            .expect("record");

        let capture_ids = capture_hashline_ids(&path);
        let found =
            read_exhaustion(&Config::default(), &store.read_bssid_metas(BSSID), &capture_ids);
        let exhaustion = found.get("9:100").expect("9:100");
        assert_eq!(exhaustion.wordlist_names, vec!["a.txt"]);
        assert_eq!(exhaustion.exhausted_hashlines, 2);
        assert_eq!(exhaustion.hashlines, 2);
        assert!(exhaustion.latest >= future);

        let meta = store.read_meta(&meta_path(&dir, Some("Home_Net"), BSSID));
        assert_eq!(meta.get("ssid").and_then(Value::as_str), Some("Home Net"));
        assert_eq!(meta.get("nickname").and_then(Value::as_str), Some("den"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merges_every_ssid_and_resolves_configured_names() {
        let dir = temp_dir("merge");
        let store = MetaStore::new(&dir);
        let a = hashline_id(LINE_A);
        let b = hashline_id(LINE_B);
        record_exhausted(&dir, Some("Old"), BSSID, "9:100", "a.txt", std::slice::from_ref(&a))
            .expect("old");
        record_exhausted(&dir, Some("New"), BSSID, "9:100", "a-copy.txt", std::slice::from_ref(&b))
            .expect("new");
        let found = read_exhaustion(
            &Config::default(),
            &store.read_bssid_metas(BSSID),
            &[a.clone(), b.clone()],
        );
        let exhaustion = found.get("9:100").expect("9:100");
        assert_eq!(exhaustion.exhausted_hashlines, 2);
        assert!(exhaustion.wordlist_names.contains(&"a.txt".to_string()));
        assert!(exhaustion.wordlist_names.contains(&"a-copy.txt".to_string()));
        assert!(
            read_exhaustion(
                &Config::default(),
                &store.read_bssid_metas(BSSID),
                &[hashline_id("WPA*other")]
            )
            .is_empty()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_exhausted_wordlists_excludes_state_search() {
        let dir = temp_dir("percap");
        let store = MetaStore::new(&dir);
        let a = hashline_id(LINE_A);
        let b = hashline_id(LINE_B);
        record_exhausted(&dir, Some("Old"), BSSID, "9:100", "a.txt", &[a.clone(), b.clone()])
            .expect("old");
        record_exhausted(
            &dir,
            Some("New"),
            BSSID,
            STATE_SEARCH_IDENTITY,
            STATE_SEARCH_NAME,
            std::slice::from_ref(&a),
        )
        .expect("ss");
        let found = read_exhausted_wordlists(
            &Config::default(),
            &store.read_bssid_metas(BSSID),
            &[a.clone(), b.clone(), hashline_id("WPA*other")],
        );
        assert_eq!(found.get(&a).map(Vec::len), Some(1));
        assert_eq!(found.get(&b).map(Vec::len), Some(1));
        assert!(!found.contains_key(&hashline_id("WPA*other")));
        let _ = fs::remove_dir_all(&dir);
    }
}
