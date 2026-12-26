//! Persistence path and filename compatibility helpers.
//!
//! Mirrors the pure parts of `wifit3.persist.common`, `persist.save` and
//! `persist.config`: capture filename grammar, WPS resume-state names, the config
//! file location and atomic temp-file-plus-rename writes. Full config/TOML and
//! vault persistence land in Phase 7; the on-disk names and grammar are frozen here
//! so old Python-generated data keeps resolving.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use wifit3_types::{bssid_to_dashed, safe_ssid};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

pub const APP_DIR_NAME: &str = "wifit3";
pub const CONFIG_FILE_NAME: &str = "config.toml";
pub const JOBS_FILE_NAME: &str = "jobs.json";
pub const META_EXTENSION: &str = "meta";
pub const TEMP_SUFFIX: &str = ".tmp";

/// Capture kinds accepted by `LEGACY_CAPTURE_RE` in the baseline.
pub const CAPTURE_KINDS: &[&str] = &[
    "handshake",
    "pmkid",
    "wep_key",
    "wps_pin",
    "wps_pbc",
    "wpa_psk",
    "sae",
];

/// Extensions accepted after a capture kind.
pub const CAPTURE_EXTENSIONS: &[&str] = &["pcap", "hc22000", "txt", "json"];

/// Extensions accepted by capture import (`persist.capture_import`).
pub const IMPORT_EXTENSIONS: &[&str] = &[
    "hc22000", "pcap", "cap", "pcapng", "txt", "meta", "potfile",
];

/// Resolve `user_config_dir("wifit3", appauthor=False) / "config.toml"` on
/// Linux/Termux: `$XDG_CONFIG_HOME/wifit3/config.toml` when the variable holds an
/// absolute path, otherwise `$HOME/.config/wifit3/config.toml`.
pub fn config_file_path_from(
    xdg_config_home: Option<&str>,
    home: Option<&str>,
) -> Option<PathBuf> {
    let base = match xdg_config_home {
        Some(xdg) if !xdg.is_empty() && Path::new(xdg).is_absolute() => PathBuf::from(xdg),
        _ => PathBuf::from(home?).join(".config"),
    };
    Some(base.join(APP_DIR_NAME).join(CONFIG_FILE_NAME))
}

/// Config path for the current process environment.
pub fn config_file_path() -> Option<PathBuf> {
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    config_file_path_from(xdg.as_deref(), home.as_deref())
}

/// The WPS PIN campaign's resume file in `captures/`.
pub fn wps_run_state_name(bssid: &str) -> String {
    format!("wps_{}.run", bssid_to_dashed(bssid))
}

/// Filename stem shared by every capture artifact of an SSID/BSSID pair.
pub fn capture_stem(ssid: Option<&str>, bssid: &str) -> String {
    format!("{}_{}", safe_ssid(ssid), bssid_to_dashed(bssid))
}

/// Build `captures_dir/<safe_ssid>_<bssid-dashed>_<epoch><suffix>`.
pub fn capture_path(
    captures_dir: &Path,
    ssid: Option<&str>,
    bssid: &str,
    suffix: &str,
    epoch: i64,
) -> PathBuf {
    captures_dir.join(format!("{}_{epoch}{suffix}", capture_stem(ssid, bssid)))
}

/// Like [`capture_path`], bumping `epoch` to the smallest free value (mirrors
/// `persist.save.fresh_path`).
pub fn fresh_capture_path(
    captures_dir: &Path,
    ssid: Option<&str>,
    bssid: &str,
    suffix: &str,
    mut epoch: i64,
) -> PathBuf {
    loop {
        let candidate = capture_path(captures_dir, ssid, bssid, suffix, epoch);
        if !candidate.exists() {
            return candidate;
        }
        epoch += 1;
    }
}

/// The `captures/<safe_ssid>_<bssid-dashed>.meta` path.
pub fn meta_path(captures_dir: &Path, ssid: Option<&str>, bssid: &str) -> PathBuf {
    captures_dir.join(format!("{}.{META_EXTENSION}", capture_stem(ssid, bssid)))
}

/// The `captures/jobs.json` path.
pub fn jobs_file_path(captures_dir: &Path) -> PathBuf {
    captures_dir.join(JOBS_FILE_NAME)
}

/// True when `extension` (without the leading dot, case-insensitive) is accepted
/// by capture import.
pub fn is_importable_extension(extension: &str) -> bool {
    let lower = extension.to_ascii_lowercase();
    IMPORT_EXTENSIONS.contains(&lower.as_str())
}

/// Parsed `<ssid>_<bssid-dashed>_<epoch>_<kind>.<ext>` capture filename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyCaptureName {
    pub ssid: String,
    pub bssid: String,
    pub epoch: u64,
    pub kind: String,
    pub extension: String,
}

fn valid_dashed_bssid(text: &str) -> bool {
    if text.len() != 17 {
        return false;
    }
    text.bytes().enumerate().all(|(index, byte)| {
        if index % 3 == 2 { byte == b'-' } else { byte.is_ascii_hexdigit() }
    })
}

/// Parse a capture filename using the baseline `LEGACY_CAPTURE_RE` grammar.
///
/// The SSID group is greedy, so the fields are peeled from the right: extension,
/// kind, epoch, dashed BSSID, then the remaining SSID.
pub fn parse_capture_filename(name: &str) -> Option<LegacyCaptureName> {
    let (stem, extension) = name.rsplit_once('.')?;
    if !CAPTURE_EXTENSIONS.contains(&extension) {
        return None;
    }
    let (before_kind, kind) = CAPTURE_KINDS
        .iter()
        .filter_map(|kind| {
            let suffix = format!("_{kind}");
            stem.strip_suffix(&suffix).map(|rest| (rest, *kind))
        })
        .max_by_key(|(_, kind)| kind.len())?;
    let (before_epoch, epoch_text) = before_kind.rsplit_once('_')?;
    if epoch_text.is_empty() || !epoch_text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let epoch = epoch_text.parse::<u64>().ok()?;
    if before_epoch.len() < 18 {
        return None;
    }
    let split = before_epoch.len() - 18;
    if before_epoch.as_bytes()[split] != b'_' {
        return None;
    }
    let ssid = &before_epoch[..split];
    let bssid = &before_epoch[split + 1..];
    if ssid.is_empty() || !valid_dashed_bssid(bssid) {
        return None;
    }
    Some(LegacyCaptureName {
        ssid: ssid.to_string(),
        bssid: bssid.to_string(),
        epoch,
        kind: kind.to_string(),
        extension: extension.to_string(),
    })
}

/// Write `bytes` to `path` atomically: `<name>.tmp` in the same directory,
/// fsync, then rename over the target. Mirrors the baseline `.meta` write
/// protocol without silently truncating a good file on a crash.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or(Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no name"))?;
    let mut temp_name = file_name.to_os_string();
    temp_name.push(TEMP_SUFFIX);
    let temp_path = parent.join(temp_name);
    let result = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_location_matches_platformdirs_rules() {
        let xdg = config_file_path_from(Some("/tmp/xdg"), Some("/home/u"));
        assert_eq!(xdg, Some(PathBuf::from("/tmp/xdg/wifit3/config.toml")));
        let home_only = config_file_path_from(None, Some("/home/u"));
        assert_eq!(home_only, Some(PathBuf::from("/home/u/.config/wifit3/config.toml")));
        let relative_xdg = config_file_path_from(Some("rel/dir"), Some("/home/u"));
        assert_eq!(relative_xdg, Some(PathBuf::from("/home/u/.config/wifit3/config.toml")));
        let empty_xdg = config_file_path_from(Some(""), Some("/home/u"));
        assert_eq!(empty_xdg, Some(PathBuf::from("/home/u/.config/wifit3/config.toml")));
        assert_eq!(config_file_path_from(None, None), None);
    }

    #[test]
    fn capture_names_match_persist_common() {
        assert_eq!(wps_run_state_name("AA:BB:CC:DD:EE:FF"), "wps_aa-bb-cc-dd-ee-ff.run");
        let stem = capture_stem(Some("My WiFi!"), "AA:BB:CC:DD:EE:FF");
        assert_eq!(stem, "My_WiFi__aa-bb-cc-dd-ee-ff");
        let dir = Path::new("captures");
        let path = capture_path(dir, None, "aa:bb:cc:dd:ee:ff", "_handshake.hc22000", 1700000000);
        let expected = "captures/hidden_aa-bb-cc-dd-ee-ff_1700000000_handshake.hc22000";
        assert_eq!(path, PathBuf::from(expected));
        let meta = meta_path(dir, Some("Net"), "AA:BB:CC:DD:EE:FF");
        assert_eq!(meta, PathBuf::from("captures/Net_aa-bb-cc-dd-ee-ff.meta"));
        assert_eq!(jobs_file_path(dir), PathBuf::from("captures/jobs.json"));
    }

    #[test]
    fn legacy_capture_filenames_parse_from_the_right() {
        let parsed = parse_capture_filename("My_Net_aa-bb-cc-dd-ee-ff_1700000000_handshake.pcap");
        let parsed = parsed.expect("legacy name");
        assert_eq!(parsed.ssid, "My_Net");
        assert_eq!(parsed.bssid, "aa-bb-cc-dd-ee-ff");
        assert_eq!(parsed.epoch, 1_700_000_000);
        assert_eq!(parsed.kind, "handshake");
        assert_eq!(parsed.extension, "pcap");
        let greedy_json = "a_b_00-11-22-33-44-55_7_wps_pin.json";
        let greedy = parse_capture_filename(greedy_json).expect("greedy");
        assert_eq!(greedy.ssid, "a_b");
        assert_eq!(greedy.kind, "wps_pin");
        assert_eq!(greedy.epoch, 7);
        let dashed_ssid = parse_capture_filename("x_00-11-22-33-44-55_1_pmkid.hc22000");
        assert_eq!(dashed_ssid.expect("dashed ssid").ssid, "x");
        assert!(parse_capture_filename("net_aa-bb-cc-dd-ee-ff_123_unknown.pcap").is_none());
        assert!(parse_capture_filename("net_aa-bb-cc-dd-ee-ff_123_handshake.zip").is_none());
        assert!(parse_capture_filename("net_aa-bb-cc-dd-ee-ff_x_handshake.pcap").is_none());
        assert!(parse_capture_filename("net_aa-bb-cc-dd_123_handshake.pcap").is_none());
        assert!(parse_capture_filename("_aa-bb-cc-dd-ee-ff_123_handshake.pcap").is_none());
        assert!(parse_capture_filename("no_underscores_here.pcap").is_none());
    }

    #[test]
    fn import_extensions_match_capture_import() {
        for ext in ["hc22000", "pcap", "cap", "pcapng", "txt", "meta", "potfile", "PCAP"] {
            assert!(is_importable_extension(ext), "{ext}");
        }
        for ext in ["json", "zip", "bin", ""] {
            assert!(!is_importable_extension(ext), "{ext}");
        }
    }

    #[test]
    fn atomic_write_replaces_file_without_leaving_temp() {
        let dir = std::env::temp_dir().join(format!("wifit3-storage-test-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let target = dir.join("sample.meta");
        atomic_write(&target, b"first").expect("first write");
        assert_eq!(fs::read(&target).expect("read"), b"first");
        atomic_write(&target, b"second").expect("second write");
        assert_eq!(fs::read(&target).expect("read"), b"second");
        assert!(!dir.join("sample.meta.tmp").exists());
        let fresh = fresh_capture_path(&dir, Some("s"), "aa:bb:cc:dd:ee:ff", "_x.txt", 5);
        assert_eq!(fresh.file_name().and_then(|n| n.to_str()), Some("s_aa-bb-cc-dd-ee-ff_5_x.txt"));
        fs::write(&fresh, b"x").expect("seed bump");
        let bumped = fresh_capture_path(&dir, Some("s"), "aa:bb:cc:dd:ee:ff", "_x.txt", 5);
        let bumped_name = bumped.file_name().and_then(|n| n.to_str());
        assert_eq!(bumped_name, Some("s_aa-bb-cc-dd-ee-ff_6_x.txt"));
        let _ = fs::remove_dir_all(&dir);
    }
}
