//! Loads previously-saved captures from `captures/` back into per-AP history,
//! so a recovered key or captured handshake/PMKID re-surfaces on the next scan
//! (baseline `persist/capture_history.py`). Classification is by filename; both
//! `.hc22000` and `.pcap` files are indexed (a handshake may have either or
//! both). Counterpart: [`crate::save`].

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

use wifit3_crypto::hc22000_format::{Hc22000Line, hex_to_bytes, read_hc22000};
use wifit3_types::models::{CaptureType, PSK_CAPTURE_TYPES, PersistedCapture};
use wifit3_types::{Bssid, SsidBytes, Timestamp, bssid_to_colon, safe_ssid};

use crate::common::{
    parse_aggregated_hc22000_filename, parse_legacy_capture_filename, parse_wps_pin,
    read_ssid_line, read_wep_key_hex, read_wps_psk as regex_wps_psk,
};
use crate::config::Config;
use crate::sae_capture::read_sae_capture;

/// Read `path` as UTF-8 text with undecodable bytes replaced, the baseline
/// `read_text(encoding="utf-8", errors="replace")`; None when unreadable.
fn read_text(path: &Path) -> Option<String> {
    fs::read(path).ok().map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// The hex WEP key of a `_wep_key.txt` body, lowercased; None when absent.
pub fn read_wep_key(text: &str) -> Option<String> {
    read_wep_key_hex(text).map(|key| key.to_lowercase())
}

/// The PSK of a `_wps_pin.txt` or `_wps_pbc.txt` body, trimmed; None when absent.
pub fn read_wps_psk(text: &str) -> Option<String> {
    regex_wps_psk(text).map(|value| value.trim().to_string())
}

/// The SSID naming the file: the body's `SSID:` line when it sanitizes to the
/// filename's SSID, else the filename's SSID.
pub fn body_ssid(text: &str, filename_ssid: &str) -> String {
    if let Some(value) = read_ssid_line(text) {
        if !value.is_empty() && safe_ssid(Some(&value)) == filename_ssid {
            return value;
        }
    }
    filename_ssid.to_string()
}

/// The SSID naming the file, and the first hashline's ESSID bytes when its
/// SSID names it.
fn essid_of(lines: &[(String, Hc22000Line)], filename_ssid: &str) -> (String, Option<SsidBytes>) {
    if let Some((_, line)) = lines.first() {
        let ssid = line.ssid();
        if !ssid.is_empty() && safe_ssid(Some(&ssid)) == filename_ssid {
            return (ssid, hex_to_bytes(&line.essid).map(SsidBytes::from_vec));
        }
    }
    (filename_ssid.to_string(), None)
}

fn mtime_seconds(path: &Path) -> u64 {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn file_name_of(path: &Path) -> String {
    path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
}

fn new_capture(
    capture_type: CaptureType,
    timestamp: u64,
    path: &Path,
    bssid: &Bssid,
) -> PersistedCapture {
    PersistedCapture {
        capture_type,
        timestamp: Timestamp::new(timestamp),
        path: path.to_string_lossy().into_owned(),
        bssid: *bssid,
        value: None,
        ssid: None,
        pin: None,
        ssid_bytes: None,
    }
}

/// One entry per record kind present: the baseline appends a PMKID capture when
/// any line is a PMKID and an HS capture when any line is not.
fn parse_aggregate_hc(path: &Path, bssid: &Bssid) -> Vec<PersistedCapture> {
    let lines = read_hc22000(path);
    let mtime = mtime_seconds(path);
    let named = parse_aggregated_hc22000_filename(&file_name_of(path));
    let (ssid, ssid_bytes) = match &named {
        Some((filename_ssid, _)) => {
            let (ssid, ssid_bytes) = essid_of(&lines, filename_ssid);
            (Some(ssid), ssid_bytes)
        }
        None => (None, None),
    };
    let mut out = Vec::new();
    if lines.iter().any(|(_, line)| line.is_pmkid()) {
        let mut capture = new_capture(CaptureType::Pmkid, mtime, path, bssid);
        capture.ssid = ssid.clone();
        capture.ssid_bytes = ssid_bytes.clone();
        out.push(capture);
    }
    if lines.iter().any(|(_, line)| !line.is_pmkid()) {
        let mut capture = new_capture(CaptureType::Hs, mtime, path, bssid);
        capture.ssid = ssid;
        capture.ssid_bytes = ssid_bytes;
        out.push(capture);
    }
    out
}

/// Parse one `captures/` file into zero or more entries.
fn parse_file(path: &Path, bssid: &Bssid) -> Vec<PersistedCapture> {
    let name = file_name_of(path);
    if parse_aggregated_hc22000_filename(&name).is_some() {
        return parse_aggregate_hc(path, bssid);
    }
    let Some(legacy) = parse_legacy_capture_filename(&name) else {
        return Vec::new();
    };
    let kind = legacy.kind.as_str();
    let extension = legacy.extension.as_str();
    if kind == "sae" && extension == "json" {
        let Some(commit) = read_sae_capture(path) else {
            return Vec::new();
        };
        let mut capture = new_capture(CaptureType::Sae, legacy.epoch, path, bssid);
        capture.ssid = Some(commit.ssid.filter(|ssid| !ssid.is_empty()).unwrap_or(legacy.ssid));
        capture.ssid_bytes = commit.ssid_bytes.map(SsidBytes::from_vec);
        return vec![capture];
    }
    // The baseline reads text for every extension but only consumes it for
    // `txt` bodies; reading just when needed is observably identical.
    let text = if extension == "txt" { read_text(path).unwrap_or_default() } else { String::new() };
    let lines = if extension == "hc22000" { read_hc22000(path) } else { Vec::new() };
    let (ssid, ssid_bytes) = if extension == "hc22000" {
        let (ssid, ssid_bytes) = essid_of(&lines, &legacy.ssid);
        (Some(ssid), ssid_bytes)
    } else if extension == "txt" {
        (Some(body_ssid(&text, &legacy.ssid)), None)
    } else {
        (Some(legacy.ssid.clone()), None)
    };
    if kind == "wep_key" && extension == "txt" {
        let Some(key) = read_wep_key(&text) else {
            return Vec::new();
        };
        let mut capture = new_capture(CaptureType::Wep, legacy.epoch, path, bssid);
        capture.value = Some(key);
        capture.ssid = ssid;
        return vec![capture];
    }
    if kind == "wps_pin" && extension == "txt" {
        let mut capture = new_capture(CaptureType::WpsPin, legacy.epoch, path, bssid);
        capture.value = read_wps_psk(&text);
        capture.ssid = ssid;
        capture.pin = parse_wps_pin(&text);
        return vec![capture];
    }
    if kind == "wps_pbc" && extension == "txt" {
        let mut capture = new_capture(CaptureType::WpsPbc, legacy.epoch, path, bssid);
        capture.value = read_wps_psk(&text);
        capture.ssid = ssid;
        return vec![capture];
    }
    if kind == "wpa_psk" && extension == "txt" {
        let Some(psk) = read_wps_psk(&text) else {
            return Vec::new();
        };
        let mut capture = new_capture(CaptureType::WpaPsk, legacy.epoch, path, bssid);
        capture.value = Some(psk);
        capture.ssid = ssid;
        return vec![capture];
    }
    if kind == "handshake" && (extension == "hc22000" || extension == "pcap") {
        let mut capture = new_capture(CaptureType::Hs, legacy.epoch, path, bssid);
        capture.ssid = ssid;
        capture.ssid_bytes = ssid_bytes;
        return vec![capture];
    }
    if kind == "pmkid" && (extension == "hc22000" || extension == "pcap") {
        let mut capture = new_capture(CaptureType::Pmkid, legacy.epoch, path, bssid);
        capture.ssid = ssid;
        capture.ssid_bytes = ssid_bytes;
        return vec![capture];
    }
    Vec::new()
}

/// Scan `config.captures_dir`; bssid (colon form) → captures, newest first.
/// A missing or unreadable directory yields an empty index. The baseline's
/// dict becomes a `BTreeMap`, so iteration is deterministic by bssid.
pub fn load_capture_index(config: &Config) -> BTreeMap<String, Vec<PersistedCapture>> {
    let mut index: BTreeMap<String, Vec<PersistedCapture>> = BTreeMap::new();
    let root = Path::new(&config.captures_dir);
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(_) => return index,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = file_name_of(&path);
        let dashed = parse_legacy_capture_filename(&name)
            .map(|legacy| legacy.bssid)
            .or_else(|| parse_aggregated_hc22000_filename(&name).map(|(_, dashed)| dashed));
        let Some(dashed) = dashed else {
            continue;
        };
        let Ok(bssid) = Bssid::parse(&bssid_to_colon(&dashed)) else {
            continue;
        };
        index.entry(bssid.to_string()).or_default().extend(parse_file(&path, &bssid));
    }
    for captures in index.values_mut() {
        captures.sort_by_key(|capture| std::cmp::Reverse(capture.timestamp.get()));
    }
    index.retain(|_, captures| !captures.is_empty());
    index
}

/// Counts of APs that have (handshakes, pmkids, wep keys, PSKs); max +1 per AP.
pub fn summarize(index: &BTreeMap<String, Vec<PersistedCapture>>) -> (usize, usize, usize, usize) {
    let (mut handshakes, mut pmkids, mut weps, mut psks) = (0usize, 0usize, 0usize, 0usize);
    for captures in index.values() {
        let types: Vec<CaptureType> = captures.iter().map(|capture| capture.capture_type).collect();
        handshakes += usize::from(types.contains(&CaptureType::Hs));
        pmkids += usize::from(types.contains(&CaptureType::Pmkid));
        weps += usize::from(types.contains(&CaptureType::Wep));
        psks += usize::from(captures.iter().any(|capture| {
            PSK_CAPTURE_TYPES.contains(&capture.capture_type)
                && capture.value.as_deref().is_some_and(|value| !value.is_empty())
        }));
    }
    (handshakes, pmkids, weps, psks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const BSSID_DASH: &str = "aa-bb-cc-dd-ee-ff";
    const BSSID_COLON: &str = "aa:bb:cc:dd:ee:ff";

    const WEPKEY_TXT: &str = concat!(
        "SSID:  TestNet\n",
        "BSSID: aa:bb:cc:dd:ee:ff\n",
        "WEP key (hex):   6162636465\n",
        "WEP key (ASCII): \"abcde\"\n",
    );
    const WPS_PBC_TXT: &str =
        concat!("SSID: TestNet\n", "BSSID: aa:bb:cc:dd:ee:ff\n", "PSK: yxws3tik\n",);
    const WPS_PIN_TXT: &str = concat!(
        "SSID: TestNet\n",
        "BSSID: aa:bb:cc:dd:ee:ff\n",
        "PSK: abcdefgh\n",
        "PIN: 12345670\n",
    );

    /// A valid EAPOL hashline: the ESSID hex is "Test1", which does not name
    /// a "TestNet" file, so the filename SSID wins.
    fn hs_line() -> String {
        format!(
            "WPA*02*{}*aabbccddeeff*112233445566*5465737431*{}*{}*02\n",
            "0".repeat(32),
            "a".repeat(64),
            "0".repeat(198)
        )
    }

    fn pmkid_line(essid: &[u8]) -> String {
        let hex: String = essid.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("WPA*01*{}*aabbccddeeff*112233445566*{}***\n", "0".repeat(32), hex)
    }

    fn pmkid_line_default() -> String {
        pmkid_line(b"Test1")
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wifit3-history-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn index_for(dir: &Path) -> BTreeMap<String, Vec<PersistedCapture>> {
        let config =
            Config { captures_dir: dir.to_string_lossy().into_owned(), ..Default::default() };
        load_capture_index(&config)
    }

    fn write(dir: &Path, name: &str, content: &str) {
        fs::write(dir.join(name), content).expect("write");
    }

    fn legacy_name(ssid: &str, epoch: u64, kind: &str, extension: &str) -> String {
        format!("{ssid}_{BSSID_DASH}_{epoch}_{kind}.{extension}")
    }

    #[test]
    fn handshake_hc22000_is_indexed() {
        let dir = temp_dir("hs");
        write(&dir, &legacy_name("TestNet", 1700000000, "handshake", "hc22000"), &hs_line());
        let index = index_for(&dir);
        let captures = index.get(BSSID_COLON).expect("bssid");
        assert_eq!(captures.len(), 1);
        assert_eq!(captures[0].capture_type, CaptureType::Hs);
        assert_eq!(captures[0].timestamp.get(), 1700000000);
        assert_eq!(captures[0].ssid.as_deref(), Some("TestNet"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pmkid_hc22000_is_indexed() {
        let dir = temp_dir("pmkid");
        write(&dir, &legacy_name("TestNet", 1700000001, "pmkid", "hc22000"), &pmkid_line_default());
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(
            captures.iter().map(|c| c.capture_type).collect::<Vec<_>>(),
            vec![CaptureType::Pmkid]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handshake_and_pmkid_as_separate_files() {
        let dir = temp_dir("both-files");
        write(&dir, &legacy_name("TestNet", 1700000002, "handshake", "hc22000"), &hs_line());
        write(&dir, &legacy_name("TestNet", 1700000003, "pmkid", "hc22000"), &pmkid_line_default());
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        let mut types: Vec<CaptureType> = captures.iter().map(|c| c.capture_type).collect();
        types.sort();
        assert_eq!(types, vec![CaptureType::Hs, CaptureType::Pmkid]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wep_key_txt_is_indexed() {
        let dir = temp_dir("wep");
        write(&dir, &legacy_name("TestNet", 1700000004, "wep_key", "txt"), WEPKEY_TXT);
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures.len(), 1);
        assert_eq!(captures[0].capture_type, CaptureType::Wep);
        assert_eq!(captures[0].value.as_deref(), Some("6162636465"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wps_pbc_and_pin_txt_are_indexed() {
        let dir = temp_dir("wps");
        write(&dir, &legacy_name("TestNet", 1700000005, "wps_pbc", "txt"), WPS_PBC_TXT);
        write(&dir, &legacy_name("TestNet", 1700000006, "wps_pin", "txt"), WPS_PIN_TXT);
        let index = index_for(&dir);
        let captures = index.get(BSSID_COLON).expect("bssid");
        assert_eq!(captures.len(), 2);
        let pbc = captures.iter().find(|c| c.capture_type == CaptureType::WpsPbc).expect("pbc");
        assert_eq!(pbc.value.as_deref(), Some("yxws3tik"));
        let pin = captures.iter().find(|c| c.capture_type == CaptureType::WpsPin).expect("pin");
        assert_eq!(pin.value.as_deref(), Some("abcdefgh"));
        assert_eq!(pin.pin.as_deref(), Some("12345670"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_and_legacy_empty_wps_pin_normalize_to_empty_string() {
        let dir = temp_dir("empty-pin");
        let body = WPS_PIN_TXT.replace("PIN: 12345670", "PIN: ");
        write(&dir, &legacy_name("TestNet", 1700000006, "wps_pin", "txt"), &body);
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures[0].pin.as_deref(), Some(""));
        let body = WPS_PIN_TXT.replace("PIN: 12345670", "PIN: <empty>");
        write(&dir, &legacy_name("TestNet", 1700000006, "wps_pin", "txt"), &body);
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures[0].pin.as_deref(), Some(""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wpa_psk_txt_is_indexed() {
        let dir = temp_dir("wpa");
        write(
            &dir,
            &legacy_name("TestNet", 1700000012, "wpa_psk", "txt"),
            "SSID: TestNet\nBSSID: aa:bb:cc:dd:ee:ff\nPSK: crackedpass\n",
        );
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures.len(), 1);
        assert_eq!(captures[0].capture_type, CaptureType::WpaPsk);
        assert_eq!(captures[0].value.as_deref(), Some("crackedpass"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handshake_pcaps_are_indexed_without_being_parsed() {
        let dir = temp_dir("pcap");
        fs::write(dir.join(legacy_name("TestNet", 1700000007, "handshake", "pcap")), b"binary-ish")
            .expect("write");
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures.len(), 1);
        assert_eq!(captures[0].capture_type, CaptureType::Hs);
        // The same capture as .hc22000 and .pcap yields two entries.
        write(&dir, &legacy_name("TestNet", 1700000021, "handshake", "hc22000"), &hs_line());
        fs::write(dir.join(legacy_name("TestNet", 1700000021, "handshake", "pcap")), b"binary-ish")
            .expect("write");
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures.len(), 3);
        assert!(captures.iter().all(|c| c.capture_type == CaptureType::Hs));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bssid_is_stored_in_colon_form() {
        let dir = temp_dir("bssid");
        write(&dir, &legacy_name("TestNet", 1700000000, "handshake", "hc22000"), &hs_line());
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures[0].bssid.to_string(), BSSID_COLON);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aggregate_lists_one_entry_per_record_kind() {
        let dir = temp_dir("aggregate");
        let content = format!("{}{}{}", hs_line(), pmkid_line_default(), pmkid_line_default());
        write(&dir, &format!("TestNet_{BSSID_DASH}.hc22000"), &content);
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        let mut types: Vec<CaptureType> = captures.iter().map(|c| c.capture_type).collect();
        types.sort();
        assert_eq!(types, vec![CaptureType::Hs, CaptureType::Pmkid]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_hashlines_make_no_entry() {
        let dir = temp_dir("malformed");
        let content = format!("{}WPA*01*truncated\nWPA*02*x\n", hs_line());
        write(&dir, &format!("TestNet_{BSSID_DASH}.hc22000"), &content);
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(
            captures.iter().map(|c| c.capture_type).collect::<Vec<_>>(),
            vec![CaptureType::Hs]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssid_with_underscores_parses_and_recovers_whole() {
        let dir = temp_dir("underscores");
        let name = format!("Beach_2_4_{BSSID_DASH}_1700000008_handshake.hc22000");
        write(&dir, &name, &hs_line());
        let index = index_for(&dir);
        assert!(index.contains_key(BSSID_COLON));
        assert_eq!(index[BSSID_COLON][0].ssid.as_deref(), Some("Beach_2_4"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unrecognized_and_unsuffixed_names_are_ignored() {
        let dir = temp_dir("ignored");
        write(&dir, "cracks.txt", "somekey\n");
        write(&dir, &format!("TestNet_{BSSID_DASH}_1700000009.hc22000"), &hs_line());
        write(&dir, &format!("TestNet_{BSSID_DASH}_1700000010_wepkey.txt"), WEPKEY_TXT);
        write(&dir, &format!("TestNet_{BSSID_DASH}_1700000011.wps"), WPS_PBC_TXT);
        assert!(index_for(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_dir_is_empty() {
        let dir = temp_dir("missing");
        let config = Config {
            captures_dir: dir.join("nope").to_string_lossy().into_owned(),
            ..Default::default()
        };
        assert!(load_capture_index(&config).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sorted_newest_first() {
        let dir = temp_dir("sorted");
        write(&dir, &legacy_name("TestNet", 1700000000, "handshake", "hc22000"), &hs_line());
        write(&dir, &legacy_name("TestNet", 1700009999, "pmkid", "hc22000"), &pmkid_line_default());
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(
            captures.iter().map(|c| c.timestamp.get()).collect::<Vec<_>>(),
            [1700009999, 1700000000]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aggregated_hc22000_record_kind_combinations() {
        let dir = temp_dir("agg-kinds");
        // HS only.
        write(&dir, &format!("TestNet_{BSSID_DASH}.hc22000"), &hs_line());
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures.len(), 1);
        assert_eq!(captures[0].capture_type, CaptureType::Hs);
        // PMKID only.
        write(&dir, &format!("TestNet_{BSSID_DASH}.hc22000"), &pmkid_line_default());
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures.len(), 1);
        assert_eq!(captures[0].capture_type, CaptureType::Pmkid);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hc22000_ssid_is_the_hashline_essid() {
        let dir = temp_dir("essid-sSID");
        let content = pmkid_line("Café📶".as_bytes());
        write(&dir, &format!("Caf___{BSSID_DASH}_1700000000_pmkid.hc22000"), &content);
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures[0].ssid.as_deref(), Some("Café📶"));
        // The aggregated form resolves the same way.
        write(&dir, &format!("Caf___{BSSID_DASH}.hc22000"), &content);
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert!(captures.iter().any(|c| c.ssid.as_deref() == Some("Café📶")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_utf8_essid_keeps_the_filename_ssid() {
        let dir = temp_dir("invalid-utf8");
        // b"Caf\xe9": the trailing byte is not valid UTF-8 and ssid_text drops
        // it, so "Caf" does not sanitize to the filename's "Caf_".
        write(&dir, &legacy_name("Caf_", 1700000000, "pmkid", "hc22000"), &pmkid_line(b"Caf\xe9"));
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures[0].ssid.as_deref(), Some("Caf_"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn essid_not_naming_the_file_keeps_the_filename_ssid() {
        let dir = temp_dir("essid-other");
        write(&dir, &legacy_name("TestNet", 1700000000, "pmkid", "hc22000"), &pmkid_line(b"Other"));
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures[0].ssid.as_deref(), Some("TestNet"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn txt_ssid_is_the_ssid_line_when_it_names_the_file() {
        let dir = temp_dir("txt-ssid");
        write(
            &dir,
            &legacy_name("Caf_", 1700000012, "wpa_psk", "txt"),
            "SSID: Café\nBSSID: aa:bb:cc:dd:ee:ff\nPSK: crackedpass\n",
        );
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures[0].ssid.as_deref(), Some("Café"));
        // An empty SSID line keeps the filename SSID.
        write(
            &dir,
            &legacy_name("hidden", 1700000013, "wpa_psk", "txt"),
            "SSID: \nBSSID: aa:bb:cc:dd:ee:ff\nPSK: crackedpass\n",
        );
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        let hidden = captures.iter().find(|c| c.timestamp.get() == 1700000013).expect("hidden");
        assert_eq!(hidden.ssid.as_deref(), Some("hidden"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pcap_keeps_the_filename_ssid() {
        let dir = temp_dir("pcap-ssid");
        fs::write(dir.join(format!("Caf__{BSSID_DASH}_1700000000_handshake.pcap")), [0u8; 24])
            .expect("write");
        let captures = index_for(&dir).get(BSSID_COLON).expect("bssid");
        assert_eq!(captures[0].ssid.as_deref(), Some("Caf_"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn summarize_totals_dedupe_and_aggregate() {
        let dir = temp_dir("summarize");
        write(&dir, &legacy_name("TestNet", 1700000000, "handshake", "hc22000"), &hs_line());
        write(&dir, &legacy_name("TestNet", 1700000001, "pmkid", "hc22000"), &pmkid_line_default());
        write(&dir, "Other_11-22-33-44-55-66_1700000002_wep_key.txt", WEPKEY_TXT);
        write(&dir, "Pbc_22-33-44-55-66-77_1700000003_wps_pbc.txt", "PSK: hunter2\n");
        let index = index_for(&dir);
        assert_eq!(summarize(&index), (1, 1, 1, 1));
        // Two handshakes for ONE AP count once.
        write(&dir, &legacy_name("TestNet", 1700009999, "handshake", "hc22000"), &hs_line());
        let index = index_for(&dir);
        assert_eq!(summarize(&index), (1, 1, 1, 1));
        // An aggregate file contributes both HS and PMKID (constructed directly;
        // the file form is covered by aggregate_lists_one_entry_per_record_kind).
        let only_aggregate = summarize(&BTreeMap::from([(
            BSSID_COLON.to_string(),
            vec![
                new_capture(
                    CaptureType::Hs,
                    1,
                    Path::new("x"),
                    &Bssid::parse(BSSID_COLON).expect("bssid"),
                ),
                new_capture(
                    CaptureType::Pmkid,
                    2,
                    Path::new("x"),
                    &Bssid::parse(BSSID_COLON).expect("bssid"),
                ),
            ],
        )]));
        assert_eq!(only_aggregate, (1, 1, 0, 0));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn payload_readers_match_baseline_markers() {
        assert_eq!(read_wep_key("WEP key (hex):   6162636465\n").as_deref(), Some("6162636465"));
        assert_eq!(read_wep_key("WEP key (hex): ABCDEF\n").as_deref(), Some("abcdef"));
        assert_eq!(read_wep_key("no key here\n").as_deref(), None);
        assert_eq!(read_wps_psk("PSK:  abc \r\n").as_deref(), Some("abc"));
        assert_eq!(read_wps_psk("PSK: \n").as_deref(), Some(""));
        assert_eq!(read_wps_psk("no psk\n").as_deref(), None);
        assert_eq!(body_ssid("SSID: TestNet\n", "TestNet"), "TestNet");
        assert_eq!(body_ssid("SSID: Other\n", "TestNet"), "TestNet");
        assert_eq!(body_ssid("SSID: \n", "hidden"), "hidden");
        assert_eq!(body_ssid("no ssid\n", "TestNet"), "TestNet");
    }
}
