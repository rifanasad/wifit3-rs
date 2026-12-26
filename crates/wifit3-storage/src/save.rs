//! Recovered-artifact writers in `captures/`, mirrored from `wifit3.persist.save`.
//!
//! Handshakes and PMKIDs are content-deduped into one `.hc22000` per AP; WEP keys,
//! WPS credentials and PSKs always get a new file (the Vault dedupes those against
//! its index). The baseline reads a process-global `Config.captures_dir`; this port
//! takes the directory explicitly so tests and callers inject paths.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use wifit3_crypto::hc22000_format::{eapol_hashlines, parse_hc22000, pmkid_hashline, read_hc22000};
use wifit3_types::error::Result;
use wifit3_types::error::Wifit3Error;
use wifit3_types::models::access_point::AccessPoint;
use wifit3_types::newtypes::{Bssid, MacAddress, SsidBytes};
use wifit3_types::{bssid_to_colon, bssid_to_dashed, safe_ssid};

use crate::common::parse_legacy_capture_filename;

/// Outcome of a `save_*`; `was_new` is false when a dedupe hit returned an existing path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveResult {
    pub path: PathBuf,
    pub was_new: bool,
}

fn epoch_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Build `captures_dir/<safe_ssid>_<bssid-dashed>_<epoch><suffix>`, from `epoch`
/// (default now) bumping to the smallest free epoch.
pub fn fresh_path(
    captures_dir: &Path,
    ssid: Option<&str>,
    bssid: &str,
    suffix: &str,
    epoch: Option<i64>,
) -> PathBuf {
    let base = format!("{}_{}", safe_ssid(ssid), bssid_to_dashed(bssid));
    let mut epoch = epoch.unwrap_or_else(epoch_now);
    loop {
        let candidate = captures_dir.join(format!("{base}_{epoch}{suffix}"));
        if !candidate.exists() {
            return candidate;
        }
        epoch += 1;
    }
}

/// Files in `captures_dir` whose name carries this BSSID + `_<suffix>`.
pub fn existing_captures(captures_dir: &Path, bssid: &str, suffix: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(captures_dir) else {
        return out;
    };
    let dashed = bssid_to_dashed(bssid);
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if name.contains(dashed.as_str()) && name.ends_with(suffix) && entry.path().is_file() {
            out.push(entry.path());
        }
    }
    out
}

fn read_anonces(path: &Path) -> Vec<(String, bool)> {
    let mut anonces: Vec<(String, bool)> = Vec::new();
    for (_, line) in read_hc22000(path) {
        if !line.is_pmkid() && !line.anonce.is_empty() {
            update_anonce(&mut anonces, &line.anonce, line.authorized());
        }
    }
    anonces
}

fn read_pmkids(path: &Path) -> BTreeSet<String> {
    read_hc22000(path)
        .into_iter()
        .filter_map(|(_, line)| {
            if line.is_pmkid() && !line.pmkid_or_mic.is_empty() {
                Some(line.pmkid_or_mic)
            } else {
                None
            }
        })
        .collect()
}

fn update_anonce(anonces: &mut Vec<(String, bool)>, anonce: &str, authorized: bool) {
    for entry in anonces.iter_mut() {
        if entry.0 == anonce {
            entry.1 |= authorized;
            return;
        }
    }
    anonces.push((anonce.to_string(), authorized));
}

fn anonce_lookup(anonces: &[(String, bool)], anonce: &str) -> Option<bool> {
    anonces.iter().find(|(key, _)| key == anonce).map(|(_, authorized)| *authorized)
}

/// Manages the `.hc22000` capture files on disk for a single AP.
#[derive(Debug, Clone)]
pub struct HcFiles {
    pub captures_dir: PathBuf,
    pub ssid: String,
    pub bssid: String,
    pub agg_path: PathBuf,
}

impl HcFiles {
    pub fn new(captures_dir: impl Into<PathBuf>, ssid: Option<&str>, bssid: &str) -> Self {
        let captures_dir = captures_dir.into();
        let ssid = ssid.unwrap_or("").to_string();
        let agg_path = captures_dir.join(format!(
            "{}_{}.hc22000",
            safe_ssid(Some(&ssid)),
            bssid_to_dashed(bssid)
        ));
        Self { captures_dir, ssid, bssid: bssid.to_string(), agg_path }
    }

    /// The aggregate or split file already holding a line for the ANonce at least as
    /// strong: an authorized one, or any one when `authorized` is false.
    pub fn find_existing_anonce(&self, anonce: &str, authorized: bool) -> Option<PathBuf> {
        let mut paths = Vec::new();
        if self.agg_path.exists() {
            paths.push(self.agg_path.clone());
        }
        paths.extend(existing_captures(&self.captures_dir, &self.bssid, "_handshake.hc22000"));
        for path in paths {
            let saved = read_anonces(&path);
            if let Some(stored) = anonce_lookup(&saved, anonce) {
                if stored || !authorized {
                    return Some(path);
                }
            }
        }
        None
    }

    /// Whether the PMKID already exists in the aggregate file or any split file.
    pub fn find_existing_pmkid(&self, pmkid: &str) -> Option<PathBuf> {
        if self.agg_path.exists() && read_pmkids(&self.agg_path).contains(pmkid) {
            return Some(self.agg_path.clone());
        }
        existing_captures(&self.captures_dir, &self.bssid, "_pmkid.hc22000")
            .into_iter()
            .find(|path| read_pmkids(path).contains(pmkid))
    }

    /// Persist handshake lines to the AP's `.hc22000` file, skipping ANonce duplicates.
    pub fn write_handshake(&self, lines: &[String]) -> Result<PathBuf> {
        fs::create_dir_all(&self.captures_dir)?;
        if self.agg_path.exists() {
            let mut existing = read_anonces(&self.agg_path);
            let mut new_lines: Vec<String> = Vec::new();
            for line in lines {
                let Some(entry) = parse_hc22000(line) else { continue };
                if entry.anonce.is_empty() {
                    continue;
                }
                if let Some(stored) = anonce_lookup(&existing, &entry.anonce) {
                    if stored || !entry.authorized() {
                        continue;
                    }
                }
                new_lines.push(line.clone());
                update_anonce(&mut existing, &entry.anonce, entry.authorized());
            }
            if !new_lines.is_empty() {
                append_lines(&self.agg_path, &new_lines)?;
            }
        } else {
            write_lines(&self.agg_path, lines)?;
        }
        Ok(self.agg_path.clone())
    }

    /// Persist a PMKID line to the AP's `.hc22000` file, skipping a duplicate PMKID.
    pub fn write_pmkid(&self, line: &str) -> Result<PathBuf> {
        fs::create_dir_all(&self.captures_dir)?;
        if self.agg_path.exists() {
            let existing = read_pmkids(&self.agg_path);
            if let Some(entry) = parse_hc22000(line) {
                if !entry.pmkid_or_mic.is_empty() && !existing.contains(&entry.pmkid_or_mic) {
                    append_lines(&self.agg_path, &[line.to_string()])?;
                }
            }
        } else {
            write_lines(&self.agg_path, &[line.to_string()])?;
        }
        Ok(self.agg_path.clone())
    }

    /// Merge legacy paths into `agg_path` and unlink the legacy files.
    pub fn consolidate(&self, legacy_paths: &[PathBuf]) -> Result<(usize, usize)> {
        let mut seen_anonces: BTreeSet<String> = BTreeSet::new();
        let mut seen_pmkids: BTreeSet<String> = BTreeSet::new();
        let mut merged_lines: Vec<String> = Vec::new();

        if self.agg_path.exists() {
            if let Ok(text) = fs::read_to_string(&self.agg_path) {
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    if let Some(entry) = parse_hc22000(line) {
                        if entry.is_pmkid() && !entry.pmkid_or_mic.is_empty() {
                            seen_pmkids.insert(entry.pmkid_or_mic);
                        } else if !entry.is_pmkid() && !entry.anonce.is_empty() {
                            seen_anonces.insert(entry.anonce);
                        }
                    }
                    merged_lines.push(line.to_string());
                }
            }
        }

        let mut files_to_delete: Vec<PathBuf> = Vec::new();
        for legacy in legacy_paths {
            let Ok(text) = fs::read_to_string(legacy) else { continue };
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                if let Some(entry) = parse_hc22000(line) {
                    if entry.is_pmkid() && !entry.pmkid_or_mic.is_empty() {
                        if seen_pmkids.contains(&entry.pmkid_or_mic) {
                            continue;
                        }
                        seen_pmkids.insert(entry.pmkid_or_mic);
                    } else if !entry.is_pmkid() && !entry.anonce.is_empty() {
                        if seen_anonces.contains(&entry.anonce) {
                            continue;
                        }
                        seen_anonces.insert(entry.anonce);
                    }
                }
                merged_lines.push(line.to_string());
            }
            files_to_delete.push(legacy.clone());
        }

        let mut deleted = 0;
        if !merged_lines.is_empty() {
            write_lines(&self.agg_path, &merged_lines)?;
            for legacy in files_to_delete {
                if !same_path(&legacy, &self.agg_path) && fs::remove_file(&legacy).is_ok() {
                    deleted += 1;
                }
            }
            return Ok((1, deleted));
        }
        Ok((0, 0))
    }
}

fn same_path(left: &Path, right: &Path) -> bool {
    left.canonicalize().ok().zip(right.canonicalize().ok()).is_some_and(|(a, b)| a == b)
        || left == right
}

fn write_lines(path: &Path, lines: &[String]) -> Result<()> {
    let mut body = lines.join("\n");
    body.push('\n');
    Ok(fs::write(path, body)?)
}

fn append_lines(path: &Path, lines: &[String]) -> Result<()> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new().append(true).open(path)?;
    let mut body = lines.join("\n");
    body.push('\n');
    file.write_all(body.as_bytes())?;
    Ok(())
}

fn require_ssid<'a>(ap: &'a AccessPoint, what: &str) -> Result<&'a [u8]> {
    let hidden = ap.ssid.as_deref().unwrap_or("").is_empty() || ap.ssid_bytes.is_none();
    if hidden {
        return Err(Wifit3Error::Message(format!("Cannot save a {what} when the SSID is hidden")));
    }
    Ok(ap.ssid_bytes.as_ref().map(SsidBytes::as_bytes).unwrap_or(&[]))
}

/// Save (unless deduped) the 4-way handshake for `ap.handshakes[client_mac]`.
pub fn save_handshake(
    captures_dir: &Path,
    ap: &AccessPoint,
    client_mac: &str,
) -> Result<Option<SaveResult>> {
    let ssid_bytes = require_ssid(ap, "handshake")?;
    let Ok(client) = MacAddress::parse(client_mac) else {
        return Ok(None);
    };
    let Some(hs) = ap.handshakes.get(&client) else {
        return Ok(None);
    };
    let lines = eapol_hashlines(ssid_bytes, hs);
    if lines.is_empty() {
        return Ok(None);
    }

    let mut new_anonces: Vec<(String, bool)> = Vec::new();
    for line in &lines {
        if let Some(entry) = parse_hc22000(line) {
            if !entry.anonce.is_empty() {
                update_anonce(&mut new_anonces, &entry.anonce, entry.authorized());
            }
        }
    }
    if new_anonces.is_empty() {
        return Ok(None);
    }

    let hc = HcFiles::new(captures_dir, ap.ssid.as_deref(), &ap.bssid.to_string());
    let mut existing_path: Option<PathBuf> = None;
    let mut all_seen = true;
    for (anonce, authorized) in &new_anonces {
        match hc.find_existing_anonce(anonce, *authorized) {
            None => {
                all_seen = false;
                break;
            }
            Some(path) => existing_path = Some(path),
        }
    }
    if all_seen {
        if let Some(path) = existing_path {
            return Ok(Some(SaveResult { path, was_new: false }));
        }
    }
    let target_path = hc.write_handshake(&lines)?;
    Ok(Some(SaveResult { path: target_path, was_new: true }))
}

/// Save (unless deduped) the PMKID for `ap.handshakes[client_mac]`.
pub fn save_pmkid(
    captures_dir: &Path,
    ap: &AccessPoint,
    client_mac: &str,
) -> Result<Option<SaveResult>> {
    let ssid_bytes = require_ssid(ap, "PMKID")?;
    let Ok(client) = MacAddress::parse(client_mac) else {
        return Ok(None);
    };
    let Some(hs) = ap.handshakes.get(&client) else {
        return Ok(None);
    };
    let Some(line) = pmkid_hashline(ssid_bytes, hs) else {
        return Ok(None);
    };
    let Some(entry) = parse_hc22000(&line) else {
        return Ok(None);
    };
    if entry.pmkid_or_mic.is_empty() {
        return Ok(None);
    }

    let hc = HcFiles::new(captures_dir, ap.ssid.as_deref(), &ap.bssid.to_string());
    if let Some(existing_path) = hc.find_existing_pmkid(&entry.pmkid_or_mic) {
        return Ok(Some(SaveResult { path: existing_path, was_new: false }));
    }
    let target_path = hc.write_pmkid(&line)?;
    Ok(Some(SaveResult { path: target_path, was_new: true }))
}

/// Merge legacy timestamped `.hc22000` files into one `.hc22000` file per AP.
/// Returns `(migrated_target_count, deleted_legacy_count)`.
pub fn consolidate_hc_files(captures_dir: &Path) -> Result<(usize, usize)> {
    if !captures_dir.is_dir() {
        return Ok((0, 0));
    }
    let mut groups: Vec<(String, String, Vec<PathBuf>)> = Vec::new();
    let entries = fs::read_dir(captures_dir)?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        let Some(parsed) = parse_legacy_capture_filename(name) else { continue };
        if parsed.extension != "hc22000" {
            continue;
        }
        if parsed.kind != "handshake" && parsed.kind != "pmkid" {
            continue;
        }
        let bssid = bssid_to_colon(&parsed.bssid);
        if let Some(group) =
            groups.iter_mut().find(|(ssid, key, _)| *ssid == parsed.ssid && *key == bssid)
        {
            group.2.push(path);
        } else {
            groups.push((parsed.ssid.clone(), bssid, vec![path]));
        }
    }

    let mut migrated_total = 0;
    let mut deleted_total = 0;
    for (ssid, bssid, legacy_paths) in groups {
        let hc = HcFiles::new(captures_dir, Some(&ssid), &bssid);
        let (migrated, deleted) = hc.consolidate(&legacy_paths)?;
        migrated_total += migrated;
        deleted_total += deleted;
    }
    Ok((migrated_total, deleted_total))
}

/// Write a recovered WEP key to a new file.
pub fn write_wep_key(captures_dir: &Path, ap: &AccessPoint, key: &[u8]) -> Result<PathBuf> {
    fs::create_dir_all(captures_dir)?;
    let path =
        fresh_path(captures_dir, ap.ssid.as_deref(), &ap.bssid.to_string(), "_wep_key.txt", None);
    let mut lines = vec![
        format!("SSID:  {}", ap.ssid.as_deref().unwrap_or("<hidden>")),
        format!("BSSID: {}", ap.bssid),
        format!("WEP key (hex):   {}", hex_encode(key)),
    ];
    if key.iter().all(|byte| (0x20..0x7F).contains(byte)) {
        if let Ok(ascii) = std::str::from_utf8(key) {
            lines.push(format!("WEP key (ASCII): \"{ascii}\""));
        }
    }
    let mut body = lines.join("\n");
    body.push('\n');
    fs::write(&path, body)?;
    Ok(path)
}

/// Write a WPS-PIN credential to a new file, with no PSK line when `psk` is None.
pub fn write_wps_pin(
    captures_dir: &Path,
    ap: &AccessPoint,
    pin: &str,
    psk: Option<&str>,
) -> Result<PathBuf> {
    fs::create_dir_all(captures_dir)?;
    let path =
        fresh_path(captures_dir, ap.ssid.as_deref(), &ap.bssid.to_string(), "_wps_pin.txt", None);
    let mut body = format!("SSID: {}\nBSSID: {}\n", ap.ssid.as_deref().unwrap_or(""), ap.bssid);
    if let Some(psk) = psk {
        body.push_str(&format!("PSK: {psk}\n"));
    }
    body.push_str(&format!("PIN: {pin}\n"));
    fs::write(&path, body)?;
    Ok(path)
}

/// Write a WPS-PBC credential to a new file.
pub fn write_wps_pbc(captures_dir: &Path, ap: &AccessPoint, psk: &str) -> Result<PathBuf> {
    write_psk(captures_dir, ap.ssid.as_deref(), &ap.bssid.to_string(), psk, "_wps_pbc.txt")
}

/// Write a passphrase recovered from a handshake/PMKID to a new file.
pub fn write_wpa_psk(
    captures_dir: &Path,
    ssid: Option<&str>,
    bssid: &Bssid,
    psk: &str,
) -> Result<PathBuf> {
    write_psk(captures_dir, ssid, &bssid.to_string(), psk, "_wpa_psk.txt")
}

fn write_psk(
    captures_dir: &Path,
    ssid: Option<&str>,
    bssid: &str,
    psk: &str,
    suffix: &str,
) -> Result<PathBuf> {
    fs::create_dir_all(captures_dir)?;
    let path = fresh_path(captures_dir, ssid, bssid, suffix, None);
    let body = format!("SSID: {}\nBSSID: {}\nPSK: {psk}\n", ssid.unwrap_or(""), bssid);
    fs::write(&path, body)?;
    Ok(path)
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifit3_types::models::handshake::EapolHandshake;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wifit3-save-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn ap_with_handshake(dir: &Path, anonce_seed: u8) -> AccessPoint {
        let mut ap = AccessPoint::new(Bssid::parse("aa:bb:cc:dd:ee:ff").expect("bssid"));
        ap.ssid = Some("HomeNet".to_string());
        ap.ssid_bytes = Some(SsidBytes::new(b"HomeNet"));
        let anonce = [anonce_seed; 32];
        let mut hs =
            EapolHandshake::new(ap.bssid, MacAddress::parse("11:22:33:44:55:66").expect("mac"));
        hs.messages.push(handshake_message(1, 5, &anonce, &vec![0u8; 16], 0));
        hs.messages.push(handshake_message(2, 5, &vec![0xB0u8; 32], &vec![0xAAu8; 16], 22));
        ap.handshakes.insert(MacAddress::parse("11:22:33:44:55:66").expect("mac"), hs);
        let _ = dir;
        ap
    }

    fn handshake_message(
        msg_num: u8,
        replay: u64,
        nonce: &[u8],
        mic: &[u8],
        key_data_len: u16,
    ) -> wifit3_types::models::handshake::HandshakeMessage {
        let mut payload = vec![0u8; 99 + usize::from(key_data_len)];
        payload[0] = 0x02;
        payload[1] = 0x03;
        let len = (95 + usize::from(key_data_len)) as u16;
        payload[2..4].copy_from_slice(&len.to_be_bytes());
        payload[4] = 0x02;
        payload[5..7].copy_from_slice(&[0x00, 0x8a]);
        payload[81..97].copy_from_slice(mic);
        payload[97..99].copy_from_slice(&key_data_len.to_be_bytes());
        wifit3_types::models::handshake::HandshakeMessage {
            raw: vec![0u8; 24],
            msg_num,
            replay_hex: format!("{replay:016x}"),
            nonce: nonce.to_vec(),
            mic: mic.to_vec(),
            eapol_payload: payload,
            timestamp: 0.0,
            akm: None,
            akm_selection_rejected: false,
            mdid: Vec::new(),
            r0khid: Vec::new(),
            r1khid: Vec::new(),
        }
    }

    #[test]
    fn fresh_path_bumps_to_smallest_free_epoch() {
        let dir = temp_dir("fresh");
        let first = fresh_path(&dir, Some("HomeNet"), "aa:bb:cc:dd:ee:ff", "_x.txt", Some(5));
        assert_eq!(
            first.file_name().unwrap().to_str().unwrap(),
            "HomeNet_aa-bb-cc-dd-ee-ff_5_x.txt"
        );
        fs::write(&first, b"x").expect("seed");
        let second = fresh_path(&dir, Some("HomeNet"), "aa:bb:cc:dd:ee:ff", "_x.txt", Some(5));
        assert_eq!(
            second.file_name().unwrap().to_str().unwrap(),
            "HomeNet_aa-bb-cc-dd-ee-ff_6_x.txt"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hc_files_dedupes_handshake_and_pmkid() {
        let dir = temp_dir("hc");
        let ap = ap_with_handshake(&dir, 0xA0);
        let first = save_handshake(&dir, &ap, "11:22:33:44:55:66").expect("save").expect("result");
        assert!(first.was_new);
        assert_eq!(
            first.path.file_name().unwrap().to_str().unwrap(),
            "HomeNet_aa-bb-cc-dd-ee-ff.hc22000"
        );

        let ap2 = ap_with_handshake(&dir, 0xA0);
        let again = save_handshake(&dir, &ap2, "11:22:33:44:55:66").expect("save").expect("result");
        assert!(!again.was_new);
        assert_eq!(again.path, first.path);

        let ap3 = ap_with_handshake(&dir, 0xC0);
        let second =
            save_handshake(&dir, &ap3, "11:22:33:44:55:66").expect("save").expect("result");
        assert!(second.was_new);
        let body = fs::read_to_string(&first.path).expect("body");
        assert_eq!(body.lines().count(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hidden_ssid_is_rejected() {
        let dir = temp_dir("hidden");
        let mut ap = AccessPoint::new(Bssid::parse("aa:bb:cc:dd:ee:ff").expect("bssid"));
        ap.ssid = None;
        assert!(save_handshake(&dir, &ap, "11:22:33:44:55:66").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writers_emit_exact_bodies() {
        let dir = temp_dir("writers");
        let mut ap = AccessPoint::new(Bssid::parse("aa:bb:cc:dd:ee:ff").expect("bssid"));
        ap.ssid = Some("HomeNet".to_string());
        let wep = write_wep_key(&dir, &ap, b"abcde").expect("wep");
        let body = fs::read_to_string(&wep).expect("read");
        assert!(body.contains("WEP key (hex):   6162636465"));
        assert!(body.contains("WEP key (ASCII): \"abcde\""));

        let pin = write_wps_pin(&dir, &ap, "12345670", Some("abcdefgh")).expect("pin");
        let body = fs::read_to_string(&pin).expect("read");
        assert_eq!(body, "SSID: HomeNet\nBSSID: aa:bb:cc:dd:ee:ff\nPSK: abcdefgh\nPIN: 12345670\n");

        let psk = write_wpa_psk(
            &dir,
            Some("Cafe WiFi"),
            &Bssid::parse("aa:bb:cc:dd:ee:ff").unwrap(),
            "hashcat!",
        )
        .expect("psk");
        assert_eq!(
            fs::read_to_string(&psk).expect("read"),
            "SSID: Cafe WiFi\nBSSID: aa:bb:cc:dd:ee:ff\nPSK: hashcat!\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn consolidate_merges_and_dedupes_legacy_files() {
        let dir = temp_dir("consolidate");
        let hs1 = format!(
            "WPA*02*{}*aabbccddeeff*112233445566*5465737431*{}**00",
            "01".repeat(16),
            "11".repeat(32)
        );
        let hs2 = format!(
            "WPA*02*{}*aabbccddeeff*112233445566*5465737431*{}**00",
            "01".repeat(16),
            "22".repeat(32)
        );
        let pmk = format!("WPA*01*{}*aabbccddeeff*112233445566*5465737431***", "33".repeat(16));
        fs::write(
            dir.join("HomeNet_aa-bb-cc-dd-ee-ff_1700000001_handshake.hc22000"),
            format!("{hs1}\n"),
        )
        .unwrap();
        fs::write(
            dir.join("HomeNet_aa-bb-cc-dd-ee-ff_1700000002_handshake.hc22000"),
            format!("{hs1}\n"),
        )
        .unwrap();
        fs::write(
            dir.join("HomeNet_aa-bb-cc-dd-ee-ff_1700000003_handshake.hc22000"),
            format!("{hs2}\n"),
        )
        .unwrap();
        fs::write(
            dir.join("HomeNet_aa-bb-cc-dd-ee-ff_1700000004_pmkid.hc22000"),
            format!("{pmk}\n"),
        )
        .unwrap();

        let (migrated, deleted) = consolidate_hc_files(&dir).expect("consolidate");
        assert_eq!((migrated, deleted), (1, 4));
        let target = dir.join("HomeNet_aa-bb-cc-dd-ee-ff.hc22000");
        assert_eq!(fs::read_to_string(&target).expect("read").lines().count(), 3);
        assert!(!dir.join("HomeNet_aa-bb-cc-dd-ee-ff_1700000001_handshake.hc22000").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
