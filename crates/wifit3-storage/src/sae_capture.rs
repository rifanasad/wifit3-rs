//! An SAE Commit under `captures/` as JSON, mirrored from `wifit3.persist.sae_capture`.
//!
//! Stores the captured frame plus the LFSR state, mask and PWE recovered from it.
//! Big integers are kept as big-endian byte vectors so a group-19 (256-bit) scalar,
//! element or PWE survives the JSON round trip without a bignum dependency.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use wifit3_types::dot11::SaeCommitStatus;
use wifit3_types::error::Result;
use wifit3_types::newtypes::{Bssid, MacAddress};

use crate::save::{SaveResult, existing_captures, fresh_path};

/// File suffix of a stored SAE Commit.
pub const SAE_SUFFIX: &str = "_sae.json";
const HEX_LENGTH: usize = 64;
const LFSR_HEX_LENGTH: usize = 8;

/// One AP SAE Commit and the PWE it yields. The recovery fields stay None until the
/// state search fills them in. `method` is stored under the JSON key "status".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaeCapture {
    pub bssid: String,
    pub ssid: Option<String>,
    pub ssid_bytes: Option<Vec<u8>>,
    pub client_mac: String,
    pub method: SaeCommitStatus,
    pub group: i64,
    pub captured_at: i64,
    pub scalar: Vec<u8>,
    pub element_x: Vec<u8>,
    pub element_y: Vec<u8>,
    pub lfsr_state: Option<Vec<u8>>,
    pub mask: Option<Vec<u8>>,
    pub pwe_x: Option<Vec<u8>>,
    pub pwe_y: Option<Vec<u8>>,
}

/// The scalar's first 16 hex digits: a Commit's id in its AP's `.meta`.
pub fn sae_capture_id(capture: &SaeCapture) -> String {
    hex_fixed(&capture.scalar, HEX_LENGTH)[..16].to_string()
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Left-pad the hex encoding of `bytes` to `width` characters.
fn hex_fixed(bytes: &[u8], width: usize) -> String {
    let hex = hex_encode(bytes);
    if hex.len() >= width {
        return hex;
    }
    format!("{}{hex}", "0".repeat(width - hex.len()))
}

fn hex_to_bytes(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let high = (bytes[index] as char).to_digit(16)?;
        let low = (bytes[index + 1] as char).to_digit(16)?;
        out.push((high * 16 + low) as u8);
        index += 2;
    }
    Some(out)
}

/// The SAE*01 hashcat line of a hunting-and-pecking group-19 PWE; empty SSID for hidden.
pub fn hc49800_line(
    pwe_x: &[u8],
    ap_mac: &[u8; 6],
    client_mac: &[u8; 6],
    ssid_bytes: &[u8],
) -> String {
    format!(
        "SAE*01*{}*{}*{}*{}",
        hex_fixed(pwe_x, HEX_LENGTH),
        hex_encode(ap_mac),
        hex_encode(client_mac),
        hex_encode(ssid_bytes),
    )
}

/// The SAE*02 hashcat line of a hash-to-element group-19 PT; empty password identifier
/// when absent.
pub fn hc51200_line(
    pt_x: &[u8],
    ap_mac: &[u8; 6],
    client_mac: &[u8; 6],
    ssid_bytes: &[u8],
    password_identifier: &[u8],
) -> String {
    format!(
        "SAE*02*{}*{}*{}*{}*{}",
        hex_fixed(pt_x, HEX_LENGTH),
        hex_encode(ap_mac),
        hex_encode(client_mac),
        hex_encode(ssid_bytes),
        hex_encode(password_identifier),
    )
}

/// The `.hc49800` beside a Commit's `_sae.json`, with the same name.
pub fn hc49800_path(sae_path: &Path) -> PathBuf {
    let name = sae_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let stem = name.strip_suffix(SAE_SUFFIX).unwrap_or(name);
    sae_path.with_file_name(format!("{stem}.hc49800"))
}

fn mac_bytes(value: &str) -> Option<[u8; 6]> {
    Bssid::parse(value)
        .ok()
        .map(|bssid| *bssid.as_bytes())
        .or_else(|| MacAddress::parse(value).ok().map(|mac| mac.bytes()))
}

/// Write or overwrite the `.hc49800` of a hunting-and-pecking Commit with a recovered
/// PWE; nothing for others.
pub fn write_hc49800(capture: &SaeCapture, sae_path: &Path) -> Result<()> {
    if capture.method != SaeCommitStatus::HuntAndPeck {
        return Ok(());
    }
    let Some(pwe_x) = capture.pwe_x.as_ref() else {
        return Ok(());
    };
    let Some(ap_mac) = mac_bytes(&capture.bssid) else {
        return Ok(());
    };
    let Some(client_mac) = mac_bytes(&capture.client_mac) else {
        return Ok(());
    };
    let line =
        hc49800_line(pwe_x, &ap_mac, &client_mac, capture.ssid_bytes.as_deref().unwrap_or(&[]));
    fs::write(hc49800_path(sae_path), format!("{line}\n"))?;
    Ok(())
}

/// Write or overwrite `path`, for a new capture or to store a recovered PWE, and its
/// `.hc49800`.
pub fn write_sae_capture(capture: &SaeCapture, path: &Path) -> Result<()> {
    let ssid_bytes = capture.ssid_bytes.as_ref().map(|bytes| json!(hex_encode(bytes)));
    let document = json!({
        "bssid": capture.bssid,
        "ssid": capture.ssid,
        "ssid_bytes": ssid_bytes,
        "client_mac": capture.client_mac,
        "status": capture.method.as_u16(),
        "group": capture.group,
        "captured_at": capture.captured_at,
        "scalar": hex_fixed(&capture.scalar, HEX_LENGTH),
        "element_x": hex_fixed(&capture.element_x, HEX_LENGTH),
        "element_y": hex_fixed(&capture.element_y, HEX_LENGTH),
        "lfsr_state": capture.lfsr_state.as_ref().map(|v| json!(hex_fixed(v, LFSR_HEX_LENGTH))),
        "mask": capture.mask.as_ref().map(|v| json!(hex_fixed(v, HEX_LENGTH))),
        "pwe_x": capture.pwe_x.as_ref().map(|v| json!(hex_fixed(v, HEX_LENGTH))),
        "pwe_y": capture.pwe_y.as_ref().map(|v| json!(hex_fixed(v, HEX_LENGTH))),
    });
    let mut text = serde_json::to_string_pretty(&document)
        .map_err(|error| wifit3_types::error::Wifit3Error::Message(error.to_string()))?;
    text.push('\n');
    fs::write(path, text)?;
    write_hc49800(capture, path)
}

fn value_str<'a>(document: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    document.get(key)?.as_str()
}

/// `path` as a [`SaeCapture`], or None when it is unreadable or malformed.
pub fn read_sae_capture(path: &Path) -> Option<SaeCapture> {
    let text = fs::read_to_string(path).ok()?;
    let document: Value = serde_json::from_str(&text).ok()?;
    let object = document.as_object()?;

    let bssid = wifit3_types::bssid_to_colon(value_str(object, "bssid")?);
    let ssid = object.get("ssid").and_then(Value::as_str).map(str::to_string);
    let ssid_bytes = match object.get("ssid_bytes") {
        None | Some(Value::Null) => None,
        Some(Value::String(hex)) => Some(hex_to_bytes(hex)?),
        _ => return None,
    };
    let client_mac = value_str(object, "client_mac")?.to_string();
    let status = object.get("status")?.as_i64()?;
    let method = SaeCommitStatus::from_u16(u16::try_from(status).ok()?)?;
    let group = object.get("group").and_then(Value::as_i64).unwrap_or(19);
    let captured_at = object.get("captured_at").and_then(Value::as_i64).unwrap_or(0);
    let scalar = hex_to_bytes(value_str(object, "scalar")?)?;
    let element_x = hex_to_bytes(value_str(object, "element_x")?)?;
    let element_y = hex_to_bytes(value_str(object, "element_y")?)?;
    let optional = |key: &str| -> Option<Option<Vec<u8>>> {
        match object.get(key) {
            None | Some(Value::Null) => Some(None),
            Some(Value::String(hex)) => Some(hex_to_bytes(hex)),
            _ => None,
        }
    };
    Some(SaeCapture {
        bssid,
        ssid,
        ssid_bytes,
        client_mac,
        method,
        group,
        captured_at,
        scalar,
        element_x,
        element_y,
        lfsr_state: optional("lfsr_state")?,
        mask: optional("mask")?,
        pwe_x: optional("pwe_x")?,
        pwe_y: optional("pwe_y")?,
    })
}

/// A new `captures/` file, or the existing one whose commit carries the same scalar.
pub fn save_sae_capture(captures_dir: &Path, capture: &SaeCapture) -> Result<SaveResult> {
    for path in existing_captures(captures_dir, &capture.bssid, SAE_SUFFIX) {
        if let Some(stored) = read_sae_capture(&path) {
            if stored.scalar == capture.scalar {
                return Ok(SaveResult { path, was_new: false });
            }
        }
    }
    fs::create_dir_all(captures_dir)?;
    let path = fresh_path(
        captures_dir,
        capture.ssid.as_deref(),
        &capture.bssid,
        SAE_SUFFIX,
        Some(capture.captured_at),
    );
    write_sae_capture(capture, &path)?;
    Ok(SaveResult { path, was_new: true })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifit3_types::dot11::SaeCommitStatus;

    fn capture() -> SaeCapture {
        SaeCapture {
            bssid: "02:00:00:00:00:01".to_string(),
            ssid: Some("example".to_string()),
            ssid_bytes: Some(b"example".to_vec()),
            client_mac: "02:00:00:00:00:02".to_string(),
            method: SaeCommitStatus::HashToElement,
            group: 19,
            captured_at: 1_765_900_000,
            scalar: hex_to_bytes(
                "1122334455667788991122334455667788991122334455667788991122334455",
            )
            .expect("scalar"),
            element_x: hex_to_bytes(
                "00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff",
            )
            .expect("x"),
            element_y: hex_to_bytes(
                "deadbeef00000000000000000000000000000000000000000000000000000001",
            )
            .expect("y"),
            lfsr_state: None,
            mask: None,
            pwe_x: None,
            pwe_y: None,
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wifit3-sae-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        dir
    }

    #[test]
    fn round_trips_without_and_with_recovery() {
        let dir = temp_dir("roundtrip");
        let plain = capture();
        let path = dir.join("commit.json");
        write_sae_capture(&plain, &path).expect("write");
        assert_eq!(read_sae_capture(&path), Some(plain));

        let mut recovered = capture();
        recovered.lfsr_state = hex_to_bytes("1e1bb039");
        recovered.mask = Some(recovered.scalar.clone());
        recovered.pwe_x = Some(recovered.element_x.clone());
        recovered.pwe_y = Some(recovered.element_y.clone());
        write_sae_capture(&recovered, &path).expect("write recovered");
        assert_eq!(read_sae_capture(&path), Some(recovered));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hidden_ssid_keeps_bytes_and_empty_hc49800_essid() {
        let mut hidden = capture();
        hidden.ssid = None;
        hidden.ssid_bytes = Some(vec![0xff, 0xfe, 0x00]);
        let dir = temp_dir("hidden");
        let path = dir.join("commit.json");
        write_sae_capture(&hidden, &path).expect("write");
        let stored = read_sae_capture(&path).expect("read");
        assert_eq!(stored.ssid, None);
        assert_eq!(stored.ssid_bytes, Some(vec![0xff, 0xfe, 0x00]));

        let line = hc49800_line(
            &hex_to_bytes("00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff")
                .unwrap(),
            &[0x02, 0, 0, 0, 0, 1],
            &[0x02, 0, 0, 0, 0, 2],
            b"",
        );
        assert!(line.ends_with("*020000000001*020000000002*"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hunting_and_peck_writes_hc49800() {
        let dir = temp_dir("hc49800");
        let mut commit = capture();
        commit.method = SaeCommitStatus::HuntAndPeck;
        commit.pwe_x = Some(
            hex_to_bytes("00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff")
                .unwrap(),
        );
        commit.pwe_y = Some(commit.element_y.clone());
        let path = dir.join(format!("example_02-00-00-00-00-01_1765900000{SAE_SUFFIX}"));
        write_sae_capture(&commit, &path).expect("write");
        let hashcat = hc49800_path(&path);
        assert_eq!(
            hashcat.file_name().unwrap().to_str().unwrap(),
            "example_02-00-00-00-00-01_1765900000.hc49800"
        );
        assert_eq!(
            fs::read(&hashcat).expect("read"),
            b"SAE*01*00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff*020000000001*020000000002*6578616d706c65\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_reads_are_none() {
        let dir = temp_dir("malformed");
        let bad = dir.join("bad.json");
        fs::write(&bad, "{not json").expect("write");
        assert!(read_sae_capture(&bad).is_none());
        let missing_scalar = dir.join("missing.json");
        fs::write(&missing_scalar, r#"{"bssid": "02:00:00:00:00:01", "status": 126}"#)
            .expect("write");
        assert!(read_sae_capture(&missing_scalar).is_none());
        assert!(read_sae_capture(&dir.join("absent.json")).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_dedupes_by_scalar() {
        let dir = temp_dir("save");
        let first = save_sae_capture(&dir, &capture()).expect("first");
        assert!(first.was_new);
        assert_eq!(
            first.path.file_name().unwrap().to_str().unwrap(),
            "example_02-00-00-00-00-01_1765900000_sae.json"
        );

        let mut again = capture();
        again.captured_at = 1_765_900_999;
        let second = save_sae_capture(&dir, &again).expect("second");
        assert!(!second.was_new);
        assert_eq!(second.path, first.path);

        let mut different = capture();
        different.scalar[31] ^= 1;
        different.captured_at = 1_765_900_999;
        let third = save_sae_capture(&dir, &different).expect("third");
        assert!(third.was_new);
        assert_ne!(third.path, first.path);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hc51200_line_encodes_password_identifier() {
        let line = hc51200_line(
            &hex_to_bytes("00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff")
                .unwrap(),
            &[0x02, 0, 0, 0, 0, 1],
            &[0x02, 0, 0, 0, 0, 2],
            b"example",
            b"alice",
        );
        assert!(line.ends_with("*6578616d706c65*616c696365"));
    }
}
