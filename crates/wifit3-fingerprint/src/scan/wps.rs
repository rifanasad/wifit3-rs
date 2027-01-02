//! WSC M1 active-probe helpers (offline part of `scripts/id/scan.py`).
//!
//! Association and the live async transport stay host-only; this module holds
//! the deterministic state machine (send EAPOL-Start, answer the EAP identity
//! request, return the first M1 attributes) behind a blocking seam so it can be
//! driven with scripted frames in tests.

use std::collections::BTreeMap;
use std::time::Duration;

use wifit3_protocol::wsc::{
    ATTR_CONFIG_METHODS, ATTR_DEV_NAME, ATTR_MANUFACTURER, ATTR_MODEL_NAME, ATTR_MODEL_NUMBER,
    ATTR_OS_VERSION, ATTR_PRIMARY_DEV_TYPE, ATTR_RF_BANDS, ATTR_SERIAL_NUMBER, ATTR_UUID_E,
    ATTR_VERSION, ATTR_WPS_STATE, REGISTRAR_IDENTITY, WPS_M1, build_data_frame,
    eap_identity_response, eapol_start, parse_rx_frame,
};

use crate::frame::{IE, IeKey, Value};

use super::Tracker;

/// Default `tries` for [`harvest_m1`] (Python `_harvest_m1(tries=10)`).
pub const DEFAULT_TRIES: usize = 10;
/// Default per-receive timeout for [`harvest_m1`] (Python `timeout=3.0`).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);

// WSC M1 attribute id -> short label, in the exact order of Python `_WSC_M1_FIELDS`.
const WSC_M1_FIELDS: &[(u16, &str)] = &[
    (ATTR_MANUFACTURER, "mfr"),
    (ATTR_MODEL_NAME, "model"),
    (ATTR_MODEL_NUMBER, "model_no"),
    (ATTR_DEV_NAME, "name"),
    (ATTR_SERIAL_NUMBER, "serial"),
    (ATTR_UUID_E, "uuid"),
    (ATTR_PRIMARY_DEV_TYPE, "dev_type"),
    (ATTR_OS_VERSION, "os_version"),
    (ATTR_RF_BANDS, "rf_bands"),
    (ATTR_CONFIG_METHODS, "config_methods"),
    (ATTR_WPS_STATE, "wps_state"),
    (ATTR_VERSION, "version"),
];

/// A WSC attribute value as text when fully printable ASCII, else lowercase hex.
pub fn wsc_val(val: &[u8]) -> String {
    let printable = !val.is_empty() && val.iter().all(|b| (0x20..=0x7e).contains(b));
    let mut out = String::new();
    if printable {
        for byte in val {
            out.push(char::from(*byte));
        }
    } else {
        for byte in val {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

/// The surfaced M1 attributes as one line: `WPS-M1 <bssid> mfr=..., model=..., ...`.
pub fn format_wps_m1(bssid: &str, attrs: &BTreeMap<u16, Vec<u8>>) -> String {
    let fields: Vec<String> = WSC_M1_FIELDS
        .iter()
        .filter_map(|(aid, label)| attrs.get(aid).map(|val| format!("{label}={}", wsc_val(val))))
        .collect();
    format!("WPS-M1 {bssid} {}", fields.join(", "))
}

/// The SSID the tracker has seen for `mac` (beacon then probe_resp), or `""` if
/// none yet.
pub fn ssid_for(tracker: &Tracker, mac: &str) -> String {
    let mac = mac.to_ascii_lowercase();
    for name in ["beacon", "probe_resp"] {
        if let Some(Value::Bytes(ssid)) = tracker.stored_ie(&mac, name, IeKey::Ie(IE::Ssid)) {
            if !ssid.is_empty() {
                return String::from_utf8_lossy(ssid).into_owned();
            }
        }
    }
    String::new()
}

/// Blocking transport seam for the M1 harvest state machine.
///
/// The live async `WlanTransport` stays host-only in `scripts/id/scan.py`;
/// offline tests implement this trait with scripted frames. `recv` returns
/// `None` when the timeout elapses without a frame.
pub trait WscRxTx {
    fn send_no_wait(&mut self, frame: &[u8]);
    fn recv(&mut self, timeout: Duration) -> Option<Vec<u8>>;
}

/// Send EAPOL-Start, answer the AP's EAP identity request, and return the WSC
/// attributes of the first M1 it sends, or `None` if none arrives. Resends the
/// last frame on a silent window (injected frames can land no-ACK, so a lost
/// frame otherwise stalls the exchange).
pub fn harvest_m1<T: WscRxTx>(
    transport: &mut T,
    bssid: &[u8],
    our_mac: &[u8],
    tries: usize,
    timeout: Duration,
) -> Option<BTreeMap<u16, Vec<u8>>> {
    let start = build_data_frame(bssid, our_mac, bssid, &eapol_start());
    transport.send_no_wait(&start);
    let mut last = start;
    for _ in 0..tries {
        let Some(frame) = transport.recv(timeout) else {
            transport.send_no_wait(&last);
            continue;
        };
        let Some(parsed) = parse_rx_frame(&frame) else {
            continue;
        };
        if parsed.is_identity_request {
            let identity = eap_identity_response(parsed.eap_id, REGISTRAR_IDENTITY);
            last = build_data_frame(bssid, our_mac, bssid, &identity);
            transport.send_no_wait(&last);
        } else if parsed.wsc_msg_type == WPS_M1 {
            return Some(parsed.attrs);
        }
    }
    None
}
