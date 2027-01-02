use std::time::Duration;

use wifit3_types::{AccessPoint, Bssid, CaptureType, PersistedCapture, Timestamp};

use crate::app::TuiApp;
use crate::events::{Event, Key, KeyEvent, event_channel};
use crate::headless::HeadlessBackend;
use crate::runtime::AppRuntime;

pub(super) type Sender = std::sync::mpsc::SyncSender<Event>;

pub(super) fn ap(
    ssid: Option<&str>,
    bssid: &str,
    channel: u8,
    signal: i32,
    encryption: &str,
) -> AccessPoint {
    let mut ap = AccessPoint::new(Bssid::parse(bssid).expect("bssid"));
    ap = ap.with_ssid(ssid);
    ap.channel = channel.into();
    ap.encryption = encryption.to_string();
    ap.signal_by_card.insert("card0".to_string(), signal);
    ap
}

pub(super) fn psk_ap(ssid: &str, bssid: &str, channel: u8, signal: i32) -> AccessPoint {
    let mut ap = ap(Some(ssid), bssid, channel, signal, "WPA2");
    ap.akm_suites.push(wifit3_types::AKM_PSK);
    ap.rsn_valid = true;
    ap.last_beacon_frame = Some(vec![0x80, 0x00]);
    ap
}

pub(super) fn capture(
    capture_type: CaptureType,
    bssid: Bssid,
    ssid: &str,
    path: &str,
    value: Option<&str>,
) -> PersistedCapture {
    PersistedCapture {
        capture_type,
        timestamp: Timestamp::new(1),
        path: path.to_string(),
        bssid,
        value: value.map(str::to_owned),
        ssid: Some(ssid.to_string()),
        pin: None,
        ssid_bytes: None,
    }
}

pub(super) fn runtime_at(app: TuiApp, start: &'static str) -> (Sender, AppRuntime<TuiApp>) {
    let (tx, rx) = event_channel(64);
    let runtime = AppRuntime::with_defaults(app, start, rx, Duration::from_secs(3600))
        .expect("runtime with defaults");
    (tx, runtime)
}

pub(super) fn key_event(key: Key) -> Event {
    Event::Key(KeyEvent::new(key))
}

/// Queue `events` on a fresh step and run it against a recording backend.
pub(super) fn step_events(
    runtime: &mut AppRuntime<TuiApp>,
    tx: &Sender,
    events: Vec<Event>,
) -> HeadlessBackend {
    for event in events {
        tx.send(event).expect("enqueue event");
    }
    let mut backend = HeadlessBackend::new();
    runtime.step(&mut backend).expect("step succeeds");
    backend
}
