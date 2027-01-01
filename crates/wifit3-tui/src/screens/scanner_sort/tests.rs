//! Comparator behaviour tests: the baseline's direction-baked sort keys
//! (`ap_table.py:147-208` + the `resort` flip at `398-413`).

use super::*;
use wifit3_types::models::handshake::EapolHandshake;
use wifit3_types::{Bssid, MacAddress};

fn ap(n: u8, ssid: Option<&str>) -> AccessPoint {
    let mut point =
        AccessPoint::new(Bssid::parse(&format!("00:00:00:00:00:{n:02x}")).expect("bssid"));
    point.ssid = ssid.map(str::to_string);
    point
}

fn with_signal(point: AccessPoint, dbm: i32) -> AccessPoint {
    let mut point = point;
    point.signal_by_card.insert("card0".to_string(), dbm);
    point
}

#[test]
fn hidden_ssids_sink_in_both_directions() {
    for reverse in [false, true] {
        let mut rows = [
            with_signal(ap(3, Some("zeta")), -50),
            ap(1, None),
            with_signal(ap(2, Some("alpha")), -60),
        ];
        rows.sort_by(|a, b| compare(a, b, SortColumn::Ssid, reverse));
        let names: Vec<&str> = rows.iter().map(|r| r.ssid.as_deref().unwrap_or("")).collect();
        if reverse {
            assert_eq!(names, ["zeta", "alpha", ""]);
        } else {
            assert_eq!(names, ["alpha", "zeta", ""]);
        }
    }
}

#[test]
fn stronger_signal_wins_ssid_ties_in_both_directions() {
    for reverse in [false, true] {
        let mut rows = [with_signal(ap(1, Some("ap")), -70), with_signal(ap(2, Some("ap")), -40)];
        rows.sort_by(|a, b| compare(a, b, SortColumn::Ssid, reverse));
        // The stronger (-40) AP sits on top of the tie whichever way it sorts.
        assert_eq!(rows[0].signal(), -40);
    }
}

#[test]
fn signal_column_puts_more_clients_on_top_in_both_directions() {
    for reverse in [false, true] {
        let mut busy = with_signal(ap(1, Some("busy")), -50);
        let bssid = busy.bssid;
        for i in 0..3u8 {
            let mac = MacAddress::new([0, 0, 0, 0, 0, i]);
            busy.handshakes.insert(mac, EapolHandshake::new(bssid, mac));
        }
        let quiet = with_signal(ap(2, Some("quiet")), -50);
        let mut rows = [quiet, busy];
        rows.sort_by(|a, b| compare(a, b, SortColumn::Signal, reverse));
        assert_eq!(rows[0].ssid.as_deref(), Some("busy"));
    }
}

#[test]
fn wps_rank_then_version_rank() {
    let none = ap(1, None);
    let mut open1 = ap(2, None);
    open1.wps = true;
    open1.wps_version = Some("1.0".to_string());
    let mut open2 = ap(3, None);
    open2.wps = true;
    open2.wps_version = Some("2.0".to_string());
    let mut locked = ap(4, None);
    locked.wps = true;
    locked.wps_locked = true;

    // The baseline bakes the keys ascending and lets `sorted(reverse=…)` flip
    // them (ap_table.py:398-413): ascending puts 1.0 before 2.0, descending
    // (the table default) puts 2.0 first; non-WPS sinks in both directions.
    let mut asc = [none.clone(), open1.clone(), open2.clone(), locked.clone()];
    asc.sort_by(|a, b| compare(a, b, SortColumn::Wps, false));
    assert!(asc[0].wps_locked);
    assert_eq!(asc[1].wps_version.as_deref(), Some("1.0"));
    assert_eq!(asc[2].wps_version.as_deref(), Some("2.0"));
    assert!(!asc[3].wps);

    let mut desc = [none, open1, open2, locked];
    desc.sort_by(|a, b| compare(a, b, SortColumn::Wps, true));
    assert_eq!(desc[0].wps_version.as_deref(), Some("2.0"));
    assert_eq!(desc[1].wps_version.as_deref(), Some("1.0"));
    assert!(desc[2].wps_locked);
    assert!(!desc[3].wps); // non-WPS still sinks to the bottom
}

#[test]
fn encryption_sinks_empty_and_unknown_then_raw_alpha() {
    for reverse in [false, true] {
        let mut unknown = ap(1, None);
        unknown.encryption = "unknown".to_string();
        let mut empty = ap(2, None);
        empty.encryption = String::new();
        let mut wep = ap(3, None);
        wep.encryption = "WEP".to_string();
        let mut wpa2 = ap(4, None);
        wpa2.encryption = "WPA2".to_string();
        let mut rows = [unknown, empty, wpa2, wep];
        rows.sort_by(|a, b| compare(a, b, SortColumn::Encryption, reverse));
        // Empty/UNKNOWN sink to the bottom in both directions …
        for row in &rows[2..] {
            assert!(row.encryption.is_empty() || row.encryption == "unknown");
        }
        // … while the raw strings order alphabetically, flipped by reverse.
        if reverse {
            assert_eq!(rows[0].encryption, "WPA2");
            assert_eq!(rows[1].encryption, "WEP");
        } else {
            assert_eq!(rows[0].encryption, "WEP");
            assert_eq!(rows[1].encryption, "WPA2");
        }
    }
}

#[test]
fn bssid_is_final_tiebreak_and_flips_with_reverse() {
    let a = with_signal(ap(1, Some("same")), -50);
    let b = with_signal(ap(2, Some("same")), -50);
    let mut asc = [a.clone(), b.clone()];
    asc.sort_by(|x, y| compare(x, y, SortColumn::Ssid, false));
    assert!(asc[0].bssid < asc[1].bssid);
    let mut desc = [a, b];
    desc.sort_by(|x, y| compare(x, y, SortColumn::Ssid, true));
    assert!(desc[0].bssid > desc[1].bssid);
}

#[test]
fn channel_orders_by_channel_with_stronger_signal_on_ties() {
    let mut low_weak = ap(1, None);
    low_weak.channel = 1.into();
    low_weak = with_signal(low_weak, -70);
    let mut low_strong = ap(2, None);
    low_strong.channel = 1.into();
    low_strong = with_signal(low_strong, -40);
    let mut high = ap(3, None);
    high.channel = 6.into();
    high = with_signal(high, -50);
    let mut rows = [high, low_weak, low_strong];
    rows.sort_by(|a, b| compare(a, b, SortColumn::Channel, false));
    assert_eq!(rows[0].signal(), -40);
    assert_eq!(rows[1].signal(), -70);
    assert_eq!(rows[2].channel.get(), 6);
}
