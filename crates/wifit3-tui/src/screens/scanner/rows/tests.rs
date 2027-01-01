//! Row-model tests: AccessPoint mapping with injected clock and the
//! per-column field lists driving cell invalidation (`ap_table.py:40-64`,
//! `224-245`, `463-470`).

use super::*;
use wifit3_types::Bssid;

fn ap(n: u8) -> AccessPoint {
    AccessPoint::new(Bssid::parse(&format!("00:00:00:00:00:{n:02x}")).expect("bssid"))
}

fn row(n: u8, ssid: &str) -> APRow {
    APRow {
        bssid: Bssid::parse(&format!("00:00:00:00:00:{n:02x}")).expect("bssid"),
        ssid: Some(ssid.to_string()),
        ..APRow::default()
    }
}

#[test]
fn from_ap_maps_access_point_fields() {
    let mut point = ap(1);
    point.ssid = Some("cafe".to_string());
    point.channel = 6.into();
    point.beacons = 42;
    point.signal_by_card.insert("card0".to_string(), -47);
    point.wps = true;
    point.wps_version = Some("2.0".to_string());
    point.chipset = Some("mt76".to_string());
    point.last_seen = 100.0;

    let extras = RowExtras {
        nickname: Some("home".to_string()),
        clients: 3,
        has_handshake: true,
        ..RowExtras::default()
    };
    let built = APRow::from_ap(&point, &extras, 105.0);
    assert_eq!(built.bssid, point.bssid);
    assert_eq!(built.ssid.as_deref(), Some("cafe"));
    assert_eq!(built.nickname.as_deref(), Some("home"));
    assert_eq!(built.channel, 6);
    assert_eq!(built.beacons, 42);
    assert_eq!(built.signal, -47);
    assert_eq!(built.clients, 3);
    assert!(built.wps && built.wps_version.as_deref() == Some("2.0"));
    assert_eq!(built.chipset, "mt76");
    assert_eq!(built.identity, point.identity.summary());
    assert!(built.encryption.is_some());
    // age 5s <= STALE_DURATION_S → fresh
    assert!(!built.is_stale);
    assert!(built.has_handshake);

    // 11s later the same AP is stale (injected clock, baseline dim rule)
    let aged = APRow::from_ap(&point, &extras, 111.0);
    assert!(aged.is_stale);
}

#[test]
fn ssid_column_fields_cover_badges_and_stale() {
    let base = row(1, "ap");
    // each SSID-column field moves the cell (ap_table.py:225-228)
    for moved in [
        APRow { ssid: Some("other".into()), ..base.clone() },
        APRow { nickname: Some("nick".into()), ..base.clone() },
        APRow { guessid: Some("g1".into()), ..base.clone() },
        APRow { silenced: true, ..base.clone() },
        APRow { has_handshake: true, ..base.clone() },
        APRow { has_pmkid: true, ..base.clone() },
        APRow { has_wep_key: true, ..base.clone() },
        APRow { has_wps_psk: true, ..base.clone() },
        APRow { is_stale: true, ..base.clone() },
    ] {
        assert!(Column::Ssid.fields_changed(&base, &moved));
    }
    assert!(!Column::Ssid.fields_changed(&base, &base));
    // a clients-only move does not touch the SSID cell
    let clients_moved = APRow { clients: 5, ..base.clone() };
    assert!(!Column::Ssid.fields_changed(&base, &clients_moved));
    assert!(Column::Clients.fields_changed(&base, &clients_moved));
}

#[test]
fn each_column_reads_its_own_fields() {
    use crate::widgets::EncryptionType;

    let base = row(1, "ap");
    let open_summary = || {
        Some(EncryptionSummary {
            kind: EncryptionType::Open,
            akms: String::new(),
            cipher: None,
            wep_ivs: 0,
            raw: "OPEN".to_string(),
            eap_only: false,
            psk_attackable: false,
        })
    };
    let cases: [(Column, APRow); 8] = [
        (Column::Channel, APRow { channel: 11, ..base.clone() }),
        (Column::Signal, APRow { signal: -30, ..base.clone() }),
        (Column::Beacons, APRow { beacons: 7, ..base.clone() }),
        (Column::Beacons, APRow { beacon_flash: true, ..base.clone() }),
        (Column::Encryption, APRow { encryption: open_summary(), ..base.clone() }),
        (Column::Wps, APRow { wps: true, ..base.clone() }),
        (Column::Wps, APRow { wps_version: Some("1.0".into()), ..base.clone() }),
        (Column::Chipset, APRow { chipset: "mt76".into(), ..base.clone() }),
    ];
    for (column, moved) in cases {
        assert!(column.fields_changed(&base, &moved), "{column:?} should move");
    }
    // is_stale moves every column's cell (it is in every fields tuple)
    let stale = APRow { is_stale: true, ..base.clone() };
    for column in Column::ALL {
        assert!(column.fields_changed(&base, &stale), "{column:?} reads is_stale");
    }
    // identity moves its own cell only
    let ident = APRow { identity: "Vendor X".into(), ..base.clone() };
    assert!(Column::Identity.fields_changed(&base, &ident));
    assert!(!Column::Chipset.fields_changed(&base, &ident));
}

#[test]
fn labels_follow_the_baseline_header() {
    assert_eq!(Column::Ssid.label(), "SSID");
    assert_eq!(Column::Channel.label(), "CH");
    assert_eq!(Column::Signal.label(), "POWER");
    assert_eq!(Column::Encryption.label(), "ENCRYPT");
    assert_eq!(Column::Wps.label(), "WPS");
    assert_eq!(Column::Chipset.label(), "CHIPSET");
    assert_eq!(Column::Identity.label(), "VENDOR/ID");
    assert_eq!(Column::ALL.len(), 9);
}
