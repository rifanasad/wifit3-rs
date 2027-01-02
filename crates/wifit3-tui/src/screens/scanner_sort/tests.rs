//! Comparator behaviour tests: the baseline's direction-baked sort keys
//! (`ap_table.py:147-208` + the `resort` flip at `398-413`).

use std::cmp::Ordering;

use super::*;
use wifit3_types::models::handshake::EapolHandshake;
use wifit3_types::models::{IdKey, IdSource};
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

/// Tiny seeded xorshift64* so the property fixtures stay deterministic and
/// dependency-free.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

fn random_aps(rng: &mut Rng, count: u8) -> Vec<AccessPoint> {
    const SSIDS: [Option<&str>; 6] =
        [None, Some(""), Some("alpha"), Some("Alpha"), Some("beta"), Some("Zeta")];
    const ENCS: [&str; 7] = ["", "unknown", "UNKNOWN", "WEP", "WPA2", "OPEN", "WPA3"];
    const CHANNELS: [u8; 6] = [1, 6, 11, 36, 52, 100];
    const CHIPSETS: [Option<&str>; 5] =
        [None, Some(""), Some("MT7621"), Some("acme"), Some("Acme")];
    const WPS_VERSIONS: [Option<&str>; 4] = [None, Some("1.0"), Some("2.0"), Some("other")];
    const VENDORS: [Option<&str>; 4] = [None, Some("Acme"), Some("beta"), Some("Zeta")];

    (0..count)
        .map(|n| {
            let mut ap =
                AccessPoint::new(Bssid::parse(&format!("02:00:00:00:00:{n:02x}")).expect("bssid"));
            ap.ssid = SSIDS[rng.below(SSIDS.len())].map(str::to_string);
            ap.encryption = ENCS[rng.below(ENCS.len())].to_string();
            ap.channel = CHANNELS[rng.below(CHANNELS.len())].into();
            ap.beacons = rng.below(5) as u64;
            let signal = -90 + (rng.below(7) as i32) * 10;
            ap.signal_by_card.insert("card0".to_string(), signal);
            let clients = rng.below(4) as u8;
            let bssid = ap.bssid;
            for i in 0..clients {
                let client = MacAddress::new([0, 0, 0, 0, n, i]);
                ap.handshakes.insert(client, EapolHandshake::new(bssid, client));
            }
            ap.wps = rng.below(2) == 1;
            ap.wps_locked = rng.below(2) == 1;
            ap.wps_version = WPS_VERSIONS[rng.below(WPS_VERSIONS.len())].map(str::to_string);
            ap.chipset = CHIPSETS[rng.below(CHIPSETS.len())].map(str::to_string);
            if let Some(vendor) = VENDORS[rng.below(VENDORS.len())] {
                ap.identity.set(IdSource::Oui, IdKey::Manufacturer, Some(vendor));
            }
            ap
        })
        .collect()
}

fn column_group_key(ap: &AccessPoint, column: SortColumn) -> String {
    match column {
        SortColumn::Ssid => ap.ssid.as_deref().unwrap_or("").to_lowercase(),
        SortColumn::Channel => ap.channel.get().to_string(),
        SortColumn::Signal => ap.signal().to_string(),
        SortColumn::Beacons => ap.beacons.to_string(),
        SortColumn::Clients => ap.handshakes.len().to_string(),
        SortColumn::Encryption => ap.encryption.to_ascii_uppercase(),
        SortColumn::Wps => format!("{}:{}:{:?}", ap.wps, ap.wps_locked, ap.wps_version),
        SortColumn::Chipset => ap.chipset.as_deref().unwrap_or("").to_lowercase(),
        SortColumn::Identity => ap.identity.summary().to_lowercase(),
    }
}

/// Comparator order axioms over a pseudo-random AP set (baseline
/// `ap_table.py:147-208`; table flip at `ap_table.py:398-413`): reflexivity,
/// antisymmetry, adjacent consistency, idempotent re-sort and transitivity on
/// triples sharing a column value, for every column and both directions.
#[test]
fn comparator_satisfies_order_axioms_on_random_aps() {
    let mut rng = Rng::new(0xA5A5_1234_9E37_79B9);
    let aps = random_aps(&mut rng, 24);
    let mut checked_triples = 0usize;

    for column in SortColumn::ALL {
        for reverse in [false, true] {
            for a in &aps {
                assert_eq!(compare(a, a, column, reverse), Ordering::Equal);
                for b in &aps {
                    assert_eq!(
                        compare(a, b, column, reverse),
                        compare(b, a, column, reverse).reverse(),
                        "antisymmetry broke on {column:?} reverse={reverse}"
                    );
                }
            }

            let mut sorted: Vec<&AccessPoint> = aps.iter().collect();
            sorted.sort_by(|a, b| compare(a, b, column, reverse));
            for pair in sorted.windows(2) {
                assert_ne!(
                    compare(pair[0], pair[1], column, reverse),
                    Ordering::Greater,
                    "adjacent pair out of order on {column:?} reverse={reverse}"
                );
            }
            let once: Vec<Bssid> = sorted.iter().map(|ap| ap.bssid).collect();
            let mut twice = sorted.clone();
            twice.sort_by(|a, b| compare(a, b, column, reverse));
            let twice: Vec<Bssid> = twice.iter().map(|ap| ap.bssid).collect();
            assert_eq!(once, twice, "re-sorting changed the order on {column:?} reverse={reverse}");

            let keys: Vec<String> = sorted.iter().map(|ap| column_group_key(ap, column)).collect();
            for i in 0..sorted.len() {
                for j in 0..sorted.len() {
                    if i == j || keys[j] != keys[i] {
                        continue;
                    }
                    for k in 0..sorted.len() {
                        if k == i || k == j || keys[k] != keys[i] {
                            continue;
                        }
                        let ab = compare(sorted[i], sorted[j], column, reverse);
                        let bc = compare(sorted[j], sorted[k], column, reverse);
                        let ac = compare(sorted[i], sorted[k], column, reverse);
                        if ab != Ordering::Greater && bc != Ordering::Greater {
                            assert_ne!(
                                ac,
                                Ordering::Greater,
                                "transitivity broke on {column:?} reverse={reverse}"
                            );
                        }
                        if ab == bc && ab != Ordering::Equal {
                            assert_eq!(
                                ac, ab,
                                "transitivity broke on {column:?} reverse={reverse}"
                            );
                        }
                        checked_triples += 1;
                    }
                }
            }
        }
    }
    assert!(checked_triples > 0, "fixture must contain triples sharing a column value");
}

fn is_sink(ap: &AccessPoint, column: SortColumn) -> bool {
    match column {
        SortColumn::Ssid => ap.ssid.as_deref().unwrap_or("").is_empty(),
        SortColumn::Clients => ap.handshakes.is_empty(),
        SortColumn::Encryption => {
            let raw = ap.encryption.to_ascii_uppercase();
            raw.is_empty() || raw == "UNKNOWN"
        }
        SortColumn::Wps => !ap.wps,
        SortColumn::Chipset => ap.chipset.as_deref().unwrap_or("").is_empty(),
        SortColumn::Identity => ap.identity.summary().is_empty(),
        SortColumn::Channel | SortColumn::Signal | SortColumn::Beacons => {
            panic!("{column:?} has no sink values")
        }
    }
}

fn add_handshake(ap: &mut AccessPoint, slot: u8) {
    let client = MacAddress::new([0, 0, 0, 0, 0, slot]);
    let bssid = ap.bssid;
    ap.handshakes.insert(client, EapolHandshake::new(bssid, client));
}

fn mixed_sink_aps(column: SortColumn) -> Vec<AccessPoint> {
    (0..10u8)
        .map(|n| {
            let mut ap =
                AccessPoint::new(Bssid::parse(&format!("03:00:00:00:00:{n:02x}")).expect("bssid"));
            ap.signal_by_card.insert("card0".to_string(), -40 - n as i32);
            let sink = n % 2 == 0;
            match column {
                SortColumn::Ssid => {
                    ap.ssid = if sink { None } else { Some(format!("net{n}")) };
                }
                SortColumn::Clients => {
                    if !sink {
                        for slot in 0..=n % 3 {
                            add_handshake(&mut ap, slot);
                        }
                    }
                }
                SortColumn::Encryption => {
                    ap.encryption = if sink {
                        ["", "UNKNOWN", "unknown"][n as usize % 3].to_string()
                    } else {
                        ["WEP", "WPA2", "OPEN", "WPA3"][n as usize % 4].to_string()
                    };
                }
                SortColumn::Wps => {
                    ap.wps = !sink;
                    ap.wps_locked = n % 3 == 1;
                    ap.wps_version =
                        (!sink).then(|| ["1.0", "2.0", "other"][n as usize % 3].to_string());
                }
                SortColumn::Chipset => {
                    ap.chipset = if sink {
                        [None, Some("")][n as usize % 2].map(str::to_string)
                    } else {
                        Some(format!("chip{n}"))
                    };
                }
                SortColumn::Identity => {
                    if !sink {
                        ap.identity.set(
                            IdSource::Oui,
                            IdKey::Manufacturer,
                            Some(["Acme", "beta", "Zeta"][n as usize % 3]),
                        );
                    }
                }
                SortColumn::Channel | SortColumn::Signal | SortColumn::Beacons => {
                    unreachable!("{column:?} has no sink values")
                }
            }
            ap
        })
        .collect()
}

/// Sink invariant (`ap_table.py:152-154`, `181-195`): blank/absent values stay
/// after every populated value in BOTH sort directions on their columns.
#[test]
fn sink_values_stay_at_the_end_for_both_directions() {
    let columns = [
        SortColumn::Ssid,
        SortColumn::Clients,
        SortColumn::Encryption,
        SortColumn::Wps,
        SortColumn::Chipset,
        SortColumn::Identity,
    ];
    for column in columns {
        for reverse in [false, true] {
            let mut rows = mixed_sink_aps(column);
            let sinks = rows.iter().filter(|ap| is_sink(ap, column)).count();
            assert!(sinks > 0 && sinks < rows.len(), "{column:?} fixture needs both kinds");
            rows.sort_by(|a, b| compare(a, b, column, reverse));
            let split = rows.len() - sinks;
            for (index, row) in rows.iter().enumerate() {
                assert_eq!(
                    is_sink(row, column),
                    index >= split,
                    "{column:?} reverse={reverse} sink at wrong position {index}"
                );
            }
        }
    }
}

fn equal_primary_pair(column: SortColumn) -> (AccessPoint, AccessPoint) {
    let mut strong = with_signal(ap(1, None), -40);
    let mut weak = with_signal(ap(2, None), -75);
    match column {
        SortColumn::Ssid => {
            strong.ssid = Some("shared".to_string());
            weak.ssid = Some("shared".to_string());
        }
        SortColumn::Channel => {
            strong.channel = 36.into();
            weak.channel = 36.into();
        }
        SortColumn::Beacons => {
            strong.beacons = 7;
            weak.beacons = 7;
        }
        SortColumn::Clients => {
            add_handshake(&mut strong, 1);
            add_handshake(&mut weak, 2);
        }
        SortColumn::Encryption => {
            strong.encryption = "WPA2".to_string();
            weak.encryption = "WPA2".to_string();
        }
        SortColumn::Wps => {
            for point in [&mut strong, &mut weak] {
                point.wps = true;
                point.wps_locked = false;
                point.wps_version = Some("2.0".to_string());
            }
        }
        SortColumn::Chipset => {
            strong.chipset = Some("MT7621".to_string());
            weak.chipset = Some("MT7621".to_string());
        }
        SortColumn::Identity => {
            for point in [&mut strong, &mut weak] {
                point.identity.set(IdSource::Oui, IdKey::Manufacturer, Some("Acme"));
            }
        }
        SortColumn::Signal => unreachable!("signal is itself the primary key"),
    }
    (strong, weak)
}

/// Stronger-signal tie-break (`ap_table.py:147-149`): equal primary keys keep
/// the stronger AP first whichever way the column sorts.
#[test]
fn stronger_signal_wins_equal_primary_key_ties_in_both_directions() {
    let columns = [
        SortColumn::Ssid,
        SortColumn::Channel,
        SortColumn::Beacons,
        SortColumn::Clients,
        SortColumn::Encryption,
        SortColumn::Wps,
        SortColumn::Chipset,
        SortColumn::Identity,
    ];
    for column in columns {
        let (strong, weak) = equal_primary_pair(column);
        assert_eq!(column_group_key(&strong, column), column_group_key(&weak, column));
        for reverse in [false, true] {
            let mut weak_first = [weak.clone(), strong.clone()];
            weak_first.sort_by(|a, b| compare(a, b, column, reverse));
            assert_eq!(
                weak_first[0].signal(),
                -40,
                "{column:?} reverse={reverse} lost the signal tie-break"
            );
            let mut strong_first = [strong.clone(), weak.clone()];
            strong_first.sort_by(|a, b| compare(a, b, column, reverse));
            assert_eq!(
                strong_first[0].signal(),
                -40,
                "{column:?} reverse={reverse} lost the signal tie-break"
            );
        }
    }
}
