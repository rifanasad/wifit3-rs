//! Diff-engine tests: set_rows drop/arrive/change reporting, reindex order,
//! cursor clamp + fallback (baseline `ap_table.py:364-397`, `415-428`,
//! `472-481`).

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::screens::scanner::rows::Column;
use wifit3_types::Bssid;

fn row(n: u8, ssid: &str) -> APRow {
    APRow {
        bssid: Bssid::parse(&format!("00:00:00:00:00:{n:02x}")).expect("bssid"),
        ssid: Some(ssid.to_string()),
        ..APRow::default()
    }
}

#[test]
fn arrivals_append_and_first_row_selects_itself() {
    let mut table = APTable::new();
    let a = row(1, "alpha");
    let b = row(2, "beta");
    let report = table.set_rows([a.clone(), b.clone()]);
    assert_eq!(report.arrived, [a.bssid, b.bssid]);
    assert!(report.structural);
    // No cursor was set: the baseline auto-selects the first row (_reindex).
    assert!(report.cursor_reset);
    assert_eq!(table.cursor_bssid(), Some(a.bssid));
    assert_eq!(table.cursor_row(), 0);
    assert_eq!(table.row_count(), 2);
    assert_eq!(table.ordered_bssids(), [a.bssid, b.bssid]);
}

#[test]
fn unchanged_rows_report_nothing() {
    let mut table = APTable::new();
    let a = row(1, "alpha");
    table.set_rows([a.clone()]);
    let report = table.set_rows([a.clone()]);
    assert!(!report.structural);
    assert!(report.dropped.is_empty());
    assert!(report.arrived.is_empty());
    assert!(report.changed.is_empty());
    assert!(!report.cursor_reset);
    assert_eq!(table.row_count(), 1);
}

#[test]
fn changed_rows_report_exactly_the_moved_cells() {
    let mut table = APTable::new();
    let a = row(1, "alpha");
    table.set_rows([a.clone()]);
    let mut moved = a.clone();
    moved.signal = -30;
    moved.nickname = Some("nick".to_string()); // an SSID-column field too
    let report = table.set_rows([moved]);
    assert!(!report.structural);
    assert_eq!(report.changed.len(), 1);
    assert_eq!(report.changed[0].bssid, a.bssid);
    assert!(report.changed[0].columns.contains(&Column::Signal));
    assert!(report.changed[0].columns.contains(&Column::Ssid));
    assert!(!report.changed[0].columns.contains(&Column::Channel));
}

#[test]
fn established_order_survives_and_arrivals_append() {
    let mut table = APTable::new();
    let a = row(1, "alpha");
    let b = row(2, "beta");
    let c = row(3, "gamma");
    table.set_rows([b.clone(), a.clone()]);
    assert_eq!(table.ordered_bssids(), [b.bssid, a.bssid]);
    // Re-feed in a different order: established order stays, c appends last.
    let report = table.set_rows([c.clone(), b.clone(), a.clone()]);
    assert_eq!(report.arrived, [c.bssid]);
    assert!(report.structural);
    assert_eq!(table.ordered_bssids(), [b.bssid, a.bssid, c.bssid]);
}

#[test]
fn drops_remove_rows_and_the_cursor_falls_back() {
    let mut table = APTable::new();
    let rows = [row(1, "a"), row(2, "b"), row(3, "c")];
    table.set_rows([rows[0].clone(), rows[1].clone(), rows[2].clone()]);
    table.move_cursor(2); // cursor on "c"
    let report = table.set_rows([rows[0].clone(), rows[1].clone()]); // "c" gone
    assert_eq!(report.dropped, [rows[2].bssid]);
    assert!(report.structural);
    assert!(report.cursor_reset);
    // Fallback: previous cursor_row 2 clamped to len-1 = 1 → "b".
    assert_eq!(table.cursor_bssid(), Some(rows[1].bssid));
    assert_eq!(table.cursor_row(), 1);
    assert_eq!(table.row_data(&rows[2].bssid), None);
    assert_eq!(table.ordered_bssids(), [rows[0].bssid, rows[1].bssid]);
}

#[test]
fn cursor_auto_selects_first_row_after_total_drop() {
    let mut table = APTable::new();
    table.set_rows([row(1, "a"), row(2, "b")]);
    table.move_cursor(1);
    let report = table.set_rows([] as [APRow; 0]);
    assert!(report.cursor_reset);
    assert_eq!(table.cursor_bssid(), None);
    assert_eq!(table.cursor_row(), -1);
    assert_eq!(table.row_count(), 0);
}

#[test]
fn move_cursor_clamps_and_empty_table_keeps_cursor() {
    let mut table = APTable::new();
    assert_eq!(table.move_cursor(3), None); // empty: cursor untouched
    let rows = [row(1, "a"), row(2, "b")];
    table.set_rows([rows[0].clone(), rows[1].clone()]);
    assert_eq!(table.move_cursor(99), Some(rows[1].bssid)); // clamped to last
    assert_eq!(table.move_cursor(0), Some(rows[0].bssid));
    assert_eq!(table.cursor_row(), 0);
    assert_eq!(table.row_data(&rows[0].bssid), Some(&rows[0]));
}

/// Tiny seeded xorshift64* so the update sequences stay deterministic.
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

/// `set_rows` state-machine invariants over random insert/drop/modify mixes
/// (baseline `ap_table.py:364-397`, `463-481`): row count equals the display
/// order and live row map, ordered keys are live, dropped keys leave the order,
/// surviving rows keep their relative order with arrivals appended, cursor
/// stays in `-1..len-1`, and unchanged re-feeds report nothing.
#[test]
fn set_rows_invariants_hold_across_random_update_sequences() {
    let mut rng = Rng::new(0x1234_5678_9ABC_DEF1);
    let mut pool: Vec<APRow> = (0..10u8)
        .map(|n| {
            let mut row = row(n, &format!("net{n}"));
            row.channel = 1 + n;
            row.signal = -30 - n as i32;
            row.beacons = u64::from(n);
            row.clients = usize::from(n % 4);
            row
        })
        .collect();
    let mut table = APTable::new();
    table.set_rows(pool.clone());

    let mut unchanged_feeds = 0usize;
    for step in 0..600 {
        // Mutate some pool rows; only rows included in the incoming set are fed.
        for point in &mut pool {
            if rng.below(100) < 18 {
                match rng.below(5) {
                    0 => point.signal -= 1,
                    1 => point.channel = 1 + (point.channel % 11),
                    2 => point.beacons += 1,
                    3 => point.clients = (point.clients + 1) % 5,
                    _ => point.ssid = Some(format!("net{}x", rng.below(3))),
                }
            }
        }
        let live: Vec<usize> = if rng.below(25) == 0 {
            Vec::new()
        } else {
            (0..pool.len()).filter(|_| rng.below(100) < 55).collect()
        };
        let mut incoming: Vec<APRow> = live.iter().map(|&i| pool[i].clone()).collect();
        for i in (1..incoming.len()).rev() {
            let j = rng.below(i + 1);
            incoming.swap(i, j);
        }

        let before_rows: BTreeMap<Bssid, APRow> = table.rows.clone();
        let before_order: Vec<Bssid> = table.ordered_bssids().to_vec();
        let before_cursor = table.cursor_bssid();
        let before_set: BTreeSet<Bssid> = before_rows.keys().copied().collect();
        let after_rows: BTreeMap<Bssid, APRow> =
            incoming.iter().map(|r| (r.bssid, r.clone())).collect();
        let after_set: BTreeSet<Bssid> = after_rows.keys().copied().collect();

        let report = table.set_rows(incoming.iter().cloned());

        // Report fields match an independent oracle.
        let expected_dropped: Vec<Bssid> = before_set.difference(&after_set).copied().collect();
        assert_eq!(report.dropped, expected_dropped, "step {step}");
        let expected_arrived: Vec<Bssid> = incoming
            .iter()
            .filter(|r| !before_rows.contains_key(&r.bssid))
            .map(|r| r.bssid)
            .collect();
        assert_eq!(report.arrived, expected_arrived, "step {step}");
        let expected_changed: Vec<RowChange> = incoming
            .iter()
            .filter_map(|r| {
                before_rows.get(&r.bssid).filter(|old| **old != *r).map(|old| RowChange {
                    bssid: r.bssid,
                    columns: Column::ALL
                        .iter()
                        .copied()
                        .filter(|column| column.fields_changed(old, r))
                        .collect(),
                })
            })
            .collect();
        assert_eq!(report.changed, expected_changed, "step {step}");
        assert_eq!(
            report.structural,
            !expected_dropped.is_empty() || !expected_arrived.is_empty(),
            "step {step}"
        );

        // Row count == order length == number of live rows.
        assert_eq!(table.row_count(), table.ordered_bssids().len(), "step {step}");
        assert_eq!(table.row_count(), table.rows.len(), "step {step}");
        assert_eq!(table.row_count(), after_rows.len(), "step {step}");
        assert_eq!(table.rows, after_rows, "step {step}");

        // Every ordered bssid exists in rows; no duplicates.
        let ordered: BTreeSet<Bssid> = table.ordered_bssids().iter().copied().collect();
        assert_eq!(ordered.len(), table.ordered_bssids().len(), "step {step}");
        assert_eq!(ordered, after_set, "step {step}");
        for bssid in table.ordered_bssids() {
            assert!(table.rows.contains_key(bssid), "step {step}: ordered bssid missing from rows");
        }
        // The order is surviving old order followed by arrivals in incoming order.
        let mut expected_order: Vec<Bssid> =
            before_order.iter().copied().filter(|b| after_set.contains(b)).collect();
        expected_order.extend(expected_arrived.iter().copied());
        assert_eq!(table.ordered_bssids(), expected_order.as_slice(), "step {step}");

        // Dropped rows never reappear in the order.
        for bssid in &report.dropped {
            assert!(!table.ordered_bssids().contains(bssid), "step {step}: dropped row in order");
            assert!(!table.rows.contains_key(bssid), "step {step}: dropped row still live");
        }

        // Cursor stays within -1..len-1 and points at a live ordered row.
        let cursor_row = table.cursor_row();
        assert!(cursor_row >= -1, "step {step}: cursor_row {cursor_row}");
        assert!(
            cursor_row < table.row_count() as isize,
            "step {step}: cursor_row {cursor_row} out of bounds for {}",
            table.row_count()
        );
        if table.row_count() == 0 {
            assert_eq!(cursor_row, -1, "step {step}");
            assert_eq!(table.cursor_bssid(), None, "step {step}");
        } else {
            assert!(cursor_row >= 0, "step {step}");
            assert_eq!(
                table.cursor_bssid(),
                Some(table.ordered_bssids()[cursor_row as usize]),
                "step {step}"
            );
        }
        if !report.structural {
            assert_eq!(table.cursor_bssid(), before_cursor, "step {step}");
            assert_eq!(table.ordered_bssids(), before_order.as_slice(), "step {step}");
        }

        // An unchanged re-feed produces an empty report and preserves everything.
        let unchanged = after_set == before_set
            && after_rows.iter().all(|(bssid, r)| before_rows.get(bssid) == Some(r));
        if unchanged {
            unchanged_feeds += 1;
            assert_eq!(report, RowsReport::default(), "step {step}: unchanged feed reported rows");
            assert_eq!(table.ordered_bssids(), before_order.as_slice(), "step {step}");
            assert_eq!(table.cursor_bssid(), before_cursor, "step {step}");
        }
    }
    assert!(unchanged_feeds > 0, "random sequence never exercised an unchanged re-feed");
}

/// Unchanged re-feed (`ap_table.py:364-397`): same content in a different
/// incoming order is a no-op report.
#[test]
fn unchanged_refeed_in_any_order_reports_nothing() {
    let mut table = APTable::new();
    let rows = [row(1, "alpha"), row(2, "beta"), row(3, "gamma")];
    table.set_rows(rows.clone());
    let order = table.ordered_bssids().to_vec();
    let cursor = table.cursor_bssid();

    let report = table.set_rows([rows[2].clone(), rows[0].clone(), rows[1].clone()]);
    assert_eq!(report, RowsReport::default());
    assert_eq!(table.ordered_bssids(), order.as_slice());
    assert_eq!(table.cursor_bssid(), cursor);
}
