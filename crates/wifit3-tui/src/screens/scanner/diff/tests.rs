//! Diff-engine tests: set_rows drop/arrive/change reporting, reindex order,
//! cursor clamp + fallback (baseline `ap_table.py:364-397`, `415-428`,
//! `472-481`).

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
