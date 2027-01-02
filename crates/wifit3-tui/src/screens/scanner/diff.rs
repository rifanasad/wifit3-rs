//! Headless AP-table diffing (port of the `APTable` data side:
//! `set_rows`/`_invalidate_changed_cells`/`_reindex`/`move_cursor`,
//! `ap_table.py:364-397`, `415-428`, `463-481`).
//!
//! The baseline repaints dirty lines and owns column widths; this model keeps
//! the same state machine (row set, established display order, cursor with
//! clamp + fallback) and reports what moved instead of painting. Width
//! measurement, the header strip and cell caches are 11.2 render-lane
//! concerns. Typed difference: arrivals append in incoming order (the
//! baseline's dict insertion order), and the row map is a `BTreeMap` so
//! lookups are deterministic.

use std::collections::{BTreeMap, BTreeSet};

use wifit3_types::Bssid;

use super::rows::{APRow, Column};

#[cfg(test)]
mod tests;

/// One updated row's invalidated cells (baseline `_invalidate_changed_cells`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowChange {
    pub bssid: Bssid,
    pub columns: Vec<Column>,
}

/// What one `set_rows` call moved (baseline `structural` + dirty list,
/// headless: reported instead of repainted).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RowsReport {
    pub dropped: Vec<Bssid>,
    pub arrived: Vec<Bssid>,
    pub changed: Vec<RowChange>,
    /// A drop or arrival happened → the baseline repaints every line.
    pub structural: bool,
    /// The cursor fell back because its AP disappeared (or was never set).
    pub cursor_reset: bool,
}

/// Per-row state within one `set_rows` pass (avoids borrowing `rows` twice).
enum RowState {
    New,
    Same,
    Moved(Vec<Column>),
}

/// The scanner table's data side: row set, display order and cursor.
#[derive(Debug, Clone, Default)]
pub struct APTable {
    rows: BTreeMap<Bssid, APRow>,
    order: Vec<Bssid>,
    cursor: Option<Bssid>,
}

impl APTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn row_count(&self) -> usize {
        self.order.len()
    }

    pub fn ordered_bssids(&self) -> &[Bssid] {
        &self.order
    }

    pub fn cursor_bssid(&self) -> Option<Bssid> {
        self.cursor
    }

    /// Display index of the cursor, or -1 when the table is empty
    /// (baseline `cursor_row`, `ap_table.py:353-358`).
    pub fn cursor_row(&self) -> isize {
        match self.cursor {
            None => -1,
            Some(bssid) => {
                self.order.iter().position(|b| *b == bssid).map_or(-1, |pos| pos as isize)
            }
        }
    }

    pub fn row_data(&self, bssid: &Bssid) -> Option<&APRow> {
        self.rows.get(bssid)
    }

    /// Replace the row set (baseline `set_rows`, `ap_table.py:364-397`):
    /// dropped rows leave, arrivals append, changed rows report exactly the
    /// cells whose fields moved. Structural changes reindex with the cursor
    /// fallback (baseline `_reindex`, `472-481`).
    pub fn set_rows(&mut self, incoming: impl IntoIterator<Item = APRow>) -> RowsReport {
        let mut report = RowsReport::default();
        let incoming: Vec<APRow> = incoming.into_iter().collect();
        let keys: BTreeSet<Bssid> = incoming.iter().map(|row| row.bssid).collect();

        // Drops: known rows missing from the incoming set (`ap_table.py:368-372`).
        for bssid in self.rows.keys() {
            if !keys.contains(bssid) {
                report.dropped.push(*bssid);
            }
        }
        for bssid in &report.dropped {
            self.rows.remove(bssid);
        }
        report.structural = !report.dropped.is_empty();

        let mut arrivals: Vec<Bssid> = Vec::new();
        for row in incoming {
            let state = match self.rows.get(&row.bssid) {
                None => RowState::New,
                Some(old) if *old == row => RowState::Same,
                Some(old) => RowState::Moved(changed_columns(old, &row)),
            };
            match state {
                RowState::New => {
                    // Arrivals are structural too (`ap_table.py:380`).
                    arrivals.push(row.bssid);
                    report.arrived.push(row.bssid);
                    report.structural = true;
                    self.rows.insert(row.bssid, row);
                }
                RowState::Same => {}
                RowState::Moved(columns) => {
                    report.changed.push(RowChange { bssid: row.bssid, columns });
                    self.rows.insert(row.bssid, row);
                }
            }
        }

        if report.structural {
            self.reindex(&arrivals, &mut report);
        }
        report
    }

    /// Keep the established order, drop gone rows, append arrivals in incoming
    /// order; the cursor falls back to the clamped previous display row when
    /// its AP disappeared (baseline `_reindex`, `ap_table.py:472-481`). With no
    /// cursor set, the baseline auto-selects the first row — same here.
    fn reindex(&mut self, arrivals: &[Bssid], report: &mut RowsReport) {
        let cursor_row_before = self.cursor_row();
        self.order.retain(|bssid| self.rows.contains_key(bssid));
        let known: BTreeSet<Bssid> = self.order.iter().copied().collect();
        for bssid in arrivals {
            if !known.contains(bssid) {
                self.order.push(*bssid);
            }
        }
        let gone = match self.cursor {
            Some(bssid) => !self.rows.contains_key(&bssid),
            None => true,
        };
        if gone {
            let len = self.order.len();
            let next = if len == 0 {
                None
            } else {
                let row = cursor_row_before.max(0).min(len as isize - 1);
                Some(self.order[row as usize])
            };
            report.cursor_reset = next != self.cursor;
            self.cursor = next;
        }
    }

    /// Put the cursor on display row `row`, clamped (baseline `move_cursor`,
    /// `ap_table.py:415-428`, minus the line refreshes). Returns the cursor
    /// afterwards; an empty table keeps the cursor untouched.
    pub fn move_cursor(&mut self, row: usize) -> Option<Bssid> {
        if self.order.is_empty() {
            return self.cursor;
        }
        let row = row.min(self.order.len() - 1);
        self.cursor = Some(self.order[row]);
        self.cursor
    }
}

/// The cells whose fields moved between two rows of the same BSSID
/// (baseline `_invalidate_changed_cells`, `ap_table.py:463-470`).
fn changed_columns(old: &APRow, new: &APRow) -> Vec<Column> {
    Column::ALL.iter().copied().filter(|column| column.fields_changed(old, new)).collect()
}
