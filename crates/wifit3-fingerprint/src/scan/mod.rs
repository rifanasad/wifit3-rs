//! Offline 802.11 diff detector (port of LIVE `scripts/id/scan.py`).
//!
//! Pure logic only: `Record`, `Tracker`, record formatting, and the WSC M1
//! harvest state machine. No hardware, no async runtime, no USB, no Python
//! runtime. Live hardware pieces remain host-only in `scripts/id/scan.py`:
//! `Scanner` RX callback wiring, device selection (`dev.select_device` /
//! `wlan_ifaces`), `Association`, the real-interface `WlanTransport`, and
//! `wps_probe_m1` / `main`.

mod tracker;
mod wps;

pub use tracker::Tracker;
pub use wps::{
    DEFAULT_TIMEOUT, DEFAULT_TRIES, WscRxTx, format_wps_m1, harvest_m1, ssid_for, wsc_val,
};

#[cfg(test)]
mod tests;

use crate::frame::fmt::fmt_value;
use crate::frame::types::{FrameIes, IeKey, Value};

/// What the `Tracker` emits for one frame.
#[derive(Debug, Clone, PartialEq)]
pub enum Record {
    /// First sight: the full IE map.
    New { src: String, name: String, ies: FrameIes },
    /// Real change: only added/changed IEs; removals are never reported.
    Diff {
        src: String,
        name: String,
        added: Vec<(IeKey, Value)>,
        changed: Vec<(IeKey, Value, Value)>,
    },
}

impl Record {
    pub fn kind(&self) -> &'static str {
        match self {
            Record::New { .. } => "new",
            Record::Diff { .. } => "diff",
        }
    }

    pub fn src(&self) -> &str {
        match self {
            Record::New { src, .. } | Record::Diff { src, .. } => src,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Record::New { name, .. } | Record::Diff { name, .. } => name,
        }
    }

    /// Full IE map for a `new` record; `None` for a `diff`.
    pub fn ies(&self) -> Option<&FrameIes> {
        match self {
            Record::New { ies, .. } => Some(ies),
            Record::Diff { .. } => None,
        }
    }

    /// Added IEs for a `diff`; empty for a `new`.
    pub fn added(&self) -> &[(IeKey, Value)] {
        match self {
            Record::New { .. } => &[],
            Record::Diff { added, .. } => added,
        }
    }

    /// Changed IEs `(key, old, new)` for a `diff`; empty for a `new`.
    pub fn changed(&self) -> &[(IeKey, Value, Value)] {
        match self {
            Record::New { .. } => &[],
            Record::Diff { changed, .. } => changed,
        }
    }

    /// Value of one added IE, if present.
    pub fn added_value(&self, ie: IeKey) -> Option<&Value> {
        self.added().iter().find(|(k, _)| *k == ie).map(|(_, value)| value)
    }

    /// `(old, new)` of one changed IE, if present.
    pub fn changed_values(&self, ie: IeKey) -> Option<(&Value, &Value)> {
        self.changed().iter().find(|(k, _, _)| *k == ie).map(|(_, old, new)| (old, new))
    }
}

/// Render a `Record` as its human readable block: header + one indented line per IE.
pub fn format_record(rec: &Record) -> String {
    match rec {
        Record::New { src, name, ies } => {
            let mut lines = vec![format!("NEW {src} [{name}]")];
            for (ie, value) in ies.iter() {
                lines.push(format!("    {}={}", ie.label(), fmt_value(value)));
            }
            lines.join("\n")
        }
        Record::Diff { src, name, added, changed } => {
            let mut lines = vec![format!("~ {src} [{name}]")];
            for (ie, value) in added {
                lines.push(format!("    + {}={}", ie.label(), fmt_value(value)));
            }
            for (ie, old, new) in changed {
                lines.push(format!(
                    "    * {}: {} -> {}",
                    ie.label(),
                    fmt_value(old),
                    fmt_value(new)
                ));
            }
            lines.join("\n")
        }
    }
}
