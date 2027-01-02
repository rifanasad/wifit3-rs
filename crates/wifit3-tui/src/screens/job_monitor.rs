//! Headless job tracker: per-job rows, layout breakpoints and the global tracker.
//!
//! Mirrors `screens/vault/job_pane.py` and `vault/global_tracker.py`. Rich
//! styles become semantic `*_style` strings; button presses become
//! [`JobCommand`] values for the caller to dispatch.

mod metrics;
mod monitor;
mod rows;
mod tracker;
pub use metrics::*;
pub use monitor::*;
pub use rows::*;
// `global_tracker` is referenced only from the tests for now.
#[allow(unused_imports)]
pub use tracker::*;

#[cfg(test)]
#[path = "job_monitor_tests.rs"]
mod tests;
