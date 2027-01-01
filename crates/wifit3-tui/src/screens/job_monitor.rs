//! Headless job tracker: per-job rows, layout breakpoints and the global tracker.
//!
//! Mirrors `screens/vault/job_pane.py` and `vault/global_tracker.py`. Rich
//! styles become semantic `*_style` strings; button presses become
//! [`JobCommand`] values for the caller to dispatch.

mod baris1;
mod baris2;
mod baris3;
mod baris4;
pub use baris1::*;
pub use baris2::*;
pub use baris3::*;
// `global_tracker` is referenced only from the tests for now.
#[allow(unused_imports)]
pub use baris4::*;

#[cfg(test)]
#[path = "job_monitor_tests.rs"]
mod tests;
