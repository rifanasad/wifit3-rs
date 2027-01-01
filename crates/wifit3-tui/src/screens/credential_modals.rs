//! Headless credential modals: Add Credential, Import results and Confirm.
//!
//! Mirrors `screens/vault/modals/{add_credential,import_results,confirm}.py`.
//! Validation strings and button labels match the baseline; Rich markup is
//! stripped into plain text (typed difference).

mod confirm;
mod import;
mod labels;
mod manual;

pub use confirm::*;
pub use import::*;
pub use labels::*;
pub use manual::*;

#[cfg(test)]
#[path = "credential_modals_tests.rs"]
mod tests;
