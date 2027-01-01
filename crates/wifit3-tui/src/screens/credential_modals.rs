//! Headless credential modals: Add Credential, Import results and Confirm.
//!
//! Mirrors `screens/vault/modals/{add_credential,import_results,confirm}.py`.
//! Validation strings and button labels match the baseline; Rich markup is
//! stripped into plain text (typed difference).

mod baris1;
mod baris2;
mod baris3;
mod baris4;

pub use baris1::*;
pub use baris2::*;
pub use baris3::*;
pub use baris4::*;

#[cfg(test)]
#[path = "credential_modals_tests.rs"]
mod tests;
