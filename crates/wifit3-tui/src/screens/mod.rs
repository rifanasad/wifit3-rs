//! Headless screen controllers for Splash, Scanner, Focus and Vault.
//!
//! Each controller implements [`crate::screen::Screen`]: it registers scoped
//! keybindings on mount, handles actions/events against the shared [`crate::ctx::Ctx`]
//! and returns plain-text snapshots for parity assertions.

mod campaign;
mod focus;
mod focus_view;
mod scanner;
mod scanner_sort;
mod splash;
mod vault;
mod vault_data;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_support;

pub use campaign::Campaign;
pub use focus::FocusScreen;
pub use scanner::{ScannerScreen, SortColumn};
pub use splash::{DeviceRow, DeviceState, SplashScreen};
pub use vault::{VaultGroup, VaultScreen, VaultTab, matches_filter};
