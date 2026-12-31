//! Platform setup strategies: one privileged OS-specific step per platform.

pub mod base;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod target;
pub mod termux;
#[cfg(target_os = "windows")]
pub mod windows;

pub use base::setup_for_platform;

#[cfg(test)]
mod tests;
