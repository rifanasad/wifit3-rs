//! Device setup dialogs for the bring-up path.
//!
//! Mirrors `bringup_progress.py`, `setup_error.py`, `replug.py`,
//! `confirm_install.py`, `confirm_uninstall.py`, `new_device.py` and the
//! `bringup_prompter.py` orchestration as headless plain-data models: the
//! unified bring-up progress modal, the setup-error acknowledgement, the
//! replug watcher, the WinUSB install/uninstall confirmations and the
//! new-device prompt. Rendering and the live presence waiter live in the
//! render lane (11.2); these models carry the state and the decisions.

mod error;
mod install;
mod new_device;
mod progress;
mod replug;
mod uninstall;

pub use error::SetupError;
pub use install::ConfirmInstall;
pub use new_device::NewDevice;
pub use progress::BringupProgress;
pub use replug::{Replug, ReplugOutcome, ReplugPhase};
pub use uninstall::ConfirmUninstall;

/// Orchestrates the bring-up progress modal the way `bringup_prompter.py`
/// does: open it for the whole bring-up, feed it status/progress, and on
/// failure tear it down and surface a [`SetupError`]. The confirm/replug/
/// new-device dialogs are pushed on top by the caller and modelled above.
#[derive(Debug, Clone, Default)]
pub struct BringupFlow {
    progress: Option<BringupProgress>,
}

impl BringupFlow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Show the unified progress modal for the whole bring-up.
    pub fn open(&mut self, title: impl Into<String>) {
        self.progress = Some(BringupProgress::new(title));
    }

    /// Dismiss the progress modal (bring-up finished or failed).
    pub fn close(&mut self) {
        self.progress = None;
    }

    pub fn is_open(&self) -> bool {
        self.progress.is_some()
    }

    pub fn progress(&self) -> Option<&BringupProgress> {
        self.progress.as_ref()
    }

    /// Update the status line; a no-op once the modal is closed.
    pub fn status(&mut self, message: impl Into<String>) {
        if let Some(progress) = &mut self.progress {
            progress.set_status(message);
        }
    }

    /// connect()'s progress callback: a 0..1 fraction plus a message.
    pub fn status_progress(&mut self, fraction: f64, message: impl Into<String>) {
        if let Some(progress) = &mut self.progress {
            progress.set_progress(fraction);
            progress.set_status(message);
        }
    }

    /// Close the progress modal and surface a setup error (the baseline tears
    /// the progress modal down first so the error is not buried under it).
    pub fn error(&mut self, title: impl Into<String>, body: impl Into<String>) -> SetupError {
        self.close();
        SetupError::new(title, body)
    }
}

#[cfg(test)]
mod tests;
