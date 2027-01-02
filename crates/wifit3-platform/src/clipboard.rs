//! Termux clipboard bridge (plan §11.2 increment 8): the port of the
//! baseline's `clipboard.py` integration — `termux-clipboard-set` from
//! Termux:API, spawned like `termux-usb` (external helper, no shell, no
//! interpreter; the packaging policy gate stays clean).
//!
//! The text is fed through **stdin**, so arbitrary log selections need no
//! shell quoting and leading-dash text cannot be mistaken for a flag.
//! Portable by design: on hosts without the helper the spawn fails with the
//! typed unavailable message instead of panicking.

use std::io::{self, Write};
use std::process::{Command, Stdio};

/// Error message when the Termux:API helper binary is missing.
pub const UNAVAILABLE: &str = "termux-clipboard-set is unavailable; \
install the Termux:API app and its termux-api package";

/// Maps a spawn failure to [`UNAVAILABLE`] when the helper binary is missing;
/// every other error passes through unchanged.
pub fn map_spawn_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::NotFound { io::Error::other(UNAVAILABLE) } else { error }
}

/// Copies `text` to the Termux clipboard via `termux-clipboard-set` (stdin
/// fed). `Ok(())` means the helper exited successfully.
pub fn set_clipboard_text(text: &str) -> io::Result<()> {
    let mut child = Command::new("termux-clipboard-set")
        .stdin(Stdio::piped())
        .spawn()
        .map_err(map_spawn_error)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(text.as_bytes())
            .map_err(|error| io::Error::other(format!("termux-clipboard-set stdin: {error}")))?;
    }
    let status = child.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "termux-clipboard-set exited with {status} \
(Termux:API app running?)"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn helper_present() -> bool {
        let Some(paths) = std::env::var_os("PATH") else {
            return false;
        };
        std::env::split_paths(&paths).any(|dir| dir.join("termux-clipboard-set").is_file())
    }

    #[test]
    fn missing_helper_maps_to_the_unavailable_message() {
        let missing = io::Error::from(io::ErrorKind::NotFound);
        assert_eq!(map_spawn_error(missing).to_string(), UNAVAILABLE);
    }

    #[test]
    fn other_spawn_errors_pass_through_unchanged() {
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        let mapped = map_spawn_error(denied);
        assert_eq!(mapped.kind(), io::ErrorKind::PermissionDenied);
        assert_ne!(mapped.to_string(), UNAVAILABLE);
    }

    #[test]
    fn set_clipboard_text_reports_host_aware_outcome() {
        // Host-aware, deterministic per machine: with the helper present the
        // call either copies (Ok) or fails with a message naming the tool;
        // without it the failure must be the typed unavailable message.
        match set_clipboard_text("wifit3 clipboard bridge smoke") {
            Ok(()) => assert!(helper_present(), "Ok requires the helper on PATH"),
            Err(error) => {
                let message = error.to_string();
                assert!(
                    message.contains("termux-clipboard-set"),
                    "error must name the tool: {message}"
                );
                if !helper_present() {
                    assert_eq!(message, UNAVAILABLE);
                }
            }
        }
    }
}
