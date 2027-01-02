//! Clipboard seam (plan §11.2 increment 8): the port of the baseline's
//! `clipboard.py` integration boundary. The TUI crate owns the trait and a
//! memory fake (headless no-op + test recorder); the Termux implementation
//! (`termux-clipboard-set`, spawned like `termux-usb`) lives in
//! `wifit3-platform`, and the root binary injects it into the session.
//!
//! Typed difference: the baseline copies Rich-styled log selections through
//! the clipboard library; here the selection text is plain (colorless per
//! ADR-0003) and the copy target is injectable.

use std::io;
use std::ops::{Deref, DerefMut};

/// A copy target for log/detail text. Implementations must be `Send` at the
/// use sites (`+ Send` on the boxed trait object) — the session shares the
/// app across threads.
pub trait Clipboard {
    /// Copy `text` to the system clipboard (or the implementation's target).
    fn copy(&mut self, text: &str) -> io::Result<()>;
}

/// Headless clipboard: records the last copied text and succeeds. Doubles as
/// the default no-op target and the test fake (in-memory, never spawns).
#[derive(Debug, Default)]
pub struct MemoryClipboard {
    last: Option<String>,
}

impl MemoryClipboard {
    /// The most recently copied text, if any.
    pub fn last(&self) -> Option<&str> {
        self.last.as_deref()
    }
}

impl Clipboard for MemoryClipboard {
    fn copy(&mut self, text: &str) -> io::Result<()> {
        self.last = Some(text.to_string());
        Ok(())
    }
}

/// Boxed clipboard for `TuiApp` (which derives `Debug`): the newtype provides
/// the `Debug` impl the trait object cannot, and derefs to the copy surface.
pub struct SharedClipboard(Box<dyn Clipboard + Send>);

impl SharedClipboard {
    /// Wrap a boxed implementation (e.g. the root binary's Termux adapter).
    pub fn new(clipboard: Box<dyn Clipboard + Send>) -> Self {
        Self(clipboard)
    }
}

impl std::fmt::Debug for SharedClipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedClipboard(<dyn Clipboard>)")
    }
}

impl Deref for SharedClipboard {
    type Target = dyn Clipboard + Send;

    fn deref(&self) -> &Self::Target {
        // Explicit deref of the box: the place expression is exactly the
        // target type (an implicit coercion is ambiguous here).
        &*self.0
    }
}

impl DerefMut for SharedClipboard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Test fake with an externally observable sink (the delegation proof).
    struct RecordingClipboard(Arc<Mutex<Vec<String>>>);

    impl Clipboard for RecordingClipboard {
        fn copy(&mut self, text: &str) -> io::Result<()> {
            self.0.lock().expect("sink lock").push(text.to_string());
            Ok(())
        }
    }

    #[test]
    fn memory_clipboard_records_last_copy() {
        let mut clipboard = MemoryClipboard::default();
        assert_eq!(clipboard.last(), None);
        clipboard.copy("first").expect("memory copy");
        clipboard.copy("second line\n").expect("memory copy");
        assert_eq!(clipboard.last(), Some("second line\n"));
    }

    #[test]
    fn shared_clipboard_delegates_copy_to_the_inner_implementation() {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let mut shared = SharedClipboard::new(Box::new(RecordingClipboard(Arc::clone(&sink))));
        shared.copy("via newtype").expect("delegated copy");
        assert_eq!(*sink.lock().expect("sink lock"), ["via newtype"]);
    }

    #[test]
    fn shared_clipboard_debug_names_the_seam() {
        let shared = SharedClipboard::new(Box::new(MemoryClipboard::default()));
        let text = format!("{shared:?}");
        assert!(text.contains("SharedClipboard"), "debug: {text}");
    }
}
