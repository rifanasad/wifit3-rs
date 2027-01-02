//! Root composition: wire the platform clipboard into the TUI session
//! (plan §11.2 increment 8). The adapter is the only place the composition
//! root joins `wifit3-tui`'s [`Clipboard`] seam with `wifit3-platform`'s
//! Termux helper bridge — the TUI crate stays process-free and the platform
//! crate stays trait-free (dependency direction preserved).

use std::io;

use wifit3_tui::Clipboard;

/// Clipboard that feeds Termux:API's `termux-clipboard-set` (stdin-fed, no
/// shell, no interpreter — the packaging policy gate stays clean).
pub struct TermuxClipboard;

impl Clipboard for TermuxClipboard {
    fn copy(&mut self, text: &str) -> io::Result<()> {
        wifit3_platform::clipboard::set_clipboard_text(text)
    }
}

/// The TUI clipboard for this host: the Termux adapter on Termux, `None`
/// elsewhere — the session then keeps its headless memory clipboard.
pub fn tui_clipboard() -> Option<Box<dyn Clipboard + Send>> {
    wifit3_platform::is_termux().then(|| Box::new(TermuxClipboard) as Box<dyn Clipboard + Send>)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tui_clipboard_matches_the_host() {
        if wifit3_platform::is_termux() {
            let mut clipboard = tui_clipboard().expect("Termux hosts get the adapter");
            match clipboard.copy("wifit3 root adapter smoke") {
                Ok(()) => {}
                Err(error) => {
                    assert!(
                        error.to_string().contains("termux-clipboard-set"),
                        "error must name the tool: {error}"
                    );
                }
            }
        } else {
            assert!(
                tui_clipboard().is_none(),
                "non-Termux hosts keep the headless memory clipboard"
            );
        }
    }
}
