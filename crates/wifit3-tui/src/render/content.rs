//! Screen content seam (plan §11.2 increment 4): the plain-text body lines
//! a terminal frame carries under its chrome. The app handler implements
//! [`ContentSource`] over its screen models (the real per-screen widget
//! mappings wire through this seam in later increments); the terminal
//! backend draws whatever lines the source supplies for the current view.

use crate::ctx::ViewState;

/// Plain-text body content for one frame (rendered below the chrome rows,
/// clipped to the terminal area).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScreenContent {
    pub lines: Vec<String>,
}

/// The content provider seam of [`super::terminal_backend::TerminalBackend`].
pub trait ContentSource {
    /// Body lines for `view` (empty = chrome-only frame).
    fn content_for(&self, view: &ViewState) -> ScreenContent;
}

/// Chrome-only frames: the default content source (no body lines).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoContent;

impl ContentSource for NoContent {
    fn content_for(&self, _view: &ViewState) -> ScreenContent {
        ScreenContent::default()
    }
}
