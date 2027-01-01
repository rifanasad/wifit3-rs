//! Focus endpoint columns: the card column and the router column.
//!
//! Mirrors `focus_v2/card_endpoint.py`, `router_endpoint.py` and
//! `signal_bar.py`. Rendering styles are stripped: the signal bar returns its
//! block glyphs, the ESSID returns the same Rich markup string as a plain
//! payload, and action clicks return typed [`RouterAction`] values instead of
//! posting Textual messages.
//!
//! Split into `signals` (glyph/text helpers), `card` (the card column) and
//! `router` (the router column and its update/action types).

mod card;
mod router;
mod signals;

pub use card::CardEndpoint;
pub use router::{RouterAction, RouterEndpoint, RouterUpdate, RouterUpdateResult};
pub use signals::render_signal_bar;

#[cfg(test)]
mod tests;
