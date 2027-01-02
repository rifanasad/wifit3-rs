//! WiFFy assistant playback (plan §11.2 increment 10): the port of the
//! baseline's `wiffy.py` + `ansi_art.py` presentation — frame cycling over
//! the four embedded `.ans` assets with a colorless plain-text rendering
//! path (ADR-0003): the truecolor SGR payload is stripped and the
//! block-element shape survives, so the mascot renders on colorless and
//! 16-color terminals alike.
//!
//! Typed differences: the baseline's timing/state machine is not available
//! at the pin, so playback is a deterministic four-frame cycle advanced by
//! runtime ticks (one frame per tick); the truecolor shading is dropped in
//! favour of the plain shape (the semantic `Role` palette stays the color
//! source for chrome, per §17).

use wifit3_types::EmbeddedAsset;

use crate::generated_assets::UI_ASSETS;

/// The assistant's presentation states — one embedded `.ans` frame each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum WiffyState {
    /// The plain mascot (`wiffy.ans`).
    #[default]
    Idle,
    /// First chat bubble (`wiffy_chat1.ans`).
    ChatOne,
    /// Second chat bubble (`wiffy_chat2.ans`).
    ChatTwo,
    /// Mascot without a bubble (`wiffy_nochat.ans`).
    NoChat,
}

impl WiffyState {
    /// The playback cycle order.
    pub const ALL: [Self; 4] = [Self::Idle, Self::ChatOne, Self::ChatTwo, Self::NoChat];

    /// Short label for headers and tests.
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::ChatOne => "chat one",
            Self::ChatTwo => "chat two",
            Self::NoChat => "no chat",
        }
    }

    /// The embedded asset id of this state's frame.
    pub fn asset_id(self) -> &'static str {
        match self {
            Self::Idle => "ui:wiffy/wiffy.ans",
            Self::ChatOne => "ui:wiffy/wiffy_chat1.ans",
            Self::ChatTwo => "ui:wiffy/wiffy_chat2.ans",
            Self::NoChat => "ui:wiffy/wiffy_nochat.ans",
        }
    }
}

/// Tick-driven playback over the four WiFFy frames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WiffyPlayer {
    state: WiffyState,
}

impl WiffyPlayer {
    /// The player starts on the plain mascot.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self) -> WiffyState {
        self.state
    }

    /// Jump directly to a state (the baseline's chat-bubble switches).
    pub fn set_state(&mut self, state: WiffyState) {
        self.state = state;
    }

    /// Advance one frame along the playback cycle (wraps at the end).
    pub fn advance(&mut self) {
        let index = WiffyState::ALL.iter().position(|state| *state == self.state).unwrap_or(0);
        self.state = WiffyState::ALL[(index + 1) % WiffyState::ALL.len()];
    }

    /// The current frame's embedded asset, when present in the registry.
    pub fn frame(&self) -> Option<&'static EmbeddedAsset> {
        UI_ASSETS.iter().find(|asset| asset.id == self.state.asset_id())
    }

    /// Colorless plain-text rendering of the current frame (ADR-0003).
    pub fn render(&self) -> Vec<String> {
        self.frame().map(render_plain).unwrap_or_default()
    }
}

/// Strip every CSI sequence from an `.ans` frame and split it into lines.
/// The art uses SGR only (`38;2;…`/`48;2;…`/`0`); the scanner skips any
/// CSI (parameter/intermediate bytes up to the final byte `0x40..=0x7E`),
/// so unexpected control sequences cannot leak into the rendered shape.
/// The mascot is drawn with shaded block elements (U+2580..=U+259F) and
/// box drawing (U+2500..=U+257F); both survive the strip.
pub fn render_plain(frame: &EmbeddedAsset) -> Vec<String> {
    let stripped = strip_csi(frame.bytes);
    String::from_utf8_lossy(&stripped).lines().map(str::to_owned).collect()
}

fn strip_csi(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'[') {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            i += 1; // the final byte (or the end of input)
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The art's shape characters: box drawing (U+2500..=U+257F) and block
    /// elements (U+2580..=U+259F) — the mascot is drawn with shaded blocks.
    fn is_shape_char(c: char) -> bool {
        ('\u{2500}'..='\u{259f}').contains(&c)
    }

    #[test]
    fn advance_cycles_the_four_frames_deterministically() {
        let mut player = WiffyPlayer::new();
        assert_eq!(player.state(), WiffyState::Idle);
        let seen = [
            player.state(),
            {
                player.advance();
                player.state()
            },
            {
                player.advance();
                player.state()
            },
            {
                player.advance();
                player.state()
            },
            {
                player.advance(); // wraps
                player.state()
            },
        ];
        assert_eq!(
            seen,
            [
                WiffyState::Idle,
                WiffyState::ChatOne,
                WiffyState::ChatTwo,
                WiffyState::NoChat,
                WiffyState::Idle,
            ]
        );
    }

    #[test]
    fn set_state_jumps_directly() {
        let mut player = WiffyPlayer::new();
        player.set_state(WiffyState::NoChat);
        assert_eq!(player.state(), WiffyState::NoChat);
        player.advance();
        assert_eq!(player.state(), WiffyState::Idle, "cycle resumes from the new state");
    }

    #[test]
    fn every_state_maps_to_an_embedded_asset() {
        for state in WiffyState::ALL {
            let frame = player_frame(state);
            assert!(frame.is_some(), "{} must resolve", state.label());
            assert_eq!(frame.expect("resolved").id, state.asset_id());
        }
    }

    fn player_frame(state: WiffyState) -> Option<&'static EmbeddedAsset> {
        let mut player = WiffyPlayer::new();
        player.set_state(state);
        player.frame()
    }

    #[test]
    fn render_strips_every_escape_and_keeps_the_shape() {
        for state in WiffyState::ALL {
            let mut player = WiffyPlayer::new();
            player.set_state(state);
            let lines = player.render();
            assert!(!lines.is_empty(), "{} renders empty", state.label());
            for line in &lines {
                assert!(!line.contains('\x1b'), "escape leaked: {line:?}");
            }
            assert!(
                lines.iter().any(|line| line.chars().any(is_shape_char)),
                "{} lost the shape characters",
                state.label()
            );
        }
    }

    #[test]
    fn render_plain_is_deterministic_and_line_stable() {
        let frame = WiffyPlayer::new().frame().expect("idle frame");
        let first = render_plain(frame);
        let second = render_plain(frame);
        assert_eq!(first, second);
        assert_eq!(first.len(), 20, "wiffy.ans is a 20-line frame");
    }

    #[test]
    fn strip_csi_handles_unterminated_sequences() {
        // A truncated CSI at EOF must not panic or emit the partial bytes.
        let stripped = strip_csi(b"ab\x1b[38;2;1;2;3");
        assert_eq!(stripped, b"ab");
        let stripped = strip_csi(b"x\x1b[0my");
        assert_eq!(stripped, b"xy");
    }
}
