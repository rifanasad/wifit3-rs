//! Terminal colors and styles with capability downgrade (no rendering).

/// Terminal color. `Default` means the terminal default, not black.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Color {
    Default,
    Named(NamedColor),
    Rgb(u8, u8, u8),
}

/// The 16 ANSI colors, including bright variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedColor {
    Black,
    Red,
    Green,
    Yellow,
    Blue,
    Magenta,
    Cyan,
    White,
    BrightBlack,
    BrightRed,
    BrightGreen,
    BrightYellow,
    BrightBlue,
    BrightMagenta,
    BrightCyan,
    BrightWhite,
}

/// Terminal color capability floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    TrueColor,
    Ansi256,
    Ansi16,
    NoColor,
}

/// Text style; colors are optional and attributes default off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Style {
    pub fg: Option<Color>,
    pub bg: Option<Color>,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub reverse: bool,
}

impl Style {
    /// Create an empty style (terminal defaults, no attributes).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the foreground color.
    pub fn fg(mut self, color: Color) -> Self {
        self.fg = Some(color);
        self
    }

    /// Set the background color.
    pub fn bg(mut self, color: Color) -> Self {
        self.bg = Some(color);
        self
    }

    /// Set or clear bold.
    pub fn bold(mut self, bold: bool) -> Self {
        self.bold = bold;
        self
    }

    /// Set or clear dim.
    pub fn dim(mut self, dim: bool) -> Self {
        self.dim = dim;
        self
    }

    /// Set or clear italic.
    pub fn italic(mut self, italic: bool) -> Self {
        self.italic = italic;
        self
    }

    /// Set or clear underline.
    pub fn underline(mut self, underline: bool) -> Self {
        self.underline = underline;
        self
    }

    /// Set or clear reverse video.
    pub fn reverse(mut self, reverse: bool) -> Self {
        self.reverse = reverse;
        self
    }
}

/// Chromatic ANSI families as `(hue_degrees, normal, bright)`.
const HUE_FAMILIES: [(u16, NamedColor, NamedColor); 6] = [
    (0, NamedColor::Red, NamedColor::BrightRed),
    (60, NamedColor::Yellow, NamedColor::BrightYellow),
    (120, NamedColor::Green, NamedColor::BrightGreen),
    (180, NamedColor::Cyan, NamedColor::BrightCyan),
    (240, NamedColor::Blue, NamedColor::BrightBlue),
    (300, NamedColor::Magenta, NamedColor::BrightMagenta),
];

/// Achromatic ANSI entries as `(value, color)` for low-saturation sources.
const GRAYS: [(u8, NamedColor); 4] = [
    (0, NamedColor::Black),
    (128, NamedColor::BrightBlack),
    (192, NamedColor::White),
    (255, NamedColor::BrightWhite),
];

/// Minimum value spread and saturation for a color to count as chromatic.
const CHROMATIC_MIN_CHROMA: u8 = 24;
const CHROMATIC_MIN_SATURATION: f32 = 0.25;

fn rgb_hue(red: u8, green: u8, blue: u8, max: u8, chroma: u8) -> u16 {
    let chroma = f32::from(chroma);
    let degrees = if max == red {
        60.0 * (f32::from(green) - f32::from(blue)) / chroma
    } else if max == green {
        60.0 * (f32::from(blue) - f32::from(red)) / chroma + 120.0
    } else {
        60.0 * (f32::from(red) - f32::from(green)) / chroma + 240.0
    };
    degrees.rem_euclid(360.0).round() as u16 % 360
}

impl Color {
    /// Quantize an RGB color to the 16 ANSI colors.
    ///
    /// Raw RGB distance maps `#cc6666` (danger) and `#00ff88` (primary) onto
    /// gray or cyan entries, losing the semantic hue. Instead, saturated colors
    /// snap to the nearest of the six hue families (bright when the value is
    /// high) and low-saturation colors snap to the gray ramp.
    fn downgrade_ansi16(self) -> Color {
        let Color::Rgb(red, green, blue) = self else {
            return self;
        };
        let max = red.max(green).max(blue);
        let min = red.min(green).min(blue);
        let chroma = max - min;
        let saturation = f32::from(chroma) / f32::from(max.max(1));
        if chroma < CHROMATIC_MIN_CHROMA || saturation < CHROMATIC_MIN_SATURATION {
            let gray = GRAYS
                .iter()
                .min_by_key(|(value, _)| value.abs_diff(max))
                .map(|(_, named)| *named)
                .unwrap_or(NamedColor::BrightWhite);
            return Color::Named(gray);
        }
        let hue = rgb_hue(red, green, blue, max, chroma);
        let (_, normal, bright) = HUE_FAMILIES
            .iter()
            .min_by_key(|(center, _, _)| {
                let distance = hue.abs_diff(*center);
                distance.min(360 - distance)
            })
            .copied()
            .unwrap_or((0, NamedColor::Red, NamedColor::BrightRed));
        Color::Named(if max >= 192 { bright } else { normal })
    }

    /// Downgrade a color to the capabilities of `mode`.
    fn downgrade(self, mode: ColorMode) -> Option<Color> {
        match mode {
            ColorMode::NoColor => None,
            ColorMode::Ansi16 => Some(self.downgrade_ansi16()),
            ColorMode::TrueColor | ColorMode::Ansi256 => Some(self),
        }
    }
}

impl Style {
    /// Downgrade colors for `mode`; attributes are preserved. `NoColor` drops
    /// both foreground and background.
    pub fn for_mode(self, mode: ColorMode) -> Self {
        Self {
            fg: self.fg.and_then(|color| color.downgrade(mode)),
            bg: self.bg.and_then(|color| color.downgrade(mode)),
            ..self
        }
    }
}
