//! Semantic theme registry: data plus resolution, no rendering (plan §28.1:
//! "Textual Theme → semantic color palette mapped to terminal capabilities").
//!
//! Roles are semantic; actual terminal mapping happens in the rendering lane.
//! [`ColorMode`] captures the floor a terminal must support and
//! [`Style::for_mode`] downgrades colors while keeping attributes.

mod color;
#[cfg(test)]
mod tests;

pub use color::{Color, ColorMode, NamedColor, Style};

/// Semantic style roles used by screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Primary,
    Secondary,
    Accent,
    Success,
    Warning,
    Danger,
    Muted,
    Text,
    Background,
    Surface,
    Border,
    Highlight,
}

impl Role {
    /// Every semantic role in index order.
    pub const ALL: [Self; ROLE_COUNT] = [
        Self::Primary,
        Self::Secondary,
        Self::Accent,
        Self::Success,
        Self::Warning,
        Self::Danger,
        Self::Muted,
        Self::Text,
        Self::Background,
        Self::Surface,
        Self::Border,
        Self::Highlight,
    ];

    /// Index into a theme's style table.
    pub fn index(self) -> usize {
        self as usize
    }
}

/// Number of semantic roles.
pub const ROLE_COUNT: usize = 12;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ThemeError {
    #[error("unknown theme: {0}")]
    Unknown(String),
}

/// A named palette of semantic styles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Theme {
    name: String,
    styles: Vec<Style>,
}

impl Theme {
    /// Create a theme with every role unset.
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), styles: vec![Style::new(); ROLE_COUNT] }
    }

    /// Theme name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Resolved style for `role`.
    pub fn style(&self, role: Role) -> Style {
        self.styles.get(role.index()).copied().unwrap_or_default()
    }

    /// Set the style for `role`.
    pub fn set_style(&mut self, role: Role, style: Style) {
        if let Some(slot) = self.styles.get_mut(role.index()) {
            *slot = style;
        }
    }
}

/// The app's default dark palette, matching the baseline Textual theme
/// (`wifit3-green-dark`): green primary, cyan secondary, warm warning, muted
/// text on a near-black green background.
pub fn builtin_wifit3_theme() -> Theme {
    let mut theme = Theme::new("wifit3-green-dark");
    theme.set_style(Role::Primary, Style::new().fg(Color::Rgb(0, 255, 136)).bold(true));
    theme.set_style(Role::Secondary, Style::new().fg(Color::Rgb(0, 200, 255)));
    theme.set_style(Role::Accent, Style::new().fg(Color::Rgb(0, 255, 136)));
    theme.set_style(Role::Success, Style::new().fg(Color::Rgb(0, 255, 136)).bold(true));
    theme.set_style(Role::Warning, Style::new().fg(Color::Rgb(255, 215, 95)));
    theme.set_style(Role::Danger, Style::new().fg(Color::Rgb(204, 102, 102)));
    theme.set_style(Role::Muted, Style::new().fg(Color::Rgb(122, 168, 138)));
    theme.set_style(Role::Text, Style::new().fg(Color::Rgb(216, 255, 232)));
    theme.set_style(Role::Background, Style::new().bg(Color::Rgb(5, 8, 5)));
    theme.set_style(Role::Surface, Style::new().bg(Color::Rgb(11, 18, 11)));
    theme.set_style(Role::Border, Style::new().fg(Color::Rgb(31, 95, 63)));
    theme.set_style(
        Role::Highlight,
        Style::new().fg(Color::Rgb(216, 255, 232)).bg(Color::Rgb(22, 51, 34)),
    );
    theme
}

/// Colorless fallback: defaults with no colors, only primary emphasis. Keeps
/// every role resolvable on monochrome terminals.
pub fn builtin_plain_theme() -> Theme {
    let mut theme = Theme::new("plain");
    theme.set_style(Role::Primary, Style::new().bold(true));
    theme
}

/// Registry of themes with an active theme and semantic lookup.
#[derive(Debug, Clone)]
pub struct ThemeRegistry {
    themes: Vec<Theme>,
    active: usize,
}

impl Default for ThemeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ThemeRegistry {
    /// Create a registry with the built-in `wifit3-green-dark` theme active.
    pub fn new() -> Self {
        let mut registry = Self { themes: Vec::new(), active: 0 };
        registry.register(builtin_wifit3_theme());
        registry
    }

    /// Register a theme, replacing one with the same name. The first registered
    /// theme becomes active when the registry was empty.
    pub fn register(&mut self, theme: Theme) {
        if let Some(existing) =
            self.themes.iter_mut().find(|candidate| candidate.name == theme.name)
        {
            *existing = theme;
            return;
        }
        if self.themes.is_empty() {
            self.active = 0;
        }
        self.themes.push(theme);
    }

    /// Make `name` active.
    pub fn set_active(&mut self, name: &str) -> Result<(), ThemeError> {
        let index = self
            .themes
            .iter()
            .position(|theme| theme.name == name)
            .ok_or_else(|| ThemeError::Unknown(name.to_owned()))?;
        self.active = index;
        Ok(())
    }

    /// The active theme.
    pub fn active(&self) -> &Theme {
        &self.themes[self.active]
    }

    /// Look up any theme by name.
    pub fn get(&self, name: &str) -> Option<&Theme> {
        self.themes.iter().find(|theme| theme.name == name)
    }

    /// Resolve a role in the active theme.
    pub fn resolve(&self, role: Role) -> Style {
        self.active().style(role)
    }

    /// Resolve a role and downgrade it to `mode`.
    pub fn resolve_for_mode(&self, role: Role, mode: ColorMode) -> Style {
        self.active().style(role).for_mode(mode)
    }
}
