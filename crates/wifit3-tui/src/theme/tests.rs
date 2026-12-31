//! Theme, registry and color downgrade tests.

use super::*;

#[test]
fn default_theme_is_the_app_palette() {
    let registry = ThemeRegistry::new();
    assert_eq!(registry.active().name(), "wifit3-green-dark");
    assert_eq!(registry.resolve(Role::Primary).fg, Some(Color::Rgb(0, 255, 136)));
    assert_eq!(registry.resolve(Role::Background).bg, Some(Color::Rgb(5, 8, 5)));
    assert_eq!(registry.resolve(Role::Text).fg, Some(Color::Rgb(216, 255, 232)));
    assert!(registry.get("plain").is_none());
}

#[test]
fn theme_switch_and_unknown_error() {
    let mut registry = ThemeRegistry::new();
    registry.register(builtin_plain_theme());
    assert_eq!(registry.active().name(), "wifit3-green-dark");
    assert!(registry.set_active("plain").is_ok());
    assert_eq!(registry.active().name(), "plain");
    assert_eq!(registry.resolve(Role::Primary).fg, None);
    assert_eq!(
        registry.set_active("missing").expect_err("unknown theme"),
        ThemeError::Unknown("missing".to_owned())
    );
}

#[test]
fn no_color_strips_colors_but_keeps_attributes() {
    let mut registry = ThemeRegistry::new();
    registry.register(builtin_plain_theme());
    registry.set_active("wifit3-green-dark").expect("switch");
    let style = registry.resolve_for_mode(Role::Primary, ColorMode::NoColor);
    assert_eq!(style.fg, None);
    assert_eq!(style.bg, None);
    assert!(style.bold);
}

#[test]
fn ansi16_quantizes_rgb_to_named() {
    let mut registry = ThemeRegistry::new();
    registry.register(builtin_plain_theme());
    registry.set_active("wifit3-green-dark").expect("switch");
    let style = registry.resolve_for_mode(Role::Primary, ColorMode::Ansi16);
    assert_eq!(style.fg, Some(Color::Named(NamedColor::BrightCyan)));
    let danger = registry.resolve_for_mode(Role::Danger, ColorMode::Ansi16);
    assert_eq!(danger.fg, Some(Color::Named(NamedColor::BrightRed)));
    let warning = registry.resolve_for_mode(Role::Warning, ColorMode::Ansi16);
    assert_eq!(warning.fg, Some(Color::Named(NamedColor::BrightYellow)));
    let text = registry.resolve_for_mode(Role::Text, ColorMode::Ansi16);
    assert_eq!(text.fg, Some(Color::Named(NamedColor::BrightWhite)));
    let border = registry.resolve_for_mode(Role::Border, ColorMode::Ansi16);
    assert_eq!(border.fg, Some(Color::Named(NamedColor::Green)));
}

#[test]
fn ansi256_keeps_rgb() {
    let registry = ThemeRegistry::new();
    let style = registry.resolve_for_mode(Role::Warning, ColorMode::Ansi256);
    assert_eq!(style.fg, Some(Color::Rgb(255, 215, 95)));
}

#[test]
fn plain_theme_is_colorless_but_emphasizes_primary() {
    let theme = builtin_plain_theme();
    assert_eq!(theme.style(Role::Text), Style::new());
    assert!(theme.style(Role::Primary).bold);
    assert_eq!(theme.style(Role::Primary).fg, None);
}
