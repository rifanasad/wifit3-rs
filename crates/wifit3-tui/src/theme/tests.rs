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

#[test]
fn every_role_resolves_on_colorless_and_16_color_terminals() {
    let registry = ThemeRegistry::new();
    assert_eq!(Role::ALL.len(), ROLE_COUNT);
    for role in Role::ALL {
        let plain = registry.resolve_for_mode(role, ColorMode::NoColor);
        assert_eq!(plain.fg, None, "{role:?} keeps no fg without color");
        assert_eq!(plain.bg, None, "{role:?} keeps no bg without color");
        let ansi = registry.resolve_for_mode(role, ColorMode::Ansi16);
        if let Some(color) = ansi.fg {
            assert!(matches!(color, Color::Named(_)), "{role:?} quantizes fg to ANSI16");
        }
        if let Some(color) = ansi.bg {
            assert!(matches!(color, Color::Named(_)), "{role:?} quantizes bg to ANSI16");
        }
    }
    let mut plain_registry = ThemeRegistry::new();
    plain_registry.register(builtin_plain_theme());
    plain_registry.set_active("plain").expect("plain");
    for role in Role::ALL {
        let style = plain_registry.resolve(role);
        assert_eq!(style.fg, None);
        assert_eq!(style.bg, None);
    }
}

#[test]
fn status_is_conveyed_by_text_not_color_alone() {
    use crate::screens::{DeviceRow, DeviceState};
    use crate::widgets::{ToastLevel, ToastQueue};

    let statuses: Vec<String> = [
        DeviceState::Ready,
        DeviceState::NeedsSetup,
        DeviceState::Busy,
        DeviceState::Error("permission denied".to_owned()),
    ]
    .into_iter()
    .map(|state| DeviceRow::new("dev", state).status())
    .collect();
    assert_eq!(statuses, vec!["ready", "needs setup", "busy", "error: permission denied"]);

    let mut toasts = ToastQueue::new(4);
    for level in [ToastLevel::Info, ToastLevel::Success, ToastLevel::Warning, ToastLevel::Error] {
        toasts.push(level, "disk full", None);
    }
    let lines = toasts.snapshot_lines();
    assert_eq!(lines.len(), 4);
    assert!(lines.iter().all(|line| line.contains("disk full")));
    for prefix in ["[info]", "[success]", "[warning]", "[error]"] {
        assert!(lines.iter().any(|line| line.starts_with(prefix)), "{prefix} label present");
    }
}
