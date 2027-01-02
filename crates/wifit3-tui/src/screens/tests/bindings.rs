//! Binding-action coverage gate (plan §28.3: "all keyboard shortcuts /
//! context bindings tested"). Verifies every screen-scoped binding is
//! non-empty, namespaced under the screen id, key-unique, and resolves
//! through the keymap back to its action. The transient focus modal
//! bindings are exercised functionally by the runtime modal tests; handler
//! coverage per binding is tracked in `crates/wifit3-tui/PARITY.md`.

use super::*;

use crate::events::Key;
use crate::focus::KeyMap;
use crate::screen::Screen;

/// The four screens that register screen-scoped bindings, paired with their
/// binding tables. `bindings()` returns a `'static` const slice, so the
/// screen instances can be dropped immediately.
fn binding_screens() -> Vec<(&'static str, &'static [(Key, &'static str)])> {
    let splash = SplashScreen::new();
    let scanner = ScannerScreen::new();
    let focus = FocusScreen::new();
    let vault = VaultScreen::new();
    vec![
        ("splash", splash.bindings()),
        ("scanner", scanner.bindings()),
        ("focus", focus.bindings()),
        ("vault", vault.bindings()),
    ]
}

#[test]
fn every_binding_is_namespaced_nonempty_and_key_unique() {
    for (screen_id, bindings) in binding_screens() {
        let prefix = format!("{screen_id}:");
        let mut seen_keys = std::collections::HashSet::new();
        assert!(!bindings.is_empty(), "{screen_id}: screen registers no bindings");
        for &(key, action) in bindings {
            assert!(!action.is_empty(), "{screen_id}: empty action for {key:?}");
            assert!(
                action.starts_with(&prefix),
                "{screen_id}: action {action:?} does not start with {prefix:?}"
            );
            assert!(seen_keys.insert(key), "{screen_id}: duplicate key {key:?} would fail to bind");
        }
    }
}

#[test]
fn keymap_resolves_every_screen_binding_to_its_action() {
    for (screen_id, bindings) in binding_screens() {
        let mut keymap = KeyMap::new();
        for &(key, action) in bindings {
            keymap.bind(key, Some(screen_id), action).expect("bindings are key-unique");
        }
        let scopes = [screen_id.to_string()];
        for &(key, action) in bindings {
            assert_eq!(
                keymap.lookup(key, &scopes),
                Some(action),
                "{screen_id}: key {key:?} should resolve to {action:?}"
            );
        }
    }
}
