//! Focus tree and keymap tests.

use super::*;

fn tree() -> FocusTree {
    let mut tree = FocusTree::new("root");
    tree.add("list", "root", true).expect("list");
    tree.add("detail", "root", true).expect("detail");
    tree.add("row-1", "list", true).expect("row-1");
    tree.add("row-2", "list", true).expect("row-2");
    tree.add("hint", "root", false).expect("hint");
    tree
}

#[test]
fn traversal_is_preorder_and_stops_at_ends() {
    let mut tree = tree();
    assert_eq!(tree.focusable_order(), vec!["list", "row-1", "row-2", "detail"]);
    tree.set_current("list").expect("set");
    assert_eq!(tree.move_focus(FocusDir::Next).as_deref(), Some("row-1"));
    assert_eq!(tree.move_focus(FocusDir::Next).as_deref(), Some("row-2"));
    assert_eq!(tree.move_focus(FocusDir::Next).as_deref(), Some("detail"));
    assert_eq!(tree.move_focus(FocusDir::Next), None);
    assert_eq!(tree.current(), Some("detail"));
    assert_eq!(tree.move_focus(FocusDir::Prev).as_deref(), Some("row-2"));
    assert_eq!(tree.move_focus(FocusDir::Prev).as_deref(), Some("row-1"));
    assert_eq!(tree.move_focus(FocusDir::Prev).as_deref(), Some("list"));
    assert_eq!(tree.move_focus(FocusDir::Prev), None);
    assert_eq!(tree.current(), Some("list"));
}

#[test]
fn focus_errors_are_typed() {
    let mut tree = tree();
    assert_eq!(
        tree.set_current("hint").expect_err("not focusable"),
        FocusError::NotFocusable("hint".to_owned())
    );
    assert_eq!(
        tree.set_current("missing").expect_err("unknown"),
        FocusError::Unknown("missing".to_owned())
    );
    assert_eq!(
        tree.add("list", "root", true).expect_err("duplicate"),
        FocusError::Duplicate("list".to_owned())
    );
    assert_eq!(
        tree.add("x", "missing", true).expect_err("missing parent"),
        FocusError::MissingParent("missing".to_owned())
    );
    assert_eq!(tree.move_focus(FocusDir::Next), None);
}

#[test]
fn keymap_precedence_is_modal_focus_screen_global() {
    let mut keys = KeyMap::new();
    keys.bind(Key::Char('j'), None, "global-down").expect("global");
    keys.bind(Key::Char('j'), Some("list"), "list-down").expect("list");
    keys.bind(Key::Char('j'), Some("modal"), "modal-down").expect("modal");
    let scopes = vec!["modal".to_owned(), "list".to_owned(), "screen".to_owned()];
    assert_eq!(keys.lookup(Key::Char('j'), &scopes), Some("modal-down"));
    let scopes = vec!["list".to_owned(), "screen".to_owned()];
    assert_eq!(keys.lookup(Key::Char('j'), &scopes), Some("list-down"));
    assert_eq!(keys.lookup(Key::Char('j'), &["screen".to_owned()]), Some("global-down"));
    assert_eq!(keys.lookup(Key::Char('k'), &scopes), None);
}

#[test]
fn duplicate_binding_is_rejected_and_removal_works() {
    let mut keys = KeyMap::new();
    keys.bind(Key::Enter, None, "ok").expect("first");
    assert_eq!(
        keys.bind(Key::Enter, None, "again").expect_err("duplicate"),
        BindError::Duplicate { key: Key::Enter, scope: None }
    );
    assert!(keys.remove(Key::Enter, None));
    assert!(!keys.remove(Key::Enter, None));
    assert_eq!(keys.lookup(Key::Enter, &[]), None);
    assert_eq!(keys.bindings().len(), 0);
}
