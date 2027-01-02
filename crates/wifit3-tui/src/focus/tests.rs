//! Focus tree and keymap tests.

use super::*;
use crate::events::Key;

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

fn tree_with_dialog() -> FocusTree {
    let mut tree = tree();
    tree.add_owned("ok", "root", true, Some("dialog")).expect("ok");
    tree.add_owned("cancel", "root", true, Some("dialog")).expect("cancel");
    tree
}

#[test]
fn modal_trap_cycles_only_modal_controls_and_restores_invoker() {
    let mut tree = tree_with_dialog();
    tree.set_current("detail").expect("invoker");
    assert_eq!(tree.focusable_order(), vec!["list", "row-1", "row-2", "detail"]);

    assert!(tree.begin_modal("dialog"));
    assert_eq!(tree.trap(), Some("dialog"));
    assert_eq!(tree.current(), Some("ok"));
    assert_eq!(tree.move_focus(FocusDir::Next).as_deref(), Some("cancel"));
    assert_eq!(tree.move_focus(FocusDir::Next), None, "no wrap inside modal");
    assert_eq!(tree.move_focus(FocusDir::Prev).as_deref(), Some("ok"));
    assert_eq!(
        tree.set_current("list").expect_err("outside trap"),
        FocusError::Trapped("list".to_owned())
    );
    assert_eq!(tree.focusable_order(), vec!["ok", "cancel"]);

    tree.end_modal(Some("detail"), None);
    assert_eq!(tree.trap(), None);
    assert_eq!(tree.current(), Some("detail"));
    assert_eq!(tree.focusable_order(), vec!["list", "row-1", "row-2", "detail"]);
}

#[test]
fn nested_modals_trap_and_unwind_to_the_invoker() {
    let mut tree = tree_with_dialog();
    tree.add_owned("yes", "root", true, Some("confirm")).expect("yes");
    tree.add_owned("no", "root", true, Some("confirm")).expect("no");
    tree.set_current("row-1").expect("invoker");

    assert!(tree.begin_modal("dialog"));
    tree.set_current("cancel").expect("dialog control");
    assert!(tree.begin_modal("confirm"));
    assert_eq!(tree.trap(), Some("confirm"));
    assert_eq!(tree.current(), Some("yes"));

    tree.end_modal(Some("cancel"), Some("dialog"));
    assert_eq!(tree.trap(), Some("dialog"));
    assert_eq!(tree.current(), Some("cancel"));

    tree.end_modal(Some("row-1"), None);
    assert_eq!(tree.trap(), None);
    assert_eq!(tree.current(), Some("row-1"));
}

#[test]
fn modal_without_owned_controls_leaves_focus_and_trap_unchanged() {
    let mut tree = tree();
    tree.set_current("list").expect("list");
    assert!(!tree.begin_modal("plain"));
    assert_eq!(tree.trap(), None);
    assert_eq!(tree.current(), Some("list"));
}
