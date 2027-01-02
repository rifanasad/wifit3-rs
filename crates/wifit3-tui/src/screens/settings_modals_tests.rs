use super::*;
use crate::screens::settings_config::{Config, RecordingStore};
use std::cell::RefCell;
use std::rc::Rc;

#[test]
fn sorted_themes_orders_wifit3_first() {
    let themes = vec![
        ("dark".to_string(), true),
        ("wifit3-theme".to_string(), true),
        ("light".to_string(), false),
    ];
    let sorted = sorted_themes(&themes);
    assert_eq!(sorted[0], "wifit3-theme");
}

#[test]
fn auto_crack_options_and_tool_checks() {
    let options = auto_crack_options();
    assert_eq!(options[0], ("Off".to_string(), String::new()));
    let config = Config::default();
    assert!(auto_crack_tool(&config, ToolName::CpuCrack));
    assert!(!auto_crack_tool(&config, ToolName::Hashcat));
    assert!(!auto_crack_tool(&config, ToolName::Hashtopolis));
}

#[test]
fn preferences_modal_save_persists_changes() {
    let config = Config::default();
    let themes = vec![("textual-dark".to_string(), true)];
    let mut modal = PreferencesModal::new(&config, themes);
    assert!(modal.configure_button_visible());
    modal.set_save_pcap(false);
    modal.select_sort_delay(1.0);
    let store = RecordingStore {
        path: "mem".to_string(),
        written: Rc::new(RefCell::new(None)),
        fail_write: None,
        content: None,
    };
    modal.save(&store);
    assert!(modal.dismissed());
    let saved = modal.saved_config().expect("saved config");
    assert!(!saved.save_pcap);
    assert_eq!(saved.scanner_sort_delay, 1.0);
}

#[test]
fn nickname_modal_save_and_cancel() {
    let config = Config::default();
    let mut modal = NicknameModal::new(&config, Some("Home"), "aa:bb:cc:dd:ee:ff");
    assert_eq!(modal.network_text(), "Home");
    modal.set_value("  Nick  ");
    let store = RecordingStore {
        path: "mem".to_string(),
        written: Rc::new(RefCell::new(None)),
        fail_write: None,
        content: None,
    };
    assert!(modal.save(&store));
    assert_eq!(modal.outcome(), Some(true));
    assert_eq!(modal.config().nickname("aa:bb:cc:dd:ee:ff"), Some("Nick"));
    let mut other = NicknameModal::new(&Config::default(), None, "aa:bb:cc:dd:ee:ff");
    other.set_value("X");
    assert!(!other.cancel());
    assert_eq!(other.outcome(), Some(false));
}
