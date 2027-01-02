use super::*;
use std::cell::RefCell;
use std::rc::Rc;

#[test]
fn config_default_and_nickname() {
    let config = Config::default();
    assert_eq!(config.theme, "textual-dark");
    assert_eq!(config.scanner_sort_delay, 2.0);
    let mut config = Config::default();
    config.set_nickname("AA:BB:CC:DD:EE:FF", "Nick");
    assert_eq!(config.nickname("aa:bb:cc:dd:ee:ff"), Some("Nick"));
    config.set_nickname("AA:BB:CC:DD:EE:FF", "");
    assert!(config.nickname("aa:bb:cc:dd:ee:ff").is_none());
}

#[test]
fn toml_roundtrip() {
    let config = Config::default();
    let text = config.to_toml();
    assert!(text.contains("theme = 'textual-dark'"));
    let parsed = Config::from_toml(&text).expect("parse");
    assert_eq!(parsed, config);
}

#[test]
fn store_roundtrip() {
    let config = Config::default();
    let store = RecordingStore {
        path: "mem".to_string(),
        written: Rc::new(RefCell::new(None)),
        fail_write: None,
        content: None,
    };
    let config_to_save = config.clone();
    config_to_save.save_with(&store).unwrap();
    let written = store.written.borrow();
    assert!(written.is_some());
    let loaded_store = RecordingStore {
        path: "mem".to_string(),
        written: Rc::new(RefCell::new(None)),
        fail_write: None,
        content: written.clone(),
    };
    let loaded = Config::load_with(&loaded_store).unwrap();
    assert_eq!(loaded, config);
}

#[test]
fn load_missing_file_returns_default() {
    let store = MemoryConfigStore {
        path: "missing.toml".to_string(),
        content: None,
        fail_read: None,
        fail_write: None,
    };
    let config = Config::load_with(&store).unwrap();
    assert_eq!(config.theme, "textual-dark");
}
