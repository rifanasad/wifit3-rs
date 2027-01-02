use super::*;
use wifit3_types::CaptureType;

#[test]
fn load_state_key_rows_toggle_copy_and_delete() {
    let mut state = ApState { bssid: "aa:bb:cc:dd:ee:ff".to_string(), ..Default::default() };
    state.keys.push(Key::new(CaptureType::WpaPsk, "hunter22"));
    let mut view = CaptureDetailView::new();
    view.set_now(0);
    view.load("aa:bb:cc:dd:ee:ff", Some("Home"), Some(state), Vec::new());
    assert_eq!(view.bssid(), "aa:bb:cc:dd:ee:ff");
    assert!(view.state().is_some());
    assert_eq!(view.status_text(), "NOT CRACKED");
    let rows = view.key_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].key_text, "hunter22");
    assert!(!rows[0].expanded);
    let key = view.state().unwrap().keys[0].clone();
    assert!(!view.history_expanded(&key));
    view.toggle_key(&key.id());
    assert!(view.history_expanded(&key));
    assert_eq!(
        view.copy_key(&key.id()),
        Some(("hunter22".to_string(), "Copied to clipboard".to_string()))
    );
    assert_eq!(view.clipboard(), Some("hunter22"));
    let copied = view.delete_key(&key.id());
    assert!(copied.is_some());
    assert!(view.pending_delete().is_some());
}
