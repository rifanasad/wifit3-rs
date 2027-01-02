//! Event-pump tests: the pure crossterm→runtime conversion and the scripted
//! pump behaviours (forwarding, timeout continuation, error stop,
//! channel-close stop) — all headless.

use super::*;
use crate::events::{Event, Key, KeyEvent};
use std::collections::VecDeque;
use std::sync::mpsc;

use crossterm::event::{Event as CtEvent, KeyCode, KeyEvent as CtKeyEvent, KeyModifiers};

fn ck(code: KeyCode) -> CtEvent {
    CtEvent::Key(CtKeyEvent::new(code, KeyModifiers::NONE))
}

#[test]
fn converts_plain_and_modified_keys() {
    assert_eq!(
        crossterm_to_event(ck(KeyCode::Char('v'))),
        Some(Event::Key(KeyEvent::new(Key::Char('v'))))
    );
    let ctrl_q = CtEvent::Key(CtKeyEvent::new(KeyCode::Char('q'), KeyModifiers::CONTROL));
    assert_eq!(crossterm_to_event(ctrl_q), Some(Event::Key(KeyEvent::new(Key::Ctrl('q')))));
    let alt_x = CtEvent::Key(CtKeyEvent::new(KeyCode::Char('x'), KeyModifiers::ALT));
    assert_eq!(crossterm_to_event(alt_x), Some(Event::Key(KeyEvent::new(Key::Alt('x')))));
    assert_eq!(crossterm_to_event(ck(KeyCode::Enter)), Some(Event::Key(KeyEvent::new(Key::Enter))));
    assert_eq!(crossterm_to_event(ck(KeyCode::Esc)), Some(Event::Key(KeyEvent::new(Key::Esc))));
    assert_eq!(crossterm_to_event(ck(KeyCode::Tab)), Some(Event::Key(KeyEvent::new(Key::Tab))));
    assert_eq!(crossterm_to_event(ck(KeyCode::F(5))), Some(Event::Key(KeyEvent::new(Key::F(5)))));
    assert_eq!(crossterm_to_event(ck(KeyCode::Up)), Some(Event::Key(KeyEvent::new(Key::Up))));
    assert_eq!(
        crossterm_to_event(ck(KeyCode::PageDown)),
        Some(Event::Key(KeyEvent::new(Key::PageDown)))
    );
}

#[test]
fn maps_resize_columns_to_width_and_drops_unmappable() {
    // crossterm carries (columns, rows); the runtime carries width/height.
    assert_eq!(
        crossterm_to_event(CtEvent::Resize(80, 24)),
        Some(Event::Resize { width: 80, height: 24 })
    );
    assert_eq!(crossterm_to_event(ck(KeyCode::Null)), None);
    assert_eq!(crossterm_to_event(CtEvent::Paste("p".to_string())), None);
}

/// Scripted poller: one queued result per poll; `Ok(None)` = timeout tick.
struct ScriptedPoller {
    steps: VecDeque<io::Result<Option<Event>>>,
}

impl ScriptedPoller {
    fn new(steps: Vec<io::Result<Option<Event>>>) -> Self {
        Self { steps: steps.into() }
    }
}

impl EventPoller for ScriptedPoller {
    fn poll(&mut self, _timeout: Duration) -> io::Result<Option<Event>> {
        match self.steps.pop_front() {
            Some(result) => result,
            None => Err(io::Error::other("script exhausted")),
        }
    }
}

fn key_event(ch: char) -> Event {
    Event::Key(KeyEvent::new(Key::Char(ch)))
}

#[test]
fn pump_forwards_events_and_continues_across_timeouts() {
    let (tx, rx) = mpsc::sync_channel(8);
    let poller = ScriptedPoller::new(vec![
        Ok(None),
        Ok(Some(key_event('a'))),
        Ok(None),
        Ok(Some(key_event('b'))),
        Err(io::Error::other("stop")),
    ]);
    let pump_tx = tx.clone();
    let handle = spawn_event_pump(poller, pump_tx, Duration::from_millis(1));
    assert_eq!(rx.recv_timeout(Duration::from_secs(2)).expect("first"), key_event('a'));
    assert_eq!(rx.recv_timeout(Duration::from_secs(2)).expect("second"), key_event('b'));
    handle.join().expect("pump stops on poll error");
    drop(tx);
}

#[test]
fn pump_stops_when_the_runtime_closes_the_channel() {
    // A tiny channel plus an always-ready poller: the pump buffers two
    // events, blocks on the third, and the test's `drop(rx)` turns that
    // block into the send error that ends the loop.
    let (tx, rx) = mpsc::sync_channel(2);
    let poller = ScriptedPoller::new(
        std::iter::repeat_with(|| Ok(Some(key_event('z')))).take(1_000_000).collect(),
    );
    let pump_tx = tx.clone();
    let handle = spawn_event_pump(poller, pump_tx, Duration::from_millis(1));
    assert_eq!(rx.recv_timeout(Duration::from_secs(2)).expect("first"), key_event('z'));
    drop(rx);
    handle.join().expect("pump exits when the channel closes");
    drop(tx);
}
