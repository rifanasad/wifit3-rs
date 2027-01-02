//! Terminal event pump (plan §11.2 increment 3): converts crossterm terminal
//! events into the runtime's typed channel. The polling seam
//! ([`EventPoller`]) keeps the pump fully testable headlessly (scripted
//! fakes in `tests`); [`CrosstermEventPoller`] is the real implementation.
//!
//! The pump is a producer for the same bounded channel the headless tests
//! fill by hand: it forwards key/resize events until the runtime drops its
//! receiver (session end) or terminal polling fails.

use std::io;
use std::sync::mpsc::SyncSender;
use std::thread::JoinHandle;
use std::time::Duration;

use crate::events::{Event, Key, KeyEvent};

#[cfg(test)]
mod tests;

/// One terminal event per call; `Ok(None)` means "timed out, keep polling".
pub trait EventPoller {
    /// Wait up to `timeout` for the next terminal event.
    fn poll(&mut self, timeout: Duration) -> io::Result<Option<Event>>;
}

/// The real poller: crossterm's blocking-with-timeout event read.
#[derive(Debug, Default, Clone, Copy)]
pub struct CrosstermEventPoller;

impl EventPoller for CrosstermEventPoller {
    fn poll(&mut self, timeout: Duration) -> io::Result<Option<Event>> {
        use crossterm::event::{poll, read};
        if poll(timeout)? {
            // A malformed/unmappable read yields None for this tick; the
            // pump simply keeps polling (the terminal state is unaffected).
            Ok(read().ok().and_then(crossterm_to_event))
        } else {
            Ok(None)
        }
    }
}

/// Pure conversion: crossterm event → runtime event. `None` for events the
/// runtime contract does not carry yet (paste, focus gained/lost, mouse).
pub fn crossterm_to_event(event: crossterm::event::Event) -> Option<Event> {
    match event {
        crossterm::event::Event::Key(key) => Some(Event::Key(KeyEvent::new(convert_key(&key)?))),
        // crossterm carries (columns, rows); the runtime carries width/height.
        crossterm::event::Event::Resize(columns, rows) => {
            Some(Event::Resize { width: columns, height: rows })
        }
        _ => None,
    }
}

/// Map one crossterm key to the crate's flat `Key` (modifiers already baked
/// in). Unmappable codes (Null, lock indicators, unidentified) yield `None`.
fn convert_key(key: &crossterm::event::KeyEvent) -> Option<Key> {
    use crossterm::event::{KeyCode, KeyModifiers};
    let code = match key.code {
        KeyCode::Char(c) => {
            return Some(if key.modifiers.contains(KeyModifiers::CONTROL) {
                Key::Ctrl(c)
            } else if key.modifiers.contains(KeyModifiers::ALT) {
                Key::Alt(c)
            } else {
                Key::Char(c)
            });
        }
        KeyCode::Enter => Key::Enter,
        KeyCode::Esc => Key::Esc,
        KeyCode::Tab => Key::Tab,
        KeyCode::BackTab => Key::BackTab,
        KeyCode::Backspace => Key::Backspace,
        KeyCode::Delete => Key::Delete,
        KeyCode::Insert => Key::Insert,
        KeyCode::Left => Key::Left,
        KeyCode::Right => Key::Right,
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::Home => Key::Home,
        KeyCode::End => Key::End,
        KeyCode::PageUp => Key::PageUp,
        KeyCode::PageDown => Key::PageDown,
        KeyCode::F(n) => Key::F(n),
        _ => return None,
    };
    Some(code)
}

/// Spawn the pump thread: poll → forward until the event channel closes
/// (the runtime dropped its receiver) or polling fails. The handle lets
/// callers join the thread at session end.
pub fn spawn_event_pump<P>(
    poller: P,
    sender: SyncSender<Event>,
    timeout: Duration,
) -> JoinHandle<()>
where
    P: EventPoller + Send + 'static,
{
    std::thread::spawn(move || {
        let mut poller = poller;
        loop {
            match poller.poll(timeout) {
                Ok(Some(event)) => {
                    if sender.send(event).is_err() {
                        break; // runtime gone — session over
                    }
                }
                Ok(None) => {}
                Err(_) => break, // terminal I/O failed — stop producing
            }
        }
    })
}
