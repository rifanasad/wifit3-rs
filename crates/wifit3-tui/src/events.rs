//! Typed runtime events and the bounded event channel.
//!
//! The terminal backend and the headless backend both feed the same channel, so
//! the runtime sees one event vocabulary independent of the terminal library
//! (ADR-0003 seam: rendering/terminal I/O arrive later and map onto these
//! variants). Producers never touch handler state directly; the runtime
//! dispatches every event on its own thread (ADR-0002: std threads only).

use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

use crate::modal::{ModalId, ModalOutcome};

/// Stable name of an app action, e.g. `"quit"` or `"campaign:wep"`.
pub type ActionId = String;

/// A normalized keyboard key.
///
/// Ctrl/Alt are encoded in the key itself (`Ctrl(c)`, `Alt(c)`); `Char(c)` is
/// the literal character (so shifted characters arrive as their uppercase
/// form, matching binding strings such as `"ctrl+p"` / `"v"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Tab,
    BackTab,
    Backspace,
    Delete,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    F(u8),
    Ctrl(char),
    Alt(char),
}

/// A keyboard event. Deliberately flat: the key already carries its modifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyEvent {
    pub key: Key,
}

impl KeyEvent {
    /// Wrap a key.
    #[must_use]
    pub fn new(key: Key) -> Self {
        Self { key }
    }
}

/// Navigation intent for [`crate::router::ScreenRouter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Navigation {
    /// Push a screen onto the stack.
    Push(&'static str),
    /// Pop the current screen, keeping the root.
    Pop,
    /// Replace the current screen without changing the stack depth.
    Replace(&'static str),
}

/// Central tick. The runtime emits one tick per `tick_interval`; handlers map
/// it to their own sub-intervals (for example every N ticks) because Textual
/// runs several `set_interval` timers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tick {
    /// Monotonic tick id (starts at 1).
    pub id: u64,
    /// Time elapsed since the previous tick.
    pub elapsed: Duration,
}

/// Runtime event. `ModalResult` is produced internally by the runtime from the
/// modal result channel; external producers should use the other variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Key(KeyEvent),
    Tick(Tick),
    Action(ActionId),
    Navigation(Navigation),
    ModalResult { modal: ModalId, outcome: ModalOutcome },
    Resize { width: u16, height: u16 },
}

/// Default capacity of the runtime event channel.
pub const DEFAULT_EVENT_CAPACITY: usize = 64;

/// Create the bounded typed event channel.
///
/// Backpressure policy: the channel is bounded and never drops events.
/// `SyncSender::send` blocks when the buffer is full, throttling producers;
/// `try_send` returns `TrySendError::Full` for non-blocking producers. The
/// runtime drains the channel non-blocking on every step, so a slow presentation
/// cannot grow the buffer without bound. Callers that must not block should use
/// `try_send` and handle `Full` explicitly (coalesce or pause the producer).
pub fn event_channel(capacity: usize) -> (SyncSender<Event>, Receiver<Event>) {
    assert!(capacity > 0, "event channel capacity must be greater than zero");
    sync_channel(capacity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_variants_are_copy_and_comparable() {
        let key = Key::Ctrl('c');
        let copy = key;
        assert_eq!(key, copy);
        assert_eq!(KeyEvent::new(Key::Esc).key, Key::Esc);
        assert_ne!(Key::Char('a'), Key::Char('b'));
    }

    #[test]
    fn navigation_variants_carry_static_screen_ids() {
        assert_eq!(Navigation::Push("scanner"), Navigation::Push("scanner"));
        assert_eq!(Navigation::Pop, Navigation::Pop);
        assert_eq!(Navigation::Replace("focus"), Navigation::Replace("focus"));
    }

    #[test]
    fn event_carries_payloads() {
        assert_eq!(Event::Action("quit".to_owned()), Event::Action("quit".to_owned()));
        let tick = Tick { id: 7, elapsed: Duration::from_millis(250) };
        assert_eq!(tick.id, 7);
    }

    #[test]
    fn channel_is_bounded_and_try_send_reports_full() {
        let (tx, rx) = event_channel(2);
        tx.send(Event::Action("a".to_owned())).expect("first");
        tx.send(Event::Action("b".to_owned())).expect("second");
        assert!(matches!(
            tx.try_send(Event::Action("c".to_owned())),
            Err(std::sync::mpsc::TrySendError::Full(_))
        ));
        assert_eq!(rx.try_recv(), Ok(Event::Action("a".to_owned())));
        assert_eq!(rx.try_recv(), Ok(Event::Action("b".to_owned())));
        assert!(matches!(rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)));
    }

    #[test]
    fn channel_disconnect_is_reported() {
        let (tx, rx) = event_channel(4);
        drop(tx);
        assert!(matches!(rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Disconnected)));
    }

    #[test]
    #[should_panic(expected = "capacity must be greater than zero")]
    fn zero_capacity_is_rejected() {
        let _ = event_channel(0);
    }
}
