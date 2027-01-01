//! Modal stack with a per-modal result channel (plan §28.1: "modal stack with
//! typed result channel").
//!
//! Modals are keyed by a static id (`&'static str`) for now; the stack keeps
//! the last pushed modal on top. Results travel over a single-shot channel and
//! are consumed by [`crate::runtime::AppRuntime`] as
//! [`crate::events::Event::ModalResult`]. Dynamic ids are a documented seam:
//! callers should prefer stable ids so result delivery stays deterministic.

use std::sync::mpsc::{Receiver, Sender, channel};

use crate::focus::FocusId;

/// Identifier of a pushed modal. Static ids keep result delivery deterministic;
/// dynamic ids must be interned by the caller (seam documented above).
pub type ModalId = &'static str;

/// Typed result of a modal interaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModalOutcome {
    /// The modal was submitted with a payload (text, selection, path, ...).
    Submitted(String),
    /// The modal was cancelled or dismissed without a result.
    Cancelled,
    /// The modal failed validation or execution; the message is user-facing.
    Failed { message: String },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ModalError {
    #[error("modal {0} is already open")]
    AlreadyOpen(ModalId),
    #[error("modal {0} is not on the stack")]
    NotFound(ModalId),
    #[error("modal {0} already has a result")]
    AlreadyResolved(ModalId),
    #[error("modal {0} result channel is closed")]
    Gone(ModalId),
}

/// A modal result removed from the stack, carrying the focus id that opened
/// the modal so the runtime can restore focus to the invoker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModalDelivery {
    pub modal: ModalId,
    pub outcome: ModalOutcome,
    pub invoker: Option<FocusId>,
}

#[derive(Debug)]
struct ModalEntry {
    id: ModalId,
    tx: Option<Sender<ModalOutcome>>,
    rx: Receiver<ModalOutcome>,
    invoker: Option<FocusId>,
}

/// Last-in-first-out stack of modal result channels.
#[derive(Debug, Default)]
pub struct ModalStack {
    entries: Vec<ModalEntry>,
}

impl ModalStack {
    /// Create an empty modal stack.
    pub fn new() -> Self {
        Self::default()
    }

    /// Push `id` on top without a recorded invoker focus. Fails if the modal is
    /// already open.
    pub fn push(&mut self, id: ModalId) -> Result<(), ModalError> {
        self.push_with_invoker(id, None)
    }

    /// Push `id` on top and record the focus id that invoked it for restore on
    /// close. Fails if the modal is already open.
    pub fn push_with_invoker(
        &mut self,
        id: ModalId,
        invoker: Option<FocusId>,
    ) -> Result<(), ModalError> {
        if self.entries.iter().any(|entry| entry.id == id) {
            return Err(ModalError::AlreadyOpen(id));
        }
        let (tx, rx) = channel();
        self.entries.push(ModalEntry { id, tx: Some(tx), rx, invoker });
        Ok(())
    }

    /// Focus id recorded when `id` was pushed, if any.
    pub fn invoker(&self, id: ModalId) -> Option<&str> {
        self.entries.iter().find(|entry| entry.id == id).and_then(|entry| entry.invoker.as_deref())
    }

    /// Topmost modal id, if any.
    pub fn top(&self) -> Option<ModalId> {
        self.entries.last().map(|entry| entry.id)
    }

    /// Number of open modals.
    pub fn depth(&self) -> usize {
        self.entries.len()
    }

    /// Whether any modal is open.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Deliver the single result for `id` without removing it; the runtime polls
    /// results and removes the modal once a result is observed. Calling this a
    /// second time before the result is polled fails with
    /// [`ModalError::AlreadyResolved`].
    pub fn dismiss(&mut self, id: ModalId, outcome: ModalOutcome) -> Result<(), ModalError> {
        let entry =
            self.entries.iter_mut().find(|entry| entry.id == id).ok_or(ModalError::NotFound(id))?;
        let tx = entry.tx.take().ok_or(ModalError::AlreadyResolved(id))?;
        tx.send(outcome).map_err(|_| ModalError::Gone(id))
    }

    /// Remove the top modal without a result (e.g. forced cleanup on shutdown).
    /// A pending result channel is closed, so no result will be polled.
    pub fn pop(&mut self) -> Option<ModalId> {
        self.pop_with_invoker().map(|(id, _)| id)
    }

    /// Remove the top modal and return its id plus recorded invoker focus.
    pub fn pop_with_invoker(&mut self) -> Option<(ModalId, Option<FocusId>)> {
        let entry = self.entries.pop()?;
        drop(entry.tx);
        Some((entry.id, entry.invoker))
    }

    /// Take and remove the oldest ready result, if any. Results are consumed
    /// once; the runtime turns each into an event for the handler.
    pub fn poll_results(&mut self) -> Option<ModalDelivery> {
        let mut index = 0;
        while index < self.entries.len() {
            if let Ok(outcome) = self.entries[index].rx.try_recv() {
                let entry = self.entries.remove(index);
                return Some(ModalDelivery { modal: entry.id, outcome, invoker: entry.invoker });
            }
            index += 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_is_lifo_and_rejects_duplicates() {
        let mut stack = ModalStack::new();
        stack.push("one").expect("first");
        stack.push("two").expect("second");
        assert_eq!(stack.top(), Some("two"));
        assert_eq!(stack.depth(), 2);
        assert!(!stack.is_empty());
        assert_eq!(
            stack.push("two").expect_err("duplicate must fail"),
            ModalError::AlreadyOpen("two")
        );
    }

    #[test]
    fn result_is_pollable_once_and_modal_is_removed() {
        let mut stack = ModalStack::new();
        stack.push("confirm").expect("push");
        stack.dismiss("confirm", ModalOutcome::Submitted("yes".to_owned())).expect("dismiss");
        assert_eq!(
            stack.poll_results(),
            Some(ModalDelivery {
                modal: "confirm",
                outcome: ModalOutcome::Submitted("yes".to_owned()),
                invoker: None,
            })
        );
        assert!(stack.is_empty());
        assert_eq!(stack.poll_results(), None);
        assert_eq!(
            stack.dismiss("confirm", ModalOutcome::Cancelled).expect_err("closed modal"),
            ModalError::NotFound("confirm")
        );
    }

    #[test]
    fn second_dismiss_before_poll_is_rejected() {
        let mut stack = ModalStack::new();
        stack.push("confirm").expect("push");
        stack.dismiss("confirm", ModalOutcome::Cancelled).expect("first result");
        assert_eq!(
            stack
                .dismiss("confirm", ModalOutcome::Submitted("again".to_owned()))
                .expect_err("single-shot"),
            ModalError::AlreadyResolved("confirm")
        );
        assert_eq!(
            stack.poll_results(),
            Some(ModalDelivery {
                modal: "confirm",
                outcome: ModalOutcome::Cancelled,
                invoker: None,
            })
        );
    }

    #[test]
    fn pop_closes_without_result() {
        let mut stack = ModalStack::new();
        stack.push("picker").expect("push");
        assert_eq!(stack.pop(), Some("picker"));
        assert!(stack.is_empty());
        assert_eq!(stack.poll_results(), None);
    }

    #[test]
    fn invoker_focus_round_trips_and_pop_reports_it() {
        let mut stack = ModalStack::new();
        stack.push_with_invoker("dialog", Some("row-1".to_owned())).expect("push");
        assert_eq!(stack.invoker("dialog"), Some("row-1"));
        stack.dismiss("dialog", ModalOutcome::Cancelled).expect("dismiss");
        let delivery = stack.poll_results().expect("delivery");
        assert_eq!(delivery.invoker.as_deref(), Some("row-1"));

        stack.push_with_invoker("picker", Some("filter".to_owned())).expect("push");
        assert_eq!(stack.pop_with_invoker(), Some(("picker", Some("filter".to_owned()))));
    }

    #[test]
    fn multiple_modals_deliver_top_down_in_push_order() {
        let mut stack = ModalStack::new();
        stack.push("first").expect("first");
        stack.push("second").expect("second");
        stack.dismiss("first", ModalOutcome::Cancelled).expect("dismiss first");
        stack.dismiss("second", ModalOutcome::Cancelled).expect("dismiss second");
        assert_eq!(
            stack.poll_results(),
            Some(ModalDelivery { modal: "first", outcome: ModalOutcome::Cancelled, invoker: None })
        );
        assert_eq!(
            stack.poll_results(),
            Some(ModalDelivery {
                modal: "second",
                outcome: ModalOutcome::Cancelled,
                invoker: None,
            })
        );
        assert_eq!(stack.poll_results(), None);
    }
}
