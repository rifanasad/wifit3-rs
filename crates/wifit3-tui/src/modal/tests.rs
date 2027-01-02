use super::*;

#[test]
fn stack_is_lifo_and_rejects_duplicates() {
    let mut stack = ModalStack::new();
    stack.push("one").expect("first");
    stack.push("two").expect("second");
    assert_eq!(stack.top(), Some("two"));
    assert_eq!(stack.depth(), 2);
    assert!(!stack.is_empty());
    assert_eq!(stack.push("two").expect_err("duplicate must fail"), ModalError::AlreadyOpen("two"));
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
        Some(ModalDelivery { modal: "confirm", outcome: ModalOutcome::Cancelled, invoker: None })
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
        Some(ModalDelivery { modal: "second", outcome: ModalOutcome::Cancelled, invoker: None })
    );
    assert_eq!(stack.poll_results(), None);
}
