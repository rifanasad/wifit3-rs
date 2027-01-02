//! Terminal-guard tests via the [`TerminalOps`] seam: failure injection at
//! every activation stage, restore ordering, idempotence and error recording
//! — fully headless (plan §11.5 terminal-restore failure injection).

use super::*;
use std::cell::RefCell;
use std::rc::Rc;

/// One recording ops for every test: a shared log (attempts are recorded
/// even when the operation fails) plus per-operation failure flags.
#[derive(Clone, Default)]
struct Ops {
    log: Rc<RefCell<Vec<String>>>,
    fail: Rc<RefCell<Vec<String>>>,
}

impl Ops {
    fn failing(fails: &[&str]) -> Self {
        Self {
            log: Rc::new(RefCell::new(Vec::new())),
            fail: Rc::new(RefCell::new(fails.iter().map(|f| f.to_string()).collect())),
        }
    }

    fn run(&self, name: &str) -> io::Result<()> {
        self.log.borrow_mut().push(name.to_string());
        if self.fail.borrow().iter().any(|flagged| flagged == name) {
            return Err(io::Error::other(format!("{name} failed")));
        }
        Ok(())
    }

    fn entries(&self) -> Vec<String> {
        self.log.borrow().clone()
    }
}

impl TerminalOps for Ops {
    fn enable_raw_mode(&mut self) -> io::Result<()> {
        self.run("enable")
    }
    fn enter_alternate_screen(&mut self) -> io::Result<()> {
        self.run("enter")
    }
    fn leave_alternate_screen(&mut self) -> io::Result<()> {
        self.run("leave")
    }
    fn disable_raw_mode(&mut self) -> io::Result<()> {
        self.run("disable")
    }
    fn size(&mut self) -> io::Result<(u16, u16)> {
        Ok((80, 24))
    }
    fn draw(&mut self, _buf: &Buffer) -> io::Result<()> {
        self.run("draw")
    }
}

#[test]
fn activate_enables_raw_then_alternate() {
    let ops = Ops::default();
    let mut guard = TerminalGuard::new(ops.clone());
    assert!(!guard.is_active());
    guard.activate().expect("activate");
    assert!(guard.is_active());
    assert_eq!(ops.entries(), ["enable", "enter"]);
    assert!(guard.restore_errors().is_empty());
}

#[test]
fn drop_restores_in_reverse_order() {
    let ops = Ops::default();
    {
        let mut guard = TerminalGuard::new(ops.clone());
        guard.activate().expect("activate");
    }
    assert_eq!(ops.entries(), ["enable", "enter", "leave", "disable"]);
}

#[test]
fn enter_failure_rolls_back_raw_mode() {
    let ops = Ops::failing(&["enter"]);
    let mut guard = TerminalGuard::new(ops.clone());
    let err = guard.activate().expect_err("enter must fail");
    assert_eq!(err.to_string(), "enter failed");
    assert!(!guard.is_active(), "rollback must leave the guard inactive");
    assert!(guard.restore_errors().is_empty(), "the rollback itself succeeded");
    // the failed enter attempt is recorded; the rollback only disables raw
    // mode (the alternate screen was never entered)
    assert_eq!(ops.entries(), ["enable", "enter", "disable"]);
}

#[test]
fn enable_failure_applies_nothing_and_drop_stays_silent() {
    let ops = Ops::failing(&["enable"]);
    let mut guard = TerminalGuard::new(ops.clone());
    let err = guard.activate().expect_err("enable must fail");
    assert_eq!(err.to_string(), "enable failed");
    assert!(!guard.is_active());
    drop(guard);
    assert_eq!(ops.entries(), ["enable"], "nothing applied, nothing restored");
}

#[test]
fn restore_failures_are_recorded_and_idempotent() {
    let ops = Ops::failing(&["leave", "disable"]);
    let mut guard = TerminalGuard::new(ops.clone());
    guard.activate().expect("activate");
    guard.restore();
    assert_eq!(guard.restore_errors().len(), 2);
    assert!(guard.restore_errors()[0].starts_with("leave alternate screen: leave failed"));
    assert!(guard.restore_errors()[1].starts_with("disable raw mode: disable failed"));
    guard.restore();
    assert_eq!(guard.restore_errors().len(), 2, "a second restore records nothing more");
    assert!(!guard.is_active());
    drop(guard); // must not panic on the failed-restore state
    assert_eq!(ops.entries(), ["enable", "enter", "leave", "disable"]);
}

#[test]
fn size_and_draw_pass_through_the_seam() {
    let ops = Ops::default();
    let mut guard = TerminalGuard::new(ops.clone());
    guard.activate().expect("activate");
    assert_eq!(guard.ops().size().expect("size"), (80, 24));
    let buf = Buffer::empty(ratatui::layout::Rect::new(0, 0, 4, 1));
    guard.ops().draw(&buf).expect("draw");
    assert_eq!(ops.entries(), ["enable", "enter", "draw"]);
}
