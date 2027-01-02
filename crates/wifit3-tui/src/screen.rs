//! Screen controller trait, lifecycle transition helper and errors.
//!
//! The runtime owns the screen stack through [`crate::router::ScreenRouter`] and
//! reports stack changes to an [`crate::runtime::EventHandler`] as ordered
//! mount/unmount hooks. [`ScreenTransition`] computes the ordered difference
//! between the mounted stack and the router's current stack: removed screens are
//! unmounted top-down, added screens are mounted bottom-up.

use crate::ctx::Ctx;
use crate::events::{Event, Key};
use crate::runtime::ControlFlow;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScreenError {
    #[error("screen {screen}: {message}")]
    Failed { screen: &'static str, message: String },
    #[error("unknown screen controller: {0}")]
    Unknown(&'static str),
}

impl ScreenError {
    /// Build a lifecycle or handler failure attributed to `screen`.
    pub fn failed(screen: &'static str, message: impl Into<String>) -> Self {
        Self::Failed { screen, message: message.into() }
    }
}

/// Headless snapshot of a screen's visible state (lines are plain text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenSnapshot {
    pub id: &'static str,
    pub title: String,
    pub lines: Vec<String>,
}

impl ScreenSnapshot {
    pub fn new(id: &'static str, title: impl Into<String>) -> Self {
        Self { id, title: title.into(), lines: Vec::new() }
    }

    pub fn with_line(mut self, line: impl Into<String>) -> Self {
        self.lines.push(line.into());
        self
    }
}

/// Ordered difference between two screen stacks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScreenTransition {
    /// Screens to unmount, top-down.
    pub unmount: Vec<&'static str>,
    /// Screens to mount, bottom-up.
    pub mount: Vec<&'static str>,
}

impl ScreenTransition {
    /// Compute the transition from the `mounted` stack to `next`.
    pub fn between(mounted: &[&'static str], next: &[&'static str]) -> Self {
        let prefix = mounted.iter().zip(next.iter()).take_while(|(a, b)| a == b).count();
        Self {
            unmount: mounted[prefix..].iter().rev().copied().collect(),
            mount: next[prefix..].to_vec(),
        }
    }

    /// Whether the stacks are identical.
    pub fn is_empty(&self) -> bool {
        self.unmount.is_empty() && self.mount.is_empty()
    }
}

/// A headless screen/controller mounted into the runtime.
pub trait Screen {
    /// Registered screen id (must exist in [`crate::SCREENS`]).
    fn id(&self) -> &'static str;

    /// Screen-scoped keybindings registered on mount and removed on unmount.
    fn bindings(&self) -> &'static [(Key, &'static str)] {
        &[]
    }

    /// Called when the screen enters the active stack.
    fn mount(&mut self, ctx: &mut Ctx<'_>) -> Result<(), ScreenError> {
        bind_screen_keys(ctx, self.id(), self.bindings())
    }

    /// Called when the screen leaves the stack (or the runtime shuts down).
    fn unmount(&mut self, ctx: &mut Ctx<'_>) -> Result<(), ScreenError> {
        unbind_screen_keys(ctx, self.id(), self.bindings());
        Ok(())
    }

    /// Handle one event routed to this screen.
    fn handle(&mut self, _ctx: &mut Ctx<'_>, _event: Event) -> Result<ControlFlow, ScreenError> {
        Ok(ControlFlow::Continue)
    }

    /// Plain-text snapshot of the controller's state.
    fn snapshot(&self) -> ScreenSnapshot;
}

/// Bind every screen-scoped key, attributing conflicts to `screen`.
pub fn bind_screen_keys(
    ctx: &mut Ctx<'_>,
    screen: &'static str,
    bindings: &[(Key, &'static str)],
) -> Result<(), ScreenError> {
    for &(key, action) in bindings {
        ctx.bind_key(key, Some(screen), action)
            .map_err(|error| ScreenError::failed(screen, format!("bind {key:?}: {error}")))?;
    }
    Ok(())
}

/// Remove every screen-scoped key previously registered for `screen`.
pub fn unbind_screen_keys(
    ctx: &mut Ctx<'_>,
    screen: &'static str,
    bindings: &[(Key, &'static str)],
) {
    for &(key, _) in bindings {
        ctx.unbind_key(key, Some(screen));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transition_push_pop_replace() {
        let push = ScreenTransition::between(&["splash"], &["splash", "scanner"]);
        assert!(push.unmount.is_empty());
        assert_eq!(push.mount, vec!["scanner"]);

        let pop = ScreenTransition::between(&["splash", "scanner"], &["splash"]);
        assert_eq!(pop.unmount, vec!["scanner"]);
        assert!(pop.mount.is_empty());

        let replace = ScreenTransition::between(&["splash", "scanner"], &["splash", "vault"]);
        assert_eq!(replace.unmount, vec!["scanner"]);
        assert_eq!(replace.mount, vec!["vault"]);
    }

    #[test]
    fn transition_unmounts_top_down_and_mounts_bottom_up() {
        let pop = ScreenTransition::between(&["splash", "scanner", "focus", "vault"], &["splash"]);
        assert_eq!(pop.unmount, vec!["vault", "focus", "scanner"]);
        let push = ScreenTransition::between(&["splash"], &["splash", "scanner", "focus", "vault"]);
        assert_eq!(push.mount, vec!["scanner", "focus", "vault"]);
        assert!(ScreenTransition::between(&["a"], &["a"]).is_empty());
    }
}
