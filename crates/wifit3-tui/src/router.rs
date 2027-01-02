//! Screen navigation over the frozen `SCREENS` registry (plan §28.1:
//! "`AppRuntime`, `ScreenRouter`, explicit lifecycle hooks").
//!
//! The router validates every screen id against [`crate::SCREENS`], so navigation
//! cannot target an unregistered component. The stack is Textual-like: push adds
//! a screen, pop returns to the previous one, replace swaps the top.

use crate::ScreenSpec;
use crate::events::Navigation;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RouterError {
    #[error("unknown screen: {0}")]
    UnknownScreen(&'static str),
    #[error("cannot pop the root screen")]
    CannotPopRoot,
}

/// Screen stack with registry validation.
#[derive(Debug, Clone)]
pub struct ScreenRouter {
    stack: Vec<&'static str>,
}

impl ScreenRouter {
    /// Create a router with `start` as the only screen.
    pub fn new(start: &'static str) -> Result<Self, RouterError> {
        if crate::screen(start).is_none() {
            return Err(RouterError::UnknownScreen(start));
        }
        Ok(Self { stack: vec![start] })
    }

    /// Push `id` onto the stack.
    pub fn push(&mut self, id: &'static str) -> Result<(), RouterError> {
        self.validate(id)?;
        self.stack.push(id);
        Ok(())
    }

    /// Pop the current screen. The root screen cannot be popped.
    pub fn pop(&mut self) -> Result<&'static str, RouterError> {
        if self.stack.len() == 1 {
            return Err(RouterError::CannotPopRoot);
        }
        self.stack.pop().ok_or(RouterError::CannotPopRoot)
    }

    /// Replace the current screen, keeping the stack depth.
    pub fn replace(&mut self, id: &'static str) -> Result<(), RouterError> {
        self.validate(id)?;
        let top = self.stack.last_mut().ok_or(RouterError::CannotPopRoot)?;
        *top = id;
        Ok(())
    }

    /// Apply a navigation intent.
    pub fn navigate(&mut self, navigation: Navigation) -> Result<(), RouterError> {
        match navigation {
            Navigation::Push(id) => self.push(id),
            Navigation::Pop => {
                self.pop()?;
                Ok(())
            }
            Navigation::Replace(id) => self.replace(id),
        }
    }

    /// Current screen id.
    pub fn current_id(&self) -> &'static str {
        self.stack.last().copied().unwrap_or_else(|| crate::SCREENS[0].id)
    }

    /// Current screen spec, if registered (always true for a valid router).
    pub fn current(&self) -> Option<&'static ScreenSpec> {
        crate::screen(self.current_id())
    }

    /// Bottom-to-top stack of screen ids.
    pub fn stack(&self) -> &[&'static str] {
        self.stack.as_slice()
    }

    /// Stack depth (always at least 1).
    pub fn depth(&self) -> usize {
        self.stack.len()
    }

    /// Whether `id` is anywhere in the stack.
    pub fn contains(&self, id: &str) -> bool {
        self.stack.contains(&id)
    }

    fn validate(&self, id: &'static str) -> Result<(), RouterError> {
        if crate::screen(id).is_none() {
            return Err(RouterError::UnknownScreen(id));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_validates_against_registry() {
        assert_eq!(
            ScreenRouter::new("no-such-screen").expect_err("unknown start"),
            RouterError::UnknownScreen("no-such-screen")
        );
        let router = ScreenRouter::new("splash").expect("splash");
        assert_eq!(router.current_id(), "splash");
        assert_eq!(router.depth(), 1);
        assert_eq!(router.stack(), &["splash"][..]);
        assert_eq!(router.current().expect("spec").rust_component, "SplashScreen");
        assert!(!router.contains("scanner"));
    }

    #[test]
    fn push_pop_replace_keep_registry_valid() {
        let mut router = ScreenRouter::new("splash").expect("splash");
        router.push("scanner").expect("push scanner");
        router.push("focus").expect("push focus");
        assert_eq!(router.current_id(), "focus");
        assert_eq!(router.stack(), &["splash", "scanner", "focus"][..]);
        assert_eq!(router.pop().expect("pop"), "focus");
        assert_eq!(router.current_id(), "scanner");
        router.replace("clients").expect("replace");
        assert_eq!(router.current_id(), "clients");
        assert_eq!(router.stack(), &["splash", "clients"][..]);
        assert_eq!(router.depth(), 2);
    }

    #[test]
    fn root_cannot_be_popped_and_unknown_navigation_fails() {
        let mut router = ScreenRouter::new("splash").expect("splash");
        assert_eq!(router.pop().expect_err("root is fixed"), RouterError::CannotPopRoot);
        assert_eq!(
            router.navigate(Navigation::Push("nope")).expect_err("unknown"),
            RouterError::UnknownScreen("nope")
        );
        assert_eq!(
            router.navigate(Navigation::Replace("nope")).expect_err("unknown"),
            RouterError::UnknownScreen("nope")
        );
        assert_eq!(router.current_id(), "splash");
        assert_eq!(router.stack(), &["splash"][..]);
    }

    #[test]
    fn replace_keeps_depth_and_pop_restores_previous() {
        let mut router = ScreenRouter::new("scanner").expect("scanner");
        router.push("focus").expect("focus");
        router.replace("vault").expect("replace");
        assert_eq!(router.stack(), &["scanner", "vault"][..]);
        assert_eq!(router.pop().expect("pop"), "vault");
        assert_eq!(router.current_id(), "scanner");
    }
}
