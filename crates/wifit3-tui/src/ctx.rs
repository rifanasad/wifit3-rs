//! Per-event context and derived view state.
//!
//! The runtime hands the app handler a [`Ctx`] so navigation, modal lifecycle,
//! focus movement, keybinding registration and theme access go through one
//! explicit seam instead of reaching into runtime internals. [`ViewState`] is
//! plain data for the backend/render layer (plan §28.1: "derived view state").

use crate::events::{Key, Navigation};
use crate::focus::{BindError, FocusDir, FocusError, FocusTree, KeyMap};
use crate::modal::{ModalError, ModalId, ModalOutcome, ModalStack};
use crate::router::{RouterError, ScreenRouter};
use crate::theme::{Theme, ThemeError, ThemeRegistry};

/// Derived, presentation-neutral view state for one frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewState {
    /// Current screen id.
    pub screen: &'static str,
    /// Bottom-to-top screen ids.
    pub screen_stack: Vec<&'static str>,
    /// Topmost modal id, if any.
    pub modal: Option<ModalId>,
    /// Number of open modals.
    pub modal_depth: usize,
    /// Current focus id, if any.
    pub focus: Option<String>,
    /// Active theme name.
    pub theme: String,
}

/// Per-event context for [`crate::runtime::EventHandler`].
pub struct Ctx<'a> {
    pub(crate) router: &'a mut ScreenRouter,
    pub(crate) modals: &'a mut ModalStack,
    pub(crate) focus: &'a mut FocusTree,
    pub(crate) keys: &'a mut KeyMap,
    pub(crate) theme: &'a mut ThemeRegistry,
}

impl<'a> Ctx<'a> {
    /// Push a modal on top, saving the current focus as its invoker. When the
    /// modal owns focusable controls they become the active focus trap.
    /// Fails if it is already open.
    pub fn push_modal(&mut self, id: ModalId) -> Result<(), ModalError> {
        let invoker = self.focus.current().map(str::to_owned);
        self.modals.push_with_invoker(id, invoker)?;
        self.focus.begin_modal(id);
        Ok(())
    }

    /// Deliver a result to a modal; the runtime polls it and removes the modal.
    pub fn dismiss_modal(&mut self, id: ModalId, outcome: ModalOutcome) -> Result<(), ModalError> {
        self.modals.dismiss(id, outcome)
    }

    /// Remove the top modal without a result, restoring the focus trap and
    /// invoker focus.
    pub fn pop_modal(&mut self) -> Option<ModalId> {
        let (id, invoker) = self.modals.pop_with_invoker()?;
        self.focus.end_modal(invoker.as_deref(), self.modals.top());
        Some(id)
    }

    /// Topmost modal id, if any.
    pub fn top_modal(&self) -> Option<ModalId> {
        self.modals.top()
    }

    /// Number of open modals.
    pub fn modal_depth(&self) -> usize {
        self.modals.depth()
    }

    /// Apply a navigation intent.
    pub fn navigate(&mut self, navigation: Navigation) -> Result<(), RouterError> {
        self.router.navigate(navigation)
    }

    /// Current screen spec, if registered.
    pub fn current_screen(&self) -> Option<&'static crate::ScreenSpec> {
        self.router.current()
    }

    /// Bottom-to-top screen ids.
    pub fn screen_stack(&self) -> &[&str] {
        self.router.stack()
    }

    /// Move focus to `id` (must exist and be focusable).
    pub fn set_focus(&mut self, id: &str) -> Result<(), FocusError> {
        self.focus.set_current(id)
    }

    /// Move focus in `dir`; returns the new focus or `None` at the end.
    pub fn focus_next(&mut self, direction: FocusDir) -> Option<String> {
        self.focus.move_focus(direction)
    }

    /// Current focus id, if any.
    pub fn current_focus(&self) -> Option<&str> {
        self.focus.current()
    }

    /// Register a keybinding in `scope` (`None` for global).
    pub fn bind_key(
        &mut self,
        key: Key,
        scope: Option<&str>,
        action: &str,
    ) -> Result<(), BindError> {
        self.keys.bind(key, scope, action)
    }

    /// Remove one `(key, scope)` binding. Returns whether it existed.
    pub fn unbind_key(&mut self, key: Key, scope: Option<&str>) -> bool {
        self.keys.remove(key, scope)
    }

    /// Look up `key` with `scopes` ordered most-specific first.
    pub fn lookup_key(&self, key: Key, scopes: &[String]) -> Option<&str> {
        self.keys.lookup(key, scopes)
    }

    /// Scopes in precedence order: modal, focused widget, screen, then global
    /// (implicit in the keymap).
    pub fn key_scopes(&self) -> Vec<String> {
        let mut scopes = Vec::new();
        if let Some(modal) = self.modals.top() {
            scopes.push(modal.to_owned());
        }
        if let Some(focus) = self.focus.current() {
            scopes.push(focus.to_owned());
        }
        scopes.push(self.router.current_id().to_owned());
        scopes
    }

    /// Active theme registry.
    pub fn theme(&self) -> &ThemeRegistry {
        self.theme
    }

    /// Register (or replace) a theme in the registry.
    pub fn register_theme(&mut self, theme: Theme) {
        self.theme.register(theme);
    }

    /// Switch the active theme by name.
    pub fn set_theme(&mut self, name: &str) -> Result<(), ThemeError> {
        self.theme.set_active(name)
    }

    /// Derived view state for the current frame.
    pub fn view(&self) -> ViewState {
        view_state(self.router, self.modals, self.focus, self.theme)
    }
}

/// Build the derived view state from the framework pieces (shared by `Ctx`
/// and `AppRuntime` so both expose the same shape).
pub fn view_state(
    router: &ScreenRouter,
    modals: &ModalStack,
    focus: &FocusTree,
    theme: &ThemeRegistry,
) -> ViewState {
    ViewState {
        screen: router.current_id(),
        screen_stack: router.stack().to_vec(),
        modal: modals.top(),
        modal_depth: modals.depth(),
        focus: focus.current().map(str::to_owned),
        theme: theme.active().name().to_owned(),
    }
}
