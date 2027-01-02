use crate::events::{ActionId, Key};
use crate::focus::tree::FocusId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBinding {
    /// Key that triggers the action.
    pub key: Key,
    /// Scope id (modal, focus id, or screen id); `None` is global.
    pub scope: Option<FocusId>,
    /// Action dispatched when the key matches.
    pub action: ActionId,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BindError {
    #[error("duplicate binding for {key:?} in scope {scope:?}")]
    Duplicate { key: Key, scope: Option<FocusId> },
}

/// Keymap registry with scope precedence and duplicate detection.
#[derive(Debug, Clone, Default)]
pub struct KeyMap {
    bindings: Vec<KeyBinding>,
}

impl KeyMap {
    /// Create an empty keymap.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind `key` in `scope` (`None` for global) to `action`.
    ///
    /// Duplicates of the same `(key, scope)` are rejected so the first match is
    /// always deterministic; use `remove` to rebind deliberately.
    pub fn bind(
        &mut self,
        key: Key,
        scope: Option<&str>,
        action: impl Into<ActionId>,
    ) -> Result<(), BindError> {
        let scope = scope.map(str::to_owned);
        if self.bindings.iter().any(|binding| binding.key == key && binding.scope == scope) {
            return Err(BindError::Duplicate { key, scope });
        }
        self.bindings.push(KeyBinding { key, scope, action: action.into() });
        Ok(())
    }

    /// Look up `key` with `scopes` ordered most-specific first. Global bindings
    /// are consulted only when no scope matches.
    pub fn lookup(&self, key: Key, scopes: &[String]) -> Option<&str> {
        for scope in scopes {
            if let Some(binding) = self.bindings.iter().find(|binding| {
                binding.scope.as_deref() == Some(scope.as_str()) && binding.key == key
            }) {
                return Some(binding.action.as_str());
            }
        }
        self.bindings
            .iter()
            .find(|binding| binding.scope.is_none() && binding.key == key)
            .map(|binding| binding.action.as_str())
    }

    /// Remove one `(key, scope)` binding. Returns whether it existed.
    pub fn remove(&mut self, key: Key, scope: Option<&str>) -> bool {
        let scope = scope.map(str::to_owned);
        let Some(index) =
            self.bindings.iter().position(|binding| binding.key == key && binding.scope == scope)
        else {
            return false;
        };
        self.bindings.remove(index);
        true
    }

    /// All bindings in insertion order (for help overlays and parity tests).
    pub fn bindings(&self) -> &[KeyBinding] {
        &self.bindings
    }
}
