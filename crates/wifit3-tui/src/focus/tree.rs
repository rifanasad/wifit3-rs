/// Identifier of a focusable node. Owned so list rows and dialogs can use
/// runtime-generated ids without a global registry.
pub type FocusId = String;

/// Direction of focus traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusDir {
    Next,
    Prev,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FocusError {
    #[error("unknown focus id: {0}")]
    Unknown(FocusId),
    #[error("duplicate focus id: {0}")]
    Duplicate(FocusId),
    #[error("focus target is not focusable: {0}")]
    NotFocusable(FocusId),
    #[error("focus target is outside the active modal scope: {0}")]
    Trapped(FocusId),
    #[error("focus parent not found: {0}")]
    MissingParent(FocusId),
}

#[derive(Debug, Clone)]
struct FocusNode {
    id: FocusId,
    children: Vec<FocusId>,
    focusable: bool,
    /// Modal/scope id that owns this control. `None` for screen-level controls.
    owner: Option<FocusId>,
}

/// Tree of focusable nodes with a single current focus. Traversal is
/// deterministic pre-order and stops at the ends (no wrap) so parity tests are
/// stable. While a modal with owned focusables is open, traversal and
/// `set_current` are trapped to that modal's controls.
#[derive(Debug, Clone)]
pub struct FocusTree {
    root: FocusId,
    nodes: Vec<FocusNode>,
    current: Option<FocusId>,
    trap: Option<FocusId>,
}

impl FocusTree {
    /// Create a tree with a non-focusable root container.
    pub fn new(root: impl Into<FocusId>) -> Self {
        let root = root.into();
        let root_node =
            FocusNode { id: root.clone(), children: Vec::new(), focusable: false, owner: None };
        Self { root, nodes: vec![root_node], current: None, trap: None }
    }

    /// Add a node under `parent` (must already exist).
    pub fn add(
        &mut self,
        id: impl Into<FocusId>,
        parent: &str,
        focusable: bool,
    ) -> Result<(), FocusError> {
        self.add_owned(id, parent, focusable, None)
    }

    /// Add a node owned by a modal/scope. Owned focusables are only reachable
    /// while that scope holds the focus trap.
    pub fn add_owned(
        &mut self,
        id: impl Into<FocusId>,
        parent: &str,
        focusable: bool,
        owner: Option<&str>,
    ) -> Result<(), FocusError> {
        let id = id.into();
        if self.nodes.iter().any(|node| node.id == id) {
            return Err(FocusError::Duplicate(id));
        }
        if !self.nodes.iter().any(|node| node.id == parent) {
            return Err(FocusError::MissingParent(parent.to_owned()));
        }
        self.nodes.push(FocusNode {
            id: id.clone(),
            children: Vec::new(),
            focusable,
            owner: owner.map(str::to_owned),
        });
        if let Some(parent_node) = self.nodes.iter_mut().find(|node| node.id == parent) {
            parent_node.children.push(id);
        }
        Ok(())
    }

    /// Move the current focus to `id` (must exist and be focusable).
    pub fn set_current(&mut self, id: &str) -> Result<(), FocusError> {
        let node = self
            .nodes
            .iter()
            .find(|node| node.id == id)
            .ok_or_else(|| FocusError::Unknown(id.to_owned()))?;
        if !node.focusable {
            return Err(FocusError::NotFocusable(id.to_owned()));
        }
        if let Some(trap) = self.trap.as_deref() {
            if node.owner.as_deref() != Some(trap) {
                return Err(FocusError::Trapped(id.to_owned()));
            }
        }
        self.current = Some(id.to_owned());
        Ok(())
    }

    /// Active modal focus trap, if any.
    pub fn trap(&self) -> Option<&str> {
        self.trap.as_deref()
    }

    /// Focusable ids owned by `scope` in pre-order.
    pub fn focusable_owned_by(&self, scope: &str) -> Vec<&str> {
        self.ordered_nodes()
            .into_iter()
            .filter(|node| node.focusable && node.owner.as_deref() == Some(scope))
            .map(|node| node.id.as_str())
            .collect()
    }

    /// Trap focus inside `modal` when it owns focusables. Moves focus to its
    /// first control and returns whether a trap was engaged.
    pub fn begin_modal(&mut self, modal: &str) -> bool {
        let first = self.focusable_owned_by(modal).first().map(|id| (*id).to_owned());
        let Some(first) = first else {
            return false;
        };
        self.trap = Some(modal.to_owned());
        self.current = Some(first);
        true
    }

    /// Close the top modal: restore `invoker` focus (or the first control of
    /// the next modal in the stack) and release the trap when the stack empties.
    pub fn end_modal(&mut self, invoker: Option<&str>, next_modal: Option<&str>) {
        let next_trap = next_modal.filter(|modal| !self.focusable_owned_by(modal).is_empty());
        self.trap = next_trap.map(str::to_owned);
        if let Some(invoker) = invoker {
            if self.set_current(invoker).is_ok() {
                return;
            }
        }
        if let Some(modal) = next_trap {
            if let Some(first) = self.focusable_owned_by(modal).first() {
                self.current = Some((*first).to_owned());
            }
        }
    }

    /// Move to the next/previous focusable node in pre-order. Returns the new
    /// focus, or `None` at the corresponding end (current focus unchanged).
    pub fn move_focus(&mut self, dir: FocusDir) -> Option<String> {
        let order: Vec<String> = self.scoped_order().into_iter().map(str::to_owned).collect();
        let current = self.current.as_deref()?;
        let position = order.iter().position(|id| id == current)?;
        let next = match dir {
            FocusDir::Next => position.checked_add(1).and_then(|index| order.get(index)),
            FocusDir::Prev => position.checked_sub(1).and_then(|index| order.get(index)),
        }?;
        let next = next.clone();
        self.current = Some(next.clone());
        Some(next)
    }

    /// Current focus id, if any.
    pub fn current(&self) -> Option<&str> {
        self.current.as_deref()
    }

    /// Reachable focusable ids in pre-order: screen controls when no modal is
    /// trapped, otherwise only the active modal's controls.
    pub fn focusable_order(&self) -> Vec<&str> {
        self.scoped_order()
    }

    fn scoped_order(&self) -> Vec<&str> {
        self.ordered_nodes()
            .into_iter()
            .filter(|node| node.focusable)
            .filter(|node| match self.trap.as_deref() {
                Some(trap) => node.owner.as_deref() == Some(trap),
                None => node.owner.is_none(),
            })
            .map(|node| node.id.as_str())
            .collect()
    }

    fn ordered_nodes(&self) -> Vec<&FocusNode> {
        let mut order = Vec::new();
        let mut stack = vec![self.root.as_str()];
        while let Some(id) = stack.pop() {
            let Some(node) = self.nodes.iter().find(|node| node.id == id) else {
                continue;
            };
            order.push(node);
            stack.extend(node.children.iter().rev().map(String::as_str));
        }
        order
    }
}
