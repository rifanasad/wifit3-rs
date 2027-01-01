//! Headless Vault screen controller: AP grouping, tabs, text filter, selection.

use wifit3_types::{Bssid, PersistedCapture};

use crate::ctx::Ctx;
use crate::events::{Event, Key, Navigation};
use crate::runtime::ControlFlow;
use crate::screen::{Screen, ScreenError, ScreenSnapshot, bind_screen_keys, unbind_screen_keys};

use super::vault_data;
pub use super::vault_data::{VaultGroup, VaultTab, matches_filter};
use super::vault_workspace::VaultWorkspace;

mod bindings;
mod logic;
mod screen;

pub use bindings::*;
#[allow(unused_imports)]
pub use logic::*;
#[allow(unused_imports)]
pub use screen::*;

#[derive(Debug, Clone, Default)]
pub struct VaultScreen {
    captures: Vec<PersistedCapture>,
    tab: VaultTab,
    filter_text: String,
    selected: usize,
    editing: bool,
    edit_buffer: String,
    status: String,
    workspace: VaultWorkspace,
}
