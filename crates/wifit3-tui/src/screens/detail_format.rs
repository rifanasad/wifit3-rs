//! Plain-text row formatting for the Vault detail lists (`rows.py`, `key_row.py`,
//! `hashlines.py`, `handshakes.py`, `sae_commits.py`). Rich styles become
//! semantic strings returned beside the text.

use std::collections::BTreeMap;

use wifit3_types::{CaptureType, credential_name, displayable_ssid};

use super::vault_models::date::date_text_at;
use super::vault_models::{
    DatedHashline, ExhaustedWordlist, HandshakeRow, Key, KeyId, PasswordStatus, SaeCommitRow,
};

mod keys;
mod rows;
mod text;

pub use keys::*;
pub use rows::*;
pub use text::*;

#[cfg(test)]
#[path = "detail_format_tests.rs"]
mod tests;
