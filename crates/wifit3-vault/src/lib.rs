//! Vault job machinery: cracking-tool adapters, their wordlist queues and the
//! job manager that persists `jobs.json`, launches work and folds results back
//! into the Vault.
//!
//! The frozen job/vault vocabulary lives in `wifit3-types` and
//! `wifit3-storage`; this crate re-exports the canonical definitions under the
//! names later phases expect and adds the behavioral layer ported from
//! `wifit3.vault`.

pub mod manager;
pub mod tools;

pub use wifit3_storage::PasswordStatus;
pub use wifit3_types::models::jobs::{
    JobAction, JobProgress, JobRecord, JobState, JobValue, ToolCapability, ToolResult, ToolStatus,
};
pub use wifit3_types::models::{CaptureType, HASHLINE_CAPTURE_TYPES, PersistedCapture, ToolName};

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Explicit schema version for the Rust job record; `jobs.json` itself stays
/// field-compatible with the Python baseline `JobState`.
pub const JOB_RECORD_SCHEMA_VERSION: u32 = 1;

/// Persisted field names of one `jobs.json` entry, in baseline `asdict` order.
/// `actions` is derived on every poll and deliberately absent.
pub const JOB_PERSISTED_FIELDS: &[&str] = &[
    "job_id",
    "tool_name",
    "capture_path",
    "hashlines_path",
    "status",
    "progress_msg",
    "display_name",
    "percent",
    "detail",
    "key",
    "auto_crack",
    "pid",
    "log_path",
    "api_id",
    "config",
    "tool_state",
];

pub const DEFAULT_DISPLAY_NAME: &str = "Unknown Job";
