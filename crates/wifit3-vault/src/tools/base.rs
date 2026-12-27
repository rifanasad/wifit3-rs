//! Common tool contract and the job directory layout (`vault/tools/base.py`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use wifit3_crypto::hc22000_format::{Hc22000Line, read_hc22000};
use wifit3_types::models::{
    CaptureType, JobAction, JobRecord, JobValue, PersistedCapture, ToolCapability, ToolResult,
};

/// Each job's own files live under `<captures_dir>/jobs`, named `<job_id>.<suffix>`.
pub fn jobs_dir(captures_dir: &Path) -> PathBuf {
    captures_dir.join("jobs")
}

pub fn job_file(captures_dir: &Path, job_id: &str, suffix: &str) -> PathBuf {
    jobs_dir(captures_dir).join(format!("{job_id}{suffix}"))
}

/// The file's hashlines; an error when it is missing or holds none.
pub fn require_hashlines(path: &str) -> Result<Vec<(String, Hc22000Line)>, String> {
    let lines = read_hc22000(Path::new(path));
    if lines.is_empty() {
        return Err(format!("No hashlines in {path}"));
    }
    Ok(lines)
}

/// One cracking backend. The baseline's `VaultTool` ABC: the manager owns a
/// tool per name and drives it from `jobs.json`.
pub trait VaultTool {
    fn name(&self) -> &str;
    fn label(&self) -> &str;
    fn description(&self) -> &str {
        ""
    }
    fn capabilities(&self) -> ToolCapability;
    /// The capture kinds its button is offered for.
    fn capture_types(&self) -> &[CaptureType];
    /// Whether this tool can attempt to crack these hashlines.
    fn can_crack(&self, lines: &[Hc22000Line]) -> bool;
    /// Start the local work for `job`, reading the request from `job.config`
    /// and recording tracking state on the job itself.
    fn launch(&mut self, job: &mut JobRecord, capture: &PersistedCapture) -> Result<(), String>;
    /// `assume_dead` marks the work as known gone. The result's actions are
    /// what the job accepts until the next poll.
    fn poll_status(&mut self, job: &mut JobRecord, assume_dead: bool)
    -> Result<ToolResult, String>;
    /// The `job.config` auto-crack runs with, from saved settings; `None` until
    /// configured.
    fn auto_crack_config(&self) -> Option<BTreeMap<String, JobValue>> {
        None
    }
    /// Carry out one of the actions the last poll offered; whether it took effect.
    fn apply(&mut self, _action: JobAction, _job: &mut JobRecord) -> bool {
        false
    }
}
