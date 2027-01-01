use super::*;

use crate::screens::vault_models::PasswordStatus;
use wifit3_types::{JobAction, JobRecord, ToolStatus};

pub const JOB_NAME_W: usize = 25;
pub const JOB_BAR_W: usize = 11;
pub const JOB_PERCENT_W: usize = 7;
pub const JOB_STATUS_W: usize = 11;
pub const JOB_DETAIL_MIN_W: usize = 16;
pub const FULL_BUTTON_W: usize = 12;
pub const COLUMNS_WITHOUT_BAR: usize = JOB_NAME_W + JOB_PERCENT_W + 1 + JOB_STATUS_W + 1;
pub const COLUMNS_WITH_BAR: usize = COLUMNS_WITHOUT_BAR + 1 + JOB_BAR_W;

pub const STATUS_STATUS_QUEUED: &str = "black bold on white";
pub const STATUS_RUNNING: &str = "black bold on yellow";
pub const STATUS_SUCCESS: &str = "black bold on lightgreen";
pub const STATUS_FAILURE: &str = "black bold on orange";
pub const STATUS_ERROR: &str = "black bold on red";
pub const STATUS_STOPPED: &str = "black bold on bright_white";

#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
pub const NO_ACTIVE_JOBS: &str = "No active jobs.";

pub fn status_style(status: ToolStatus) -> &'static str {
    match status {
        ToolStatus::Queued => STATUS_STATUS_QUEUED,
        ToolStatus::Running => STATUS_RUNNING,
        ToolStatus::Success => STATUS_SUCCESS,
        ToolStatus::Failure => STATUS_FAILURE,
        ToolStatus::Error => STATUS_ERROR,
        ToolStatus::Stopped => STATUS_STOPPED,
    }
}

/// Badge text: FAILURE reads `NOT FOUND`; a paused or starting RUNNING job is
/// labelled `PAUSED`/`STARTING`.
pub fn status_label(job: &JobRecord) -> &'static str {
    if job.status == ToolStatus::Running && job.actions.contains(JobAction::RESUME) {
        return "PAUSED";
    }
    if job.status == ToolStatus::Running && job.percent.is_none() {
        return "STARTING";
    }
    match job.status {
        ToolStatus::Queued => "QUEUED",
        ToolStatus::Running => "RUNNING",
        ToolStatus::Success => "SUCCESS",
        ToolStatus::Failure => "NOT FOUND",
        ToolStatus::Error => "ERROR",
        ToolStatus::Stopped => "STOPPED",
    }
}

/// `display_name` truncated to 25 columns, or the parenthesised part to 13
/// when the compact-name breakpoint is active.
pub fn job_name(name: &str, compact_name: bool) -> String {
    if compact_name && name.contains(" (") && name.ends_with(')') {
        let inner = name.rsplit_once(" (").map(|(_, tail)| &tail[..tail.len() - 1]).unwrap_or(name);
        return truncate_chars(inner, 13, 12);
    }
    truncate_chars(name, 25, 24)
}

pub fn percent_text(job: &JobRecord) -> String {
    format!("{:.2}%", job.percent.unwrap_or(0.0))
}

pub fn detail_text(job: &JobRecord, key_status: Option<PasswordStatus>) -> String {
    if job.status == ToolStatus::Success {
        if let Some(key) = &job.key {
            let status = key_status.unwrap_or(PasswordStatus::Current);
            return if status == PasswordStatus::Current {
                format!("PSK: {key}")
            } else {
                format!("PSK: {key} {}", status.value())
            };
        }
    }
    if job.status == ToolStatus::Running {
        return job.detail.clone();
    }
    if job.status == ToolStatus::Queued {
        return String::new();
    }
    job.progress_msg.clone()
}
