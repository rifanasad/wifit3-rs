// Interim `#![allow(dead_code)]`: these items are not yet referenced by
// non-test code (batch 11.5 wires the vault models through the Vault
// workspace; tracked for the follow-up UI wiring lanes).
#![allow(dead_code)]
//! Headless job tracker: per-job rows, layout breakpoints and the global tracker.
//!
//! Mirrors `screens/vault/job_pane.py` and `vault/global_tracker.py`. Rich
//! styles become semantic `*_style` strings; button presses become
//! [`JobCommand`] values for the caller to dispatch.

use std::collections::BTreeMap;

use wifit3_types::{JobAction, JobRecord, JobState, ToolStatus};

use super::vault_models::PasswordStatus;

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

fn truncate_chars(name: &str, max: usize, keep: usize) -> String {
    let chars: Vec<char> = name.chars().collect();
    if chars.len() > max {
        format!("{}…", chars[..keep].iter().collect::<String>())
    } else {
        name.to_string()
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobButton {
    pub job_id: String,
    pub label: &'static str,
    pub visible: bool,
    pub stops: bool,
    pub variant: &'static str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JobRowView {
    pub job_id: String,
    pub name: String,
    pub percent: String,
    pub percent_value: f64,
    pub status: &'static str,
    pub status_style: &'static str,
    pub detail: String,
    pub pause: JobButton,
    pub skip: JobButton,
    pub action: JobButton,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobLayout {
    pub compact_actions: bool,
    pub hide_progress: bool,
    pub compact_name: bool,
}

pub fn action_button(job: &JobRecord) -> JobButton {
    let stops = job.actions.contains(JobAction::STOP);
    let clears = job.actions.contains(JobAction::CLEAR);
    JobButton {
        job_id: job.job_id.clone(),
        label: if stops { "Stop" } else { "Clear" },
        visible: stops || clears,
        stops,
        variant: if stops { "error" } else { "default" },
    }
}

pub fn pause_button(job: &JobRecord) -> JobButton {
    let resumes = job.actions.contains(JobAction::RESUME);
    let pauses = job.actions.contains(JobAction::PAUSE);
    JobButton {
        job_id: job.job_id.clone(),
        label: if resumes { "Resume" } else { "Pause" },
        visible: resumes || pauses,
        stops: false,
        variant: "default",
    }
}

pub fn skip_button(job: &JobRecord) -> JobButton {
    JobButton {
        job_id: job.job_id.clone(),
        label: "Skip",
        visible: job.actions.contains(JobAction::SKIP),
        stops: false,
        variant: "warning",
    }
}

fn button_labels(job: &JobRecord) -> Vec<(&'static str, usize)> {
    let mut labels = Vec::new();
    if job.actions.contains(JobAction::PAUSE) || job.actions.contains(JobAction::RESUME) {
        labels.push((if job.actions.contains(JobAction::RESUME) { "Resume" } else { "Pause" }, 1));
    }
    if job.actions.contains(JobAction::SKIP) {
        labels.push(("Skip", 1));
    }
    if job.actions.contains(JobAction::STOP) || job.actions.contains(JobAction::CLEAR) {
        labels.push((if job.actions.contains(JobAction::STOP) { "Stop" } else { "Clear" }, 0));
    }
    labels
}

/// Width breakpoints from `JobTrackerPane._sync_layout`.
pub fn job_layout(width: usize, jobs: &[JobRecord]) -> JobLayout {
    let mut normal_required = COLUMNS_WITH_BAR + JOB_DETAIL_MIN_W;
    let mut compact_required = COLUMNS_WITH_BAR + JOB_DETAIL_MIN_W;
    let mut compact_name_required = COLUMNS_WITHOUT_BAR + JOB_DETAIL_MIN_W;
    for job in jobs {
        let labels = button_labels(job);
        normal_required = normal_required.max(
            COLUMNS_WITH_BAR
                + JOB_DETAIL_MIN_W
                + labels.iter().map(|(_, margin)| FULL_BUTTON_W + margin).sum::<usize>(),
        );
        let compact_action_columns: usize =
            labels.iter().map(|(label, margin)| label.len() + 4 + margin).sum();
        compact_required =
            compact_required.max(COLUMNS_WITH_BAR + JOB_DETAIL_MIN_W + compact_action_columns);
        compact_name_required = compact_name_required
            .max(COLUMNS_WITHOUT_BAR + JOB_DETAIL_MIN_W + compact_action_columns);
    }
    let compact_actions = width < normal_required;
    let hide_progress = compact_actions && width < compact_required;
    let compact_name = hide_progress && width < compact_name_required;
    JobLayout { compact_actions, hide_progress, compact_name }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobCommand {
    Pause(String),
    Resume(String),
    SkipWordlist(String),
    Stop(String),
    Clear(String),
}

impl JobCommand {
    pub fn job_id(&self) -> &str {
        match self {
            Self::Pause(id)
            | Self::Resume(id)
            | Self::SkipWordlist(id)
            | Self::Stop(id)
            | Self::Clear(id) => id,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct JobMonitor {
    jobs: Vec<JobRecord>,
    key_statuses: BTreeMap<String, PasswordStatus>,
    width: usize,
    visible: bool,
}

impl JobMonitor {
    pub fn new(width: usize) -> Self {
        Self { jobs: Vec::new(), key_statuses: BTreeMap::new(), width, visible: false }
    }

    pub fn visible(&self) -> bool {
        self.visible
    }

    pub fn jobs(&self) -> &[JobRecord] {
        &self.jobs
    }

    pub fn set_width(&mut self, width: usize) {
        self.width = width;
    }

    pub fn set_key_status(&mut self, job_id: &str, status: PasswordStatus) {
        self.key_statuses.insert(job_id.to_string(), status);
    }

    pub fn sync(&mut self, jobs: &[JobState]) {
        self.jobs = jobs.to_vec();
        self.visible = !self.jobs.is_empty();
    }

    pub fn layout(&self) -> JobLayout {
        job_layout(self.width, &self.jobs)
    }

    pub fn rows(&self) -> Vec<JobRowView> {
        let layout = self.layout();
        self.jobs
            .iter()
            .map(|job| JobRowView {
                job_id: job.job_id.clone(),
                name: job_name(&job.display_name, layout.compact_name),
                percent: percent_text(job),
                percent_value: job.percent.unwrap_or(0.0),
                status: status_label(job),
                status_style: status_style(job.status),
                detail: detail_text(job, self.key_statuses.get(&job.job_id).copied()),
                pause: pause_button(job),
                skip: skip_button(job),
                action: action_button(job),
            })
            .collect()
    }

    pub fn press_pause(&self, job_id: &str) -> Option<JobCommand> {
        let row = self.rows().into_iter().find(|row| row.job_id == job_id)?;
        if !row.pause.visible {
            return None;
        }
        if row.pause.label == "Resume" {
            Some(JobCommand::Resume(job_id.to_string()))
        } else {
            Some(JobCommand::Pause(job_id.to_string()))
        }
    }

    pub fn press_skip(&self, job_id: &str) -> Option<JobCommand> {
        let row = self.rows().into_iter().find(|row| row.job_id == job_id)?;
        row.skip.visible.then(|| JobCommand::SkipWordlist(job_id.to_string()))
    }

    pub fn press_action(&self, job_id: &str) -> Option<JobCommand> {
        let row = self.rows().into_iter().find(|row| row.job_id == job_id)?;
        if !row.action.visible {
            return None;
        }
        if row.action.stops {
            Some(JobCommand::Stop(job_id.to_string()))
        } else {
            Some(JobCommand::Clear(job_id.to_string()))
        }
    }
}

/// Global footer tracker: `(display, text)`. Hidden inside the open Vault, and
/// when only terminal jobs exist.
pub fn global_tracker(jobs: &[JobRecord], vault_open: bool) -> (bool, String) {
    if jobs.is_empty() || vault_open {
        return (false, NO_ACTIVE_JOBS.to_string());
    }
    let running: Vec<&JobRecord> =
        jobs.iter().filter(|job| job.status == ToolStatus::Running).collect();
    let queued = jobs.iter().filter(|job| job.status == ToolStatus::Queued).count();
    if running.is_empty() && queued == 0 {
        return (false, String::new());
    }
    let mut parts = Vec::new();
    if let Some(job) = running.first() {
        parts.push(format!("⏳ {}: {}", job.display_name, job.progress_msg));
        if running.len() > 1 {
            parts.push(format!("(+{} more)", running.len() - 1));
        }
    }
    if queued > 0 {
        parts.push(format!("({queued} queued)"));
    }
    (true, parts.join(" "))
}

#[cfg(test)]
#[path = "job_monitor_tests.rs"]
mod tests;
