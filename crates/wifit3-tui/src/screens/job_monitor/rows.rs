use super::*;

use wifit3_types::{JobAction, JobRecord};

pub fn truncate_chars(name: &str, max: usize, keep: usize) -> String {
    let chars: Vec<char> = name.chars().collect();
    if chars.len() > max {
        format!("{}…", chars[..keep].iter().collect::<String>())
    } else {
        name.to_string()
    }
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
