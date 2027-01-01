use super::*;

use crate::screens::vault_models::PasswordStatus;
use std::collections::BTreeMap;
use wifit3_types::{JobRecord, JobState};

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
