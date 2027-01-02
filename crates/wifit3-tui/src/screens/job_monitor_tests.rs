use super::*;
use wifit3_types::{JobAction, JobRecord, ToolStatus};

fn record(id: &str, status: ToolStatus, progress: &str) -> JobRecord {
    let mut job = JobRecord::new(id, "hashcat", "/tmp/cap", "/tmp/hl", status, progress);
    job.display_name = format!("hashcat /tmp/cap ({id})");
    job
}

#[test]
fn status_labels_follow_actions() {
    let queued = record("job1", ToolStatus::Queued, "");
    assert_eq!(status_label(&queued), "QUEUED");
    let mut running = record("job1", ToolStatus::Running, "cracking");
    running.percent = Some(1.0);
    assert_eq!(status_label(&running), "RUNNING");
    let mut paused = record("job1", ToolStatus::Running, "cracking");
    paused.percent = Some(1.0);
    paused.actions = JobAction::RESUME;
    assert_eq!(status_label(&paused), "PAUSED");
    let starting = record("job1", ToolStatus::Running, "");
    assert_eq!(status_label(&starting), "STARTING");
    let mut stopped = record("job1", ToolStatus::Stopped, "");
    stopped.actions = JobAction::STOP;
    assert_eq!(status_label(&stopped), "STOPPED");
    let mut failure = record("job1", ToolStatus::Failure, "");
    failure.actions = JobAction::STOP;
    assert_eq!(status_label(&failure), "NOT FOUND");
}

#[test]
fn percent_text_and_name_truncation() {
    let mut job = record("job1", ToolStatus::Running, "cracking");
    assert_eq!(percent_text(&job), "0.00%");
    job.percent = Some(100.0);
    assert_eq!(percent_text(&job), "100.00%");
    assert_eq!(job_name("hashcat (wordlists)", false), "hashcat (wordlists)");
    assert_eq!(job_name("hashcat (wordlists)", true), "wordlists");
}

#[test]
fn action_buttons_follow_job_actions() {
    let mut stop = record("job1", ToolStatus::Stopped, "");
    stop.actions = JobAction::STOP;
    let stop_button = action_button(&stop);
    assert!(stop_button.visible);
    assert!(stop_button.stops);
    assert_eq!(stop_button.label, "Stop");
    let mut clear = record("job1", ToolStatus::Success, "");
    clear.actions = JobAction::CLEAR;
    let clear_button = action_button(&clear);
    assert!(clear_button.visible);
    assert!(!clear_button.stops);
    assert_eq!(clear_button.label, "Clear");
    let none_button = action_button(&record("job1", ToolStatus::Success, ""));
    assert!(!none_button.visible);
    let mut pause = record("job1", ToolStatus::Running, "x");
    pause.actions = JobAction::PAUSE;
    assert_eq!(pause_button(&pause).label, "Pause");
    let mut resume = record("job1", ToolStatus::Running, "x");
    resume.actions = JobAction::RESUME;
    assert_eq!(pause_button(&resume).label, "Resume");
    let mut skip = record("job1", ToolStatus::Success, "");
    skip.actions = JobAction::SKIP;
    assert_eq!(skip_button(&skip).label, "Skip");
}

#[test]
fn monitor_rows_and_press_commands() {
    let mut running = record("job1", ToolStatus::Running, "cracking");
    running.actions = JobAction::PAUSE;
    let mut skipped = record("job2", ToolStatus::Success, "");
    skipped.actions = JobAction::SKIP;
    let jobs = vec![running, skipped];
    let mut monitor = JobMonitor::new(200);
    monitor.sync(&jobs);
    assert!(monitor.visible());
    let rows = monitor.rows();
    assert_eq!(rows.len(), 2);
    let row = rows.iter().find(|row| row.job_id == "job1").unwrap();
    assert!(row.pause.visible);
    assert!(!row.skip.visible);
    assert_eq!(monitor.press_pause("job1"), Some(JobCommand::Pause("job1".to_string())));
    assert_eq!(monitor.press_skip("job1"), None);
    let row2 = rows.iter().find(|row| row.job_id == "job2").unwrap();
    assert!(row2.skip.visible);
    assert_eq!(monitor.press_skip("job2"), Some(JobCommand::SkipWordlist("job2".to_string())));
}

#[test]
fn global_tracker_follows_jobs_and_vault_open() {
    let running = record("job1", ToolStatus::Running, "cracking");
    let jobs = vec![running];
    let (visible, text) = global_tracker(&jobs, false);
    assert!(visible);
    assert!(text.contains("job1"));
    let (visible, text) = global_tracker(&jobs, true);
    assert!(!visible);
    assert_eq!(text, "No active jobs.");
}

#[test]
fn detail_text_for_success_with_key() {
    let mut success = record("job1", ToolStatus::Success, "");
    success.key = Some("key1".to_string());
    assert_eq!(detail_text(&success, None), "PSK: key1");
}
