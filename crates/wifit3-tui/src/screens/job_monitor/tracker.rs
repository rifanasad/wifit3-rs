use super::*;

use wifit3_types::{JobRecord, ToolStatus};

/// Global footer tracker: `(display, text)`. Hidden inside the open Vault, and
/// when only terminal jobs exist.
#[allow(dead_code)] // reserved for interactive vault UI wiring (render backend pending)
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
