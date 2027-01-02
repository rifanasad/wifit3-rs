use super::*;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportResult {
    pub files: usize,
    pub handshakes: usize,
    pub pmkids: usize,
    pub keys: usize,
    pub bssids: BTreeSet<String>,
    pub duplicates: usize,
    pub problems: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryLine {
    pub count: usize,
    pub label: String,
    pub color: &'static str,
    pub text: String,
}

/// `Imported N files:`, then one right-aligned line per non-zero count.
pub fn import_summary_lines(result: &ImportResult) -> (String, Vec<SummaryLine>) {
    let rows: Vec<(usize, &str, &str, &'static str)> = vec![
        (result.bssids.len(), "Access Point", "Access Points", "$text-success"),
        (result.handshakes, "Handshake", "Handshakes", "$text-success"),
        (result.pmkids, "PMKID", "PMKIDs", "$text-success"),
        (result.keys, "Key", "Keys", "$text-success"),
        (result.duplicates, "Already in Vault", "Already in Vault", ""),
        (result.problems.len(), "Error", "Errors", "$text-error"),
    ];
    let width = rows.iter().map(|(count, ..)| count.to_string().len()).max().unwrap_or(1);
    let header =
        format!("Imported {} {}:", result.files, if result.files == 1 { "file" } else { "files" });
    let lines = rows
        .into_iter()
        .filter(|(count, ..)| *count > 0)
        .map(|(count, singular, plural, color)| {
            let label = if count == 1 { singular } else { plural };
            SummaryLine {
                count,
                label: label.to_string(),
                color,
                text: format!("  {:>width$} {label}", count),
            }
        })
        .collect();
    (header, lines)
}

pub fn import_summary(result: &ImportResult) -> String {
    let (header, lines) = import_summary_lines(result);
    let mut all = vec![header];
    all.extend(lines.into_iter().map(|line| line.text));
    all.join("\n")
}

#[derive(Debug, Clone)]
pub struct ImportResultsModal {
    result: ImportResult,
    dismissed: bool,
}

impl ImportResultsModal {
    pub fn new(result: ImportResult) -> Self {
        Self { result, dismissed: false }
    }

    pub fn title(&self) -> &'static str {
        IMPORT_TITLE
    }

    pub fn summary(&self) -> String {
        import_summary(&self.result)
    }

    pub fn problem_lines(&self) -> Vec<String> {
        self.result.problems.iter().map(|(name, problem)| format!("{name} - {problem}")).collect()
    }

    pub fn press_ok(&mut self) {
        self.dismissed = true;
    }

    pub fn dismissed(&self) -> bool {
        self.dismissed
    }
}
