pub const STATUS_MAX: usize = 58;
const DEFAULT_STATUS: &str = "Starting…";

#[derive(Debug, Clone, PartialEq)]
pub struct BringupProgress {
    pub title: String,
    status: String,
    progress: f64,
}

impl BringupProgress {
    pub fn new(title: impl Into<String>) -> Self {
        Self { title: title.into(), status: DEFAULT_STATUS.to_string(), progress: 0.0 }
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn progress(&self) -> f64 {
        self.progress
    }

    pub fn set_status(&mut self, message: impl Into<String>) {
        let mut message = message.into();
        if message.chars().count() > STATUS_MAX {
            let mut s: String = message.chars().take(STATUS_MAX - 1).collect();
            s.push('…');
            message = s;
        }
        self.status = message;
    }

    pub fn set_progress(&mut self, fraction: f64) {
        self.progress = fraction.clamp(0.0, 1.0);
    }

    pub fn progress_percent(&self) -> f64 {
        self.progress * 100.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn truncate() {
        let mut p = BringupProgress::new("T");
        let long = "a".repeat(60);
        p.set_status(long);
        assert_eq!(p.status().chars().count(), 58);
        assert!(p.status().ends_with('…'));
    }
    #[test]
    fn clamp() {
        let mut p = BringupProgress::new("T");
        p.set_progress(1.5);
        assert_eq!(p.progress(), 1.0);
        p.set_progress(-0.2);
        assert_eq!(p.progress(), 0.0);
        p.set_progress(0.5);
        assert_eq!(p.progress_percent(), 50.0);
    }
    #[test]
    fn default_status() {
        let p = BringupProgress::new("T");
        assert_eq!(p.status(), "Starting…");
    }
}
