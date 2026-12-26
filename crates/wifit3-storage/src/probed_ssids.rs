//! Append-only wordlist of every SSID probed for, across sessions, mirrored from
//! `wifit3.persist.probed_ssids`.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::config::Config;

/// File name of the probed-SSID wordlist in `captures/`.
pub const FILE_NAME: &str = "probed_ssids.txt";

/// Callback invoked once per failed path with the path and the OS error.
type OnError = dyn Fn(&Path, &io::Error);

/// Appends each newly probed SSID to `{captures_dir}/probed_ssids.txt` while the
/// `save_probed_ssids` preference is on. A failed path is reported once until the
/// captures directory changes.
pub struct ProbedSsidFile {
    on_error: Box<OnError>,
    loaded_path: Option<PathBuf>,
    failed_path: Option<PathBuf>,
    saved: BTreeSet<String>,
    last_count: usize,
}

impl ProbedSsidFile {
    pub fn new<F>(on_error: F) -> Self
    where
        F: Fn(&Path, &io::Error) + 'static,
    {
        Self {
            on_error: Box::new(on_error),
            loaded_path: None,
            failed_path: None,
            saved: BTreeSet::new(),
            last_count: 0,
        }
    }

    /// Follow the preference and captures directory; append every probed SSID not yet
    /// in the file.
    pub fn sync(&mut self, config: &Config, probed_ssids: &BTreeSet<String>) {
        if !config.save_probed_ssids {
            self.loaded_path = None;
            self.failed_path = None;
            self.saved = BTreeSet::new();
            self.last_count = 0;
            return;
        }
        let path = Path::new(&config.captures_dir).join(FILE_NAME);
        if self.failed_path.as_ref() == Some(&path) {
            return;
        }
        if self.loaded_path.as_ref() != Some(&path) {
            self.failed_path = None;
            match read_saved(&path) {
                Ok(lines) => self.saved = lines,
                Err(error) => {
                    self.fail(&path, &error);
                    return;
                }
            }
            self.loaded_path = Some(path.clone());
            self.last_count = 0;
        }
        if probed_ssids.len() == self.last_count {
            return;
        }
        self.last_count = probed_ssids.len();
        let unsaved: BTreeSet<String> = probed_ssids.difference(&self.saved).cloned().collect();
        self.write(&path, &unsaved);
    }

    fn write(&mut self, path: &Path, ssids: &BTreeSet<String>) {
        let unsaved: Vec<&String> =
            ssids.iter().filter(|ssid| !ssid.contains('\n') && !ssid.contains('\r')).collect();
        if unsaved.is_empty() {
            return;
        }
        let result = (|| -> io::Result<()> {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            use std::io::Write;
            let mut file = fs::OpenOptions::new().append(true).create(true).open(path)?;
            for ssid in &unsaved {
                file.write_all(ssid.as_bytes())?;
                file.write_all(b"\n")?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.fail(path, &error);
            return;
        }
        self.saved.extend(unsaved.into_iter().cloned());
    }

    fn fail(&mut self, path: &Path, error: &io::Error) {
        self.loaded_path = None;
        self.failed_path = Some(path.to_path_buf());
        self.saved = BTreeSet::new();
        self.last_count = 0;
        (self.on_error)(path, error);
    }
}

fn read_saved(path: &Path) -> io::Result<BTreeSet<String>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        // A missing file is an empty wordlist, not a failure to report.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(error) => return Err(error),
    };
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.split('\n').map(|line| line.strip_suffix('\r').unwrap_or(line).to_string()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn config(dir: &Path, save: bool) -> Config {
        let mut config = Config::default();
        config.captures_dir = dir.to_string_lossy().into_owned();
        config.save_probed_ssids = save;
        config
    }

    fn lines(path: &Path) -> Vec<String> {
        let bytes = fs::read(path).expect("read");
        let text = String::from_utf8_lossy(&bytes);
        text.split('\n').filter(|line| !line.is_empty()).map(str::to_string).collect()
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn pref_off_writes_nothing_and_catch_up_is_sorted() {
        let dir = std::env::temp_dir().join(format!("wifit3-probed-off-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let errors: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
        let mut tracker = ProbedSsidFile::new({
            let errors = Rc::clone(&errors);
            move |path: &Path, _: &io::Error| {
                errors.borrow_mut().push(path.to_string_lossy().into_owned())
            }
        });
        tracker.sync(&config(&dir, false), &set(&["HomeNet"]));
        assert!(!dir.join(FILE_NAME).exists());

        fs::write(dir.join(FILE_NAME), b"Bravo\n").expect("seed");
        tracker.sync(&config(&dir, true), &set(&["Charlie", "Bravo", "Alpha"]));
        assert_eq!(lines(&dir.join(FILE_NAME)), vec!["Bravo", "Alpha", "Charlie"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_probes_append_once_and_breaks_are_skipped() {
        let dir = std::env::temp_dir().join(format!("wifit3-probed-app-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let mut tracker = ProbedSsidFile::new(|_, _| {});
        let mut probed = set(&["Alpha"]);
        tracker.sync(&config(&dir, true), &probed);
        tracker.sync(&config(&dir, true), &probed);
        probed.insert("Bravo".to_string());
        tracker.sync(&config(&dir, true), &probed);
        tracker.sync(&config(&dir, true), &probed);
        assert_eq!(lines(&dir.join(FILE_NAME)), vec!["Alpha", "Bravo"]);

        let mut tracker2 = ProbedSsidFile::new(|_, _| {});
        tracker2.sync(&config(&dir, true), &set(&["two\nlines", "carriage\rreturn", "Alpha"]));
        assert_eq!(lines(&dir.join(FILE_NAME)), vec!["Alpha", "Bravo"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_failure_reports_once_until_path_changes() {
        let dir = std::env::temp_dir().join(format!("wifit3-probed-fail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let not_a_dir = dir.join("file");
        fs::write(&not_a_dir, b"").expect("file");
        let errors: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
        let mut tracker = ProbedSsidFile::new({
            let errors = Rc::clone(&errors);
            move |path: &Path, _: &io::Error| {
                errors.borrow_mut().push(path.to_string_lossy().into_owned())
            }
        });
        let mut probed = set(&["Alpha"]);
        for ssid in ["Bravo", "Charlie", "Delta"] {
            probed.insert(ssid.to_string());
            tracker.sync(&config(&not_a_dir, true), &probed);
        }
        assert_eq!(errors.borrow().len(), 1);

        tracker.sync(&config(&dir, true), &probed);
        assert_eq!(lines(&dir.join(FILE_NAME)), vec!["Alpha", "Bravo", "Charlie", "Delta"]);
        assert_eq!(errors.borrow().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
