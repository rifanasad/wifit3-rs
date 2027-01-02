use super::*;

#[derive(Debug, Clone)]
pub struct PickerOptions {
    pub directories_only: bool,
    pub title: String,
    pub prefer_relative: bool,
    pub multiple: bool,
    pub checkable_directories: bool,
    pub checked: Vec<String>,
}

impl Default for PickerOptions {
    fn default() -> Self {
        Self {
            directories_only: false,
            title: "Select".to_string(),
            prefer_relative: false,
            multiple: false,
            checkable_directories: false,
            checked: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PathPickerModal {
    directories_only: bool,
    title: String,
    prefer_relative: bool,
    multiple: bool,
    checkable_directories: bool,
    checked: Vec<String>,
    root: String,
    path_input: String,
    parent_enabled: bool,
    notices: Vec<String>,
    dismissed: Option<Vec<String>>,
    cancelled: bool,
}

impl PathPickerModal {
    pub fn open(fs: &dyn PathFs, start: &str, options: PickerOptions) -> Self {
        let start = expand_user(start, fs);
        let root = if fs.is_dir(&start) { start } else { nearest_dir(&start, fs) };
        let path_input = root.clone();
        let parent_enabled = parent_dir(&root) != root;
        Self {
            directories_only: options.directories_only,
            title: options.title,
            prefer_relative: options.prefer_relative,
            multiple: options.multiple,
            checkable_directories: options.checkable_directories,
            checked: options.checked,
            root,
            path_input,
            parent_enabled,
            notices: Vec::new(),
            dismissed: None,
            cancelled: false,
        }
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn root(&self) -> &str {
        &self.root
    }

    pub fn path_input(&self) -> &str {
        &self.path_input
    }

    pub fn parent_enabled(&self) -> bool {
        self.parent_enabled
    }

    pub fn checked(&self) -> &[String] {
        &self.checked
    }

    pub fn select_label(&self) -> String {
        if self.checked.is_empty() {
            "Select".to_string()
        } else {
            format!("Select ({})", self.checked.len())
        }
    }

    pub fn hint(&self) -> Option<&'static str> {
        if self.checkable_directories {
            Some(HINT_MULTI_BOTH)
        } else if self.multiple {
            Some(HINT_MULTI_FILES)
        } else {
            None
        }
    }

    pub fn notices(&self) -> &[String] {
        &self.notices
    }

    pub fn dismissed(&self) -> Option<&[String]> {
        self.dismissed.as_deref()
    }

    pub fn cancelled(&self) -> bool {
        self.cancelled
    }

    fn notify(&mut self, message: String) {
        self.notices.push(message);
    }

    fn sync_root(&mut self) {
        self.path_input = self.root.clone();
        self.parent_enabled = parent_dir(&self.root) != self.root;
    }

    pub fn highlight(&mut self, path: &str) {
        if !path.is_empty() {
            self.path_input = path.to_string();
        }
    }

    pub fn reroot(&mut self, directory: &str) {
        self.root = directory.to_string();
        self.sync_root();
    }

    pub fn press_parent(&mut self) {
        if self.parent_enabled {
            let parent = parent_dir(&self.root);
            self.reroot(&parent);
        }
    }

    pub fn jump_to(&mut self, target: &str, fs: &dyn PathFs) {
        if fs.is_dir(target) {
            self.reroot(target);
        }
    }

    pub fn submit_path(&mut self, value: &str, fs: &dyn PathFs) {
        let path = expand_user(value, fs);
        self.accept(&path, fs);
    }

    pub fn select(&mut self, fs: &dyn PathFs) {
        if !self.checked.is_empty() {
            let checked = self.checked.clone();
            self.dismiss_paths(&checked, fs);
            return;
        }
        let path = expand_user(&self.path_input, fs);
        self.accept(&path, fs);
    }

    pub fn toggle_check(&mut self, path: &str) {
        if let Some(index) = self.checked.iter().position(|item| item == path) {
            self.checked.remove(index);
        } else {
            self.checked.push(path.to_string());
        }
    }

    pub fn file_selected(&mut self, path: &str) {
        if self.multiple {
            self.toggle_check(path);
        }
    }

    pub fn action_toggle_check(&mut self, cursor: Option<&str>, fs: &dyn PathFs) {
        let Some(path) = cursor else {
            return;
        };
        if self.multiple && (self.checkable_directories || !fs.is_dir(path)) {
            self.toggle_check(path);
        }
    }

    pub fn accept(&mut self, path: &str, fs: &dyn PathFs) {
        if self.directories_only {
            if fs.is_dir(path) {
                self.dismiss_paths(&[path.to_string()], fs);
            } else {
                self.notify(format!("Not a directory: {path}"));
            }
            return;
        }
        if fs.is_dir(path) {
            self.reroot(path);
            return;
        }
        if !fs.is_file(path) && self.multiple {
            self.check_glob_matches(path, fs);
        } else if !fs.is_file(path) {
            self.notify(format!("No such file: {path}"));
        } else if self.multiple {
            self.toggle_check(path);
        } else {
            self.dismiss_paths(&[path.to_string()], fs);
        }
    }

    pub fn check_glob_matches(&mut self, pattern: &str, fs: &dyn PathFs) {
        let matches = fs.glob_files(pattern);
        if matches.is_empty() {
            self.notify(format!("No files match: {pattern}"));
            return;
        }
        let added: Vec<String> =
            matches.into_iter().filter(|item| !self.checked.contains(item)).collect();
        for item in &added {
            self.toggle_check(item);
        }
        self.notify(format!("Added {} files", added.len()));
    }

    fn dismiss_paths(&mut self, paths: &[String], fs: &dyn PathFs) {
        let result: Vec<String> = paths
            .iter()
            .map(|path| if self.prefer_relative { relative_to_cwd(path, fs) } else { path.clone() })
            .collect();
        self.dismissed = Some(result);
    }

    pub fn cancel(&mut self) {
        self.cancelled = true;
        self.dismissed = None;
    }
}
